// Package gpg 基于 OpenPGP 对文件进行加密与解密。
package gpg

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
)

// Action 是加解密操作类型。
type Action int

const (
	Encrypt Action = iota + 1
	Decrypt
)

// String 返回操作的中文描述。
func (a Action) String() string {
	switch a {
	case Encrypt:
		return "加密"
	case Decrypt:
		return "解密"
	}
	return "未知操作"
}

// Options 是一次加解密所需的密钥配置。
type Options struct {
	PublicKeyPath  string
	PrivateKeyPath string
	Passphrase     string
	// Recipients 为空时加密给公钥文件中的全部密钥。
	Recipients []string
	// Armor 为真时加密输出 ASCII armor 文本。
	Armor bool
	// Progress 若非 nil，在处理过程中以已读取的输入字节数报告进度，
	// 在执行操作的 goroutine 中调用。
	Progress func(done, total int64)
}

// Result 是一次操作的结果。
type Result struct {
	Action   Action
	Output   string
	Duration time.Duration
	// FileName 是解密时消息里携带的原始文件名（可能为空）。
	FileName string
	// Armor 表示加密输出是否为 ASCII armor 文本。
	Armor bool
}

// FormattedTime 返回耗时描述：不足一秒用毫秒，否则保留两位小数的秒。
func (r Result) FormattedTime() string {
	ms := r.Duration.Milliseconds()
	if ms < 1000 {
		return fmt.Sprintf("%d 毫秒", ms)
	}
	return fmt.Sprintf("%.2f 秒", r.Duration.Seconds())
}

var (
	ErrNoPublicKey        = errors.New("未配置公钥，请在设置中选择公钥文件")
	ErrNoPrivateKey       = errors.New("未配置私钥，请在设置中选择私钥文件")
	ErrPassphraseRequired = errors.New("私钥已加密，请在设置中填写私钥密码")
	ErrWrongPassphrase    = errors.New("私钥密码错误")
	ErrNoMatchingKey      = errors.New("配置的私钥无法解密此文件")
	ErrNotEncrypted       = errors.New("文件不是加密数据（可能只是签名或未加密的 OpenPGP 数据）")
)

// Execute 把 src 加密或解密到 dst。失败时删除不完整的 dst。
func Execute(ctx context.Context, action Action, src, dst string, opts Options) (Result, error) {
	start := time.Now()
	res := Result{Action: action, Output: dst}

	var err error
	switch action {
	case Encrypt:
		res.Armor = opts.Armor
		err = EncryptFile(ctx, src, dst, opts)
	case Decrypt:
		res.FileName, err = DecryptFile(ctx, src, dst, opts)
	default:
		err = fmt.Errorf("未知操作: %d", action)
	}
	res.Duration = time.Since(start)
	return res, err
}

// EncryptFile 用公钥加密 src 写入 dst，不签名。
func EncryptFile(ctx context.Context, src, dst string, opts Options) (err error) {
	if opts.PublicKeyPath == "" {
		return ErrNoPublicKey
	}
	keys, err := ReadKeyFile(opts.PublicKeyPath)
	if err != nil {
		return fmt.Errorf("读取公钥失败: %w", err)
	}
	to, err := SelectRecipients(keys, opts.Recipients)
	if err != nil {
		return err
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := createOutput(dst)
	if err != nil {
		return err
	}
	defer func() { err = finishOutput(out, dst, err) }()

	bw := bufio.NewWriterSize(out, 64*1024)
	var sink io.Writer = bw
	var armorW io.WriteCloser
	if opts.Armor {
		armorW, err = armor.Encode(bw, "PGP MESSAGE", nil)
		if err != nil {
			return err
		}
		sink = armorW
	}

	hints := &openpgp.FileHints{IsBinary: true, FileName: filepath.Base(src)}
	if info, statErr := in.Stat(); statErr == nil {
		hints.ModTime = info.ModTime()
	}
	plain, err := openpgp.Encrypt(sink, to, nil, hints, nil)
	if err != nil {
		return fmt.Errorf("加密失败: %w", err)
	}
	if _, err = io.Copy(plain, ctxReader{ctx, newProgressReader(in, opts.Progress)}); err != nil {
		plain.Close()
		return err
	}
	if err = plain.Close(); err != nil {
		return err
	}
	if armorW != nil {
		if err = armorW.Close(); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// DecryptFile 用私钥解密 src 写入 dst，忽略签名，返回消息中携带的原始文件名。
// 输入可以是二进制或 ASCII armor 格式。
func DecryptFile(ctx context.Context, src, dst string, opts Options) (fileName string, err error) {
	if opts.PrivateKeyPath == "" {
		return "", ErrNoPrivateKey
	}
	keys, err := ReadKeyFile(opts.PrivateKeyPath)
	if err != nil {
		return "", fmt.Errorf("读取私钥失败: %w", err)
	}
	if err := unlockKeys(keys, opts.Passphrase); err != nil {
		return "", err
	}

	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	r, err := dearmor(bufio.NewReaderSize(newProgressReader(in, opts.Progress), 64*1024))
	if err != nil {
		return "", err
	}

	md, err := openpgp.ReadMessage(r, keys, nil, nil)
	if err != nil {
		return "", friendlyReadError(err)
	}
	if !md.IsEncrypted {
		return "", ErrNotEncrypted
	}
	if md.LiteralData != nil {
		fileName = md.LiteralData.FileName
	}

	out, err := createOutput(dst)
	if err != nil {
		return "", err
	}
	defer func() { err = finishOutput(out, dst, err) }()

	bw := bufio.NewWriterSize(out, 64*1024)
	if _, err = io.Copy(bw, ctxReader{ctx, md.UnverifiedBody}); err != nil {
		return "", friendlyReadError(err)
	}
	return fileName, bw.Flush()
}

// ReadKeyFile 读取密钥文件，自动识别 ASCII armor 与二进制格式。
func ReadKeyFile(path string) (openpgp.EntityList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ReadKeys(data)
}

// ReadKeys 解析密钥数据，自动识别 ASCII armor 与二进制格式。
func ReadKeys(data []byte) (openpgp.EntityList, error) {
	var (
		keys openpgp.EntityList
		err  error
	)
	if isArmored(data) {
		keys, err = readArmoredKeys(data)
	} else {
		keys, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("文件中没有密钥")
	}
	return keys, nil
}

// readArmoredKeys 读取 data 中的全部 ASCII armor 块。openpgp.ReadArmoredKeyRing
// 只读第一个块，而把几个公钥文件拼接在一起（cat a.asc b.asc）很常见，
// 只读第一个会悄悄丢掉后面的密钥。
func readArmoredKeys(data []byte) (openpgp.EntityList, error) {
	// armor.Decode 每次会用 bufio 包装输入并预读；传入同一个足够大的
	// bufio.Reader 时它直接复用，不会把下一块的开头读丢。
	// 不以换行结尾的文件拼接后，下一块的 BEGIN 会接在上一块的 END 后面，
	// 先给每个 BEGIN 补一个换行。
	// armor.Decode 用 TrimSpace 识别 BEGIN 行，不会去掉 UTF-8 BOM；
	// armor 内容都是 ASCII，直接删掉所有 BOM（拼接的文件中间也可能有）。
	data = bytes.ReplaceAll(data, utf8BOM, nil)
	data = bytes.ReplaceAll(data, []byte("-----BEGIN PGP"), []byte("\n-----BEGIN PGP"))
	r := bufio.NewReader(bytes.NewReader(data))
	var keys openpgp.EntityList
	for {
		block, err := armor.Decode(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if len(keys) > 0 {
				break // 已读到密钥，忽略末尾无法解析的内容
			}
			return nil, err
		}
		if block.Type != openpgp.PublicKeyType && block.Type != openpgp.PrivateKeyType {
			continue
		}
		el, err := openpgp.ReadKeyRing(block.Body)
		if err != nil {
			return nil, err
		}
		keys = append(keys, el...)
	}
	return keys, nil
}

// SelectRecipients 从公钥中挑出收件人。patterns 为空时返回全部密钥；
// 否则每个 pattern 按邮箱、用户名（不区分大小写的子串）或密钥 ID/指纹
// （十六进制后缀）匹配，任何一个找不到都返回错误。
func SelectRecipients(keys openpgp.EntityList, patterns []string) (openpgp.EntityList, error) {
	if len(patterns) == 0 {
		return keys, nil
	}
	var (
		out  openpgp.EntityList
		seen = map[*openpgp.Entity]bool{}
	)
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		matched := false
		for _, e := range keys {
			if matchEntity(e, p) {
				matched = true
				if !seen[e] {
					seen[e] = true
					out = append(out, e)
				}
			}
		}
		if !matched {
			return nil, fmt.Errorf("公钥文件中找不到指定的公钥: %s", p)
		}
	}
	if len(out) == 0 {
		return keys, nil
	}
	return out, nil
}

// KeyInfo 是密钥的展示信息。
type KeyInfo struct {
	Name        string // 用户名
	Comment     string // 备注
	Email       string // 邮箱
	Fingerprint string // 大写十六进制指纹
}

// Title 返回用户名与备注，如 "Alice (工作)"。
func (k KeyInfo) Title() string {
	switch {
	case k.Name == "" && k.Comment == "":
		return "(无用户 ID)"
	case k.Comment == "":
		return k.Name
	case k.Name == "":
		return "(" + k.Comment + ")"
	}
	return k.Name + " (" + k.Comment + ")"
}

// FormattedFingerprint 按 GnuPG 的习惯每 4 位分一组，中间多空一格。
func (k KeyInfo) FormattedFingerprint() string {
	var b strings.Builder
	for i := 0; i < len(k.Fingerprint); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
			if i == len(k.Fingerprint)/2 {
				b.WriteByte(' ')
			}
		}
		b.WriteString(k.Fingerprint[i:min(i+4, len(k.Fingerprint))])
	}
	return b.String()
}

// Describe 返回每个密钥的主身份与指纹，用于界面展示。
func Describe(keys openpgp.EntityList) []KeyInfo {
	out := make([]KeyInfo, 0, len(keys))
	for _, e := range keys {
		info := KeyInfo{Fingerprint: strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))}
		if id := e.PrimaryIdentity(); id != nil && id.UserId != nil {
			info.Name, info.Comment, info.Email = id.UserId.Name, id.UserId.Comment, id.UserId.Email
		} else if id != nil {
			info.Name = id.Name
		}
		out = append(out, info)
	}
	return out
}

func matchEntity(e *openpgp.Entity, pattern string) bool {
	lower := strings.ToLower(pattern)
	for _, id := range e.Identities {
		if strings.Contains(strings.ToLower(id.Name), lower) {
			return true
		}
	}

	h := strings.TrimPrefix(strings.ReplaceAll(lower, " ", ""), "0x")
	if len(h) < 8 || !isHex(h) {
		return false
	}
	if strings.HasSuffix(hex.EncodeToString(e.PrimaryKey.Fingerprint), h) {
		return true
	}
	for _, sub := range e.Subkeys {
		if strings.HasSuffix(hex.EncodeToString(sub.PublicKey.Fingerprint), h) {
			return true
		}
	}
	return false
}

// CheckEncryptionKeys 校验每个公钥当前都有可用于加密的密钥
// （未过期、未吊销且带加密用途）。
func CheckEncryptionKeys(keys openpgp.EntityList) error {
	now := time.Now()
	for _, e := range keys {
		if _, ok := e.EncryptionKey(now); !ok {
			info := Describe(openpgp.EntityList{e})[0]
			return fmt.Errorf("公钥 %s（%s）没有可用的加密密钥，可能已过期或被吊销", info.Title(), info.FormattedFingerprint())
		}
	}
	return nil
}

// CheckPrivateKeys 校验 keys 中含有私钥，且能用 passphrase 解锁。
func CheckPrivateKeys(keys openpgp.EntityList, passphrase string) error {
	return unlockKeys(keys, passphrase)
}

// unlockKeys 用密码解开加密的私钥。
func unlockKeys(keys openpgp.EntityList, passphrase string) error {
	hasPrivate := false
	for _, e := range keys {
		if e.PrivateKey != nil {
			hasPrivate = true
		}
		if !entityEncrypted(e) {
			continue
		}
		if passphrase == "" {
			return ErrPassphraseRequired
		}
		if err := e.DecryptPrivateKeys([]byte(passphrase)); err != nil {
			return ErrWrongPassphrase
		}
	}
	if !hasPrivate {
		return errors.New("私钥文件中没有私钥（可能选成了公钥）")
	}
	return nil
}

func entityEncrypted(e *openpgp.Entity) bool {
	if e.PrivateKey != nil && !e.PrivateKey.Dummy() && e.PrivateKey.Encrypted {
		return true
	}
	for _, sub := range e.Subkeys {
		if sub.PrivateKey != nil && !sub.PrivateKey.Dummy() && sub.PrivateKey.Encrypted {
			return true
		}
	}
	return false
}

// dearmor 若输入是 ASCII armor 则返回解码后的正文，否则原样返回。
func dearmor(br *bufio.Reader) (io.Reader, error) {
	head, _ := br.Peek(256)
	if !isArmored(head) {
		return br, nil
	}
	// armor.Decode 不认识 BOM，带 BOM 的首行会被当成普通文本跳过。
	if bytes.HasPrefix(head, utf8BOM) {
		_, _ = br.Discard(len(utf8BOM))
	}
	block, err := armor.Decode(br)
	if err != nil {
		return nil, fmt.Errorf("解析 ASCII armor 失败: %w", err)
	}
	return block.Body, nil
}

var utf8BOM = []byte("\ufeff")

func isArmored(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n\ufeff"), []byte("-----BEGIN PGP"))
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s[len(s)%2:])
	return err == nil
}

func friendlyReadError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, pgperrors.ErrKeyIncorrect):
		return ErrNoMatchingKey
	}
	var se pgperrors.StructuralError
	if errors.As(err, &se) {
		return fmt.Errorf("文件不是有效的 OpenPGP 加密数据: %w", err)
	}
	return err
}

func createOutput(dst string) (*os.File, error) {
	return os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
}

// finishOutput 关闭输出文件；出错时删除不完整的输出。
func finishOutput(f *os.File, path string, err error) error {
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// ctxReader 在每次读取前检查 ctx，使大文件处理可以被取消。
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// progressReader 统计已读取的字节数并回调进度。
type progressReader struct {
	r     io.Reader
	done  int64
	total int64
	fn    func(done, total int64)
}

// newProgressReader 在 fn 非 nil 时包装 f，以文件大小为总量报告进度。
func newProgressReader(f *os.File, fn func(done, total int64)) io.Reader {
	if fn == nil {
		return f
	}
	var total int64
	if info, err := f.Stat(); err == nil {
		total = info.Size()
	}
	return &progressReader{r: f, total: total, fn: fn}
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.done += int64(n)
		p.fn(p.done, p.total)
	}
	return n, err
}
