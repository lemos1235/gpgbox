package gpg

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// writeKeys 生成一对测试密钥，写入 dir，返回公钥与私钥路径。
func writeKeys(t *testing.T, dir, name, email, passphrase string, armored bool) (pub, priv string) {
	t.Helper()
	e, err := openpgp.NewEntity(name, "", email, &packet.Config{RSABits: 2048, Algorithm: packet.PubKeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}

	var pubBuf bytes.Buffer
	if err := writeMaybeArmored(&pubBuf, armored, openpgp.PublicKeyType, e.Serialize); err != nil {
		t.Fatal(err)
	}

	// 先完整序列化（含自签名），再加密私钥。
	var raw bytes.Buffer
	if err := e.SerializePrivate(&raw, nil); err != nil {
		t.Fatal(err)
	}
	if passphrase != "" {
		el, err := openpgp.ReadKeyRing(&raw)
		if err != nil {
			t.Fatal(err)
		}
		e = el[0]
		if err := e.EncryptPrivateKeys([]byte(passphrase), nil); err != nil {
			t.Fatal(err)
		}
		raw.Reset()
		if err := e.SerializePrivateWithoutSigning(&raw, nil); err != nil {
			t.Fatal(err)
		}
	}
	var privBuf bytes.Buffer
	if err := writeMaybeArmored(&privBuf, armored, openpgp.PrivateKeyType, func(w io.Writer) error {
		_, err := w.Write(raw.Bytes())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	pub = filepath.Join(dir, name+".pub")
	priv = filepath.Join(dir, name+".sec")
	if err := os.WriteFile(pub, pubBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(priv, privBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func writeMaybeArmored(buf *bytes.Buffer, armored bool, blockType string, fn func(w io.Writer) error) error {
	if !armored {
		return fn(buf)
	}
	w, err := armor.Encode(buf, blockType, nil)
	if err != nil {
		return err
	}
	if err := fn(w); err != nil {
		return err
	}
	return w.Close()
}

func roundTrip(t *testing.T, opts Options) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "plain.bin")
	content := bytes.Repeat([]byte("hello gpgbox 你好\n"), 10000)
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}

	var lastDone, lastTotal int64
	opts.Progress = func(done, total int64) { lastDone, lastTotal = done, total }

	enc := filepath.Join(dir, "plain.bin.gpg")
	res, err := Execute(context.Background(), Encrypt, src, enc, opts)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if res.Action != Encrypt || res.Output != enc {
		t.Fatalf("unexpected result %+v", res)
	}
	if lastTotal != int64(len(content)) || lastDone != lastTotal {
		t.Fatalf("encrypt progress = %d/%d, want %d", lastDone, lastTotal, len(content))
	}
	encData, _ := os.ReadFile(enc)
	if got := isArmored(encData); got != opts.Armor {
		t.Fatalf("armored output = %v, want %v", got, opts.Armor)
	}

	dec := filepath.Join(dir, "out.bin")
	res, err = Execute(context.Background(), Decrypt, enc, dec, opts)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if lastTotal != int64(len(encData)) || lastDone != lastTotal {
		t.Fatalf("decrypt progress = %d/%d, want %d", lastDone, lastTotal, len(encData))
	}
	if res.FileName != "plain.bin" {
		t.Fatalf("literal file name = %q", res.FileName)
	}
	got, _ := os.ReadFile(dec)
	if !bytes.Equal(got, content) {
		t.Fatal("decrypted content mismatch")
	}
}

func TestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name       string
		keyArmored bool
		outArmor   bool
		passphrase string
	}{
		{"armored-keys-binary-out", true, false, "secret"},
		{"binary-keys-armored-out", false, true, "secret"},
		{"unencrypted-private-key", true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv := writeKeys(t, t.TempDir(), "alice", "alice@example.com", tc.passphrase, tc.keyArmored)
			roundTrip(t, Options{
				PublicKeyPath:  pub,
				PrivateKeyPath: priv,
				Passphrase:     tc.passphrase,
				Armor:          tc.outArmor,
			})
		})
	}
}

func TestDecryptErrors(t *testing.T) {
	dir := t.TempDir()
	pub, priv := writeKeys(t, dir, "alice", "alice@example.com", "secret", true)
	_, otherPriv := writeKeys(t, dir, "bob", "bob@example.com", "", true)

	src := filepath.Join(dir, "a.txt")
	enc := filepath.Join(dir, "a.txt.gpg")
	os.WriteFile(src, []byte("data"), 0o600)
	if err := EncryptFile(context.Background(), src, enc, Options{PublicKeyPath: pub}); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "out")
	cases := []struct {
		opts Options
		want error
	}{
		{Options{}, ErrNoPrivateKey},
		{Options{PrivateKeyPath: priv}, ErrPassphraseRequired},
		{Options{PrivateKeyPath: priv, Passphrase: "wrong"}, ErrWrongPassphrase},
		{Options{PrivateKeyPath: otherPriv}, ErrNoMatchingKey},
	}
	for _, c := range cases {
		_, err := DecryptFile(context.Background(), enc, out, c.opts)
		if !errors.Is(err, c.want) {
			t.Errorf("opts %+v: err = %v, want %v", c.opts, err, c.want)
		}
		if _, statErr := os.Stat(out); statErr == nil {
			t.Errorf("opts %+v: partial output left behind", c.opts)
		}
	}

	// 用公钥文件当私钥
	if _, err := DecryptFile(context.Background(), enc, out, Options{PrivateKeyPath: pub}); err == nil {
		t.Error("expected error when private key path holds a public key")
	}
}

func TestSelectRecipients(t *testing.T) {
	dir := t.TempDir()
	alicePub, _ := writeKeys(t, dir, "alice", "alice@example.com", "", true)
	bobPub, _ := writeKeys(t, dir, "bob", "bob@example.com", "", true)
	a, _ := ReadKeyFile(alicePub)
	b, _ := ReadKeyFile(bobPub)
	keys := append(a, b...)

	all, err := SelectRecipients(keys, nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("empty patterns: %d keys, err %v", len(all), err)
	}

	got, err := SelectRecipients(keys, []string{"BOB@example.com"})
	if err != nil || len(got) != 1 || got[0] != b[0] {
		t.Fatalf("email match failed: %v", err)
	}

	fp := Describe(a)[0].Fingerprint
	got, err = SelectRecipients(keys, []string{"0x" + fp[len(fp)-16:]})
	if err != nil || len(got) != 1 || got[0] != a[0] {
		t.Fatalf("key id match failed: %v", err)
	}

	if _, err := SelectRecipients(keys, []string{"carol@example.com"}); err == nil {
		t.Fatal("expected error for unknown recipient")
	}
}

func TestDescribe(t *testing.T) {
	pub, _ := writeKeys(t, t.TempDir(), "alice", "alice@example.com", "", true)
	keys, _ := ReadKeyFile(pub)
	info := Describe(keys)[0]
	if info.Title() != "alice" || info.Email != "alice@example.com" || len(info.Fingerprint) != 40 {
		t.Fatalf("unexpected info %+v", info)
	}
	k := KeyInfo{Fingerprint: "D1C4F419627CE0472FDCE7DE1D0819B810C6E1F7"}
	if got, want := k.FormattedFingerprint(), "D1C4 F419 627C E047 2FDC  E7DE 1D08 19B8 10C6 E1F7"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestEncryptCanceled(t *testing.T) {
	dir := t.TempDir()
	pub, _ := writeKeys(t, dir, "alice", "alice@example.com", "", true)
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("data"), 0o600)
	dst := filepath.Join(dir, "a.gpg")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := EncryptFile(ctx, src, dst, Options{PublicKeyPath: pub})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(dst); statErr == nil {
		t.Fatal("partial output left behind")
	}
}

func TestDecryptRejectsUnencrypted(t *testing.T) {
	dir := t.TempDir()
	_, priv := writeKeys(t, dir, "alice", "alice@example.com", "", false)

	// 仅含字面数据包的 OpenPGP 消息（类似 gpg --store）。
	var buf bytes.Buffer
	w, err := packet.SerializeLiteral(nopCloser{&buf}, true, "a.txt", 0)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("plain"))
	w.Close()
	src := filepath.Join(dir, "plain.gpg")
	os.WriteFile(src, buf.Bytes(), 0o600)

	out := filepath.Join(dir, "out")
	if _, err := DecryptFile(context.Background(), src, out, Options{PrivateKeyPath: priv}); !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("err = %v, want ErrNotEncrypted", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output written for unencrypted input")
	}
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func TestCheckEncryptionKeys(t *testing.T) {
	e, err := openpgp.NewEntity("old", "", "old@example.com", &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		KeyLifetimeSecs: 1,
		Time:            func() time.Time { return time.Now().Add(-time.Hour) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckEncryptionKeys(openpgp.EntityList{e}); err == nil {
		t.Fatal("expired key accepted")
	}

	dir := t.TempDir()
	pub, _ := writeKeys(t, dir, "alice", "alice@example.com", "", false)
	keys, err := ReadKeyFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckEncryptionKeys(keys); err != nil {
		t.Fatal(err)
	}
}

// 拼接在一起的多个 armor 块（cat a.asc b.asc）要全部读出，
// 即使前一个文件末尾没有换行。
func TestReadKeysConcatenatedArmor(t *testing.T) {
	var all bytes.Buffer
	for _, name := range []string{"alice", "bob", "carol"} {
		e, err := openpgp.NewEntity(name, "", name+"@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
		if err != nil {
			t.Fatal(err)
		}
		// 不补换行：模拟末尾没有换行的文件直接拼接
		if err := writeMaybeArmored(&all, true, openpgp.PublicKeyType, e.Serialize); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := ReadKeys(all.Bytes())
	if err != nil || len(keys) != 3 {
		t.Fatalf("got %d keys, err=%v", len(keys), err)
	}
}

func TestArmorWithBOM(t *testing.T) {
	dir := t.TempDir()
	pub, priv := writeKeys(t, dir, "alice", "alice@example.com", "", true)
	for _, p := range []string{pub, priv} {
		data, _ := os.ReadFile(p)
		os.WriteFile(p, append(utf8BOM, data...), 0o600)
		if _, err := ReadKeyFile(p); err != nil {
			t.Fatalf("read key with BOM: %v", err)
		}
	}

	opts := Options{PublicKeyPath: pub, PrivateKeyPath: priv, Armor: true}
	src := filepath.Join(dir, "plain.txt")
	os.WriteFile(src, []byte("hello"), 0o600)
	enc := filepath.Join(dir, "plain.txt.asc")
	if err := EncryptFile(context.Background(), src, enc, opts); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(enc)
	os.WriteFile(enc, append(utf8BOM, data...), 0o600)
	dec := filepath.Join(dir, "out.txt")
	if _, err := DecryptFile(context.Background(), enc, dec, opts); err != nil {
		t.Fatalf("decrypt with BOM: %v", err)
	}
	if got, _ := os.ReadFile(dec); string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
}
