package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/egoist/mygo/ui"

	"gpgbox/pkg/config"
	"gpgbox/pkg/gpg"
)

func newTestApp(t *testing.T) (*app, *[]string) {
	t.Helper()
	a := newApp(nil)
	a.keysDir = t.TempDir() // 不碰真实的配置目录
	var alerts []string
	a.alert = func(title, message string) { alerts = append(alerts, title) }
	a.presentSettings = func() {}
	a.async = func(fn func()) { fn() }
	return a, &alerts
}

func TestActionFlow(t *testing.T) {
	a, alerts := newTestApp(t)
	exported := make(chan string, 4)
	a.saveDialog = func(p string) (string, error) { exported <- p; return "", nil }

	// 未选择文件时不开始
	a.startAction(gpg.Encrypt)
	if a.working || len(*alerts) != 1 {
		t.Fatalf("started without file: working=%v alerts=%v", a.working, *alerts)
	}

	a.acceptFile(t.TempDir()) // 目录不接受
	if a.inputFile != "" || len(*alerts) != 2 {
		t.Fatalf("directory accepted: %q", a.inputFile)
	}

	file := filepath.Join(t.TempDir(), "doc.txt")
	os.WriteFile(file, []byte("x"), 0o600)
	a.acceptFile(file)
	if a.inputFile != file {
		t.Fatalf("input=%q", a.inputFile)
	}

	// 未配置公钥时不开始
	a.startAction(gpg.Encrypt)
	if a.working || len(*alerts) != 3 {
		t.Fatalf("started without key: working=%v", a.working)
	}

	// 模拟一次运行：过期结果被丢弃，完成后自动弹出导出
	a.working, a.runID = true, 5
	a.finishAction(4, gpg.Result{Action: gpg.Encrypt}, nil)
	if !a.working {
		t.Fatal("stale result applied")
	}
	a.finishAction(5, gpg.Result{Action: gpg.Encrypt, Output: "x"}, nil)
	if a.working || a.statusKind != statusSuccess || a.progress != 1 || !a.hasResult() {
		t.Fatalf("after success: working=%v status=%q progress=%v", a.working, a.status, a.progress)
	}
	select {
	case p := <-exported:
		if filepath.Base(p) != "doc.txt.gpg" {
			t.Fatalf("export default path = %q", p)
		}
	case <-time.After(time.Second):
		t.Fatal("save dialog not shown after success")
	}

	// 重新选择文件清除上次结果
	a.acceptFile(file)
	if a.hasResult() || a.status != "" || a.progress != 0 {
		t.Fatal("acceptFile did not clear previous result")
	}

	// 失败显示错误，停止显示已停止
	a.working, a.runID = true, 7
	a.finishAction(7, gpg.Result{Action: gpg.Decrypt}, errors.New("boom"))
	if a.statusKind != statusError || a.status != "解密失败: boom" {
		t.Fatalf("status=%q", a.status)
	}
	a.working, a.runID = true, 8
	a.stopAction()
	if a.working || a.status != "已停止" {
		t.Fatalf("after stop: working=%v status=%q", a.working, a.status)
	}
	a.finishAction(8, gpg.Result{Action: gpg.Encrypt, Output: "x"}, nil)
	if a.hasResult() {
		t.Fatal("result after stop applied")
	}

	// 处理中不接受新文件
	a.working = true
	other := filepath.Join(t.TempDir(), "other.txt")
	os.WriteFile(other, []byte("y"), 0o600)
	a.acceptFile(other)
	if a.inputFile != file {
		t.Fatal("file accepted while working")
	}
}

func TestSuggestedName(t *testing.T) {
	enc := gpg.Result{Action: gpg.Encrypt}
	dec := gpg.Result{Action: gpg.Decrypt}
	cases := []struct {
		input string
		res   gpg.Result
		want  string
	}{
		{"/a/report.xlsx", enc, "report.xlsx.gpg"},
		{"/a/report.xlsx", gpg.Result{Action: gpg.Encrypt, Armor: true}, "report.xlsx.asc"},
		{"/a/report.xlsx.gpg", dec, "report.xlsx"},
		{"/a/report.PGP", dec, "report"},
		{"/a/blob.bin", gpg.Result{Action: gpg.Decrypt, FileName: "orig.csv"}, "orig.csv"},
		{"/a/blob.bin", gpg.Result{Action: gpg.Decrypt, FileName: "../../evil"}, "evil"},
		{"/a/blob.bin", dec, "blob.bin.decrypted"},
	}
	for _, c := range cases {
		if got := suggestedName(c.input, c.res); got != c.want {
			t.Errorf("suggestedName(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

func TestFormatSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1536: "1.5 KB", 5 << 20: "5.0 MB", 3 << 30: "3.0 GB"} {
		if got := formatSize(n); got != want {
			t.Errorf("formatSize(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestSaveSettingsValidates(t *testing.T) {
	a, _ := newTestApp(t)
	var saved *config.AppConfig
	a.saveConfigFn = func(c *config.AppConfig) error { saved = c; return nil }

	a.openSettings()
	a.settingsPub = keySlot{data: []byte("junk")}
	a.settingsDraft.Armor = true
	a.saveSettings()
	if saved != nil || a.settingsError == "" {
		t.Fatal("invalid key should not be saved")
	}
	if a.cfg.GPG.Armor || a.keysConfigured() {
		t.Fatal("cfg or keys changed on failed save")
	}
	if data, _ := config.ReadKey(a.keysDir, false); data != nil {
		t.Fatal("invalid key written")
	}

	a.settingsPub = keySlot{}
	a.saveSettings()
	if saved == nil || a.settingsError != "" {
		t.Fatalf("save failed: %q", a.settingsError)
	}
	if !a.cfg.GPG.Armor || len(a.cfg.GPG.Recipients) != 0 {
		t.Fatalf("cfg not updated: %+v", a.cfg.GPG)
	}
}

func TestStopRemovesTempDir(t *testing.T) {
	a, _ := newTestApp(t)
	a.saveDialog = func(string) (string, error) { return "", nil }

	dir := t.TempDir()
	e, err := openpgp.NewEntity("alice", "", "alice@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var pub bytes.Buffer
	if err := e.Serialize(&pub); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteKey(a.keysDir, false, pub.Bytes()); err != nil {
		t.Fatal(err)
	}
	a.refreshKeys()

	src := filepath.Join(dir, "big.bin")
	os.WriteFile(src, make([]byte, 8<<20), 0o600)
	a.acceptFile(src)

	a.startAction(gpg.Encrypt)
	tempDir := a.tempDir
	if tempDir == "" {
		t.Fatal("no temp dir")
	}
	a.stopAction()
	a.jobs.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(tempDir); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("temp dir left behind after stop")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCopyFilePrivateAndAtomic(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	os.WriteFile(src, []byte("secret"), 0o600)
	os.WriteFile(dst, []byte("old"), 0o644)

	if err := copyFile(src, dst); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dst)
	info, _ := os.Stat(dst)
	if string(data) != "secret" || info.Mode().Perm() != 0o600 {
		t.Fatalf("dst = %q perm %o", data, info.Mode().Perm())
	}

	// 源文件不存在时不影响已有目标文件。
	if err := copyFile(filepath.Join(dir, "missing"), dst); err == nil {
		t.Fatal("expected error")
	}
	if data, _ := os.ReadFile(dst); string(data) != "secret" {
		t.Fatalf("dst clobbered: %q", data)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("temp files left: %v", entries)
	}
}

func TestKeysMismatch(t *testing.T) {
	a, _ := newTestApp(t)
	a.openSettings()
	if a.keysMismatch() {
		t.Fatal("mismatch without keys")
	}
	a.settingsPub = keySlot{keys: []gpg.KeyInfo{{Fingerprint: "AAAA"}, {Fingerprint: "BBBB"}}}
	a.settingsSel = []bool{true, true}
	if a.keysMismatch() {
		t.Fatal("mismatch with only a public key")
	}
	a.settingsPriv = keySlot{keys: []gpg.KeyInfo{{Fingerprint: "BBBB"}}}
	if a.keysMismatch() {
		t.Fatal("same pair reported as mismatch")
	}
	// 只加密给 AAAA 时，BBBB 的私钥解不开
	a.settingsSel = []bool{true, false}
	if !a.keysMismatch() {
		t.Fatal("mismatch with unselected key not reported")
	}
	a.settingsSel = []bool{true, true}

	a.settingsPriv = keySlot{keys: []gpg.KeyInfo{{Fingerprint: "CCCC"}}}
	if !a.keysMismatch() {
		t.Fatal("mismatch not reported")
	}
	tt := ui.NewTester(a.settingsView, 560, settingsBaseHeight)
	tt.Frame()
	if !tt.HasText("公钥与私钥不是同一对，用此公钥加密的文件无法用此私钥解密。") {
		t.Fatalf("texts = %q", tt.Texts())
	}
}

func TestImportKey(t *testing.T) {
	e, err := openpgp.NewEntity("alice", "工作", "alice@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var pub, sec bytes.Buffer
	if err := e.Serialize(&pub); err != nil {
		t.Fatal(err)
	}
	if err := e.SerializePrivate(&sec, nil); err != nil {
		t.Fatal(err)
	}
	fp := gpg.Describe(openpgp.EntityList{e})[0].Fingerprint

	// 解析结果
	for _, c := range []struct {
		data    []byte
		private bool
		wantID  string
		wantErr string
	}{
		{pub.Bytes(), false, "alice (工作) <alice@example.com>", ""},
		{sec.Bytes(), true, "alice (工作) <alice@example.com>", ""},
		{pub.Bytes(), true, "", "文件中没有私钥（可能选成了公钥）"},
		{[]byte("hello"), false, "", "不是有效的 OpenPGP 密钥文件"},
	} {
		got := parseKeySlot(c.data, c.private)
		if got.identity != c.wantID || got.err != c.wantErr || (c.wantErr == "") != (got.data != nil) {
			t.Errorf("parseKeySlot(private=%v) = %+v", c.private, got)
		}
	}

	a, _ := newTestApp(t)
	a.saveConfigFn = func(*config.AppConfig) error { return nil }
	a.openSettings()

	// 导入成功
	a.applyImportedKey(&a.settingsPub, parseKeySlot(pub.Bytes(), false))
	if a.settingsPub.identity != "alice (工作) <alice@example.com>" {
		t.Fatalf("slot = %+v", a.settingsPub)
	}

	// 导入无效文件：保留原有密钥，原因显示在底栏，窗口高度不变
	tt := ui.NewTester(a.settingsView, 560, settingsBaseHeight)
	tt.Frame()
	a.applyImportedKey(&a.settingsPriv, parseKeySlot(pub.Bytes(), true))
	tt.Frame()
	tt.Frame()
	if a.settingsPriv.data != nil || !tt.HasText("导入私钥失败：文件中没有私钥（可能选成了公钥）") {
		t.Fatalf("after bad import: slot=%+v texts=%q", a.settingsPriv, tt.Texts())
	}
	if a.settingsFitH != settingsBaseHeight {
		t.Fatalf("height changed to %d", a.settingsFitH)
	}

	// 保存：写入固定位置，主窗口随之认为已配置
	a.applyImportedKey(&a.settingsPriv, parseKeySlot(sec.Bytes(), true))
	if a.keysConfigured() {
		t.Fatal("keys configured before save")
	}
	a.saveSettings()
	if a.settingsError != "" {
		t.Fatal(a.settingsError)
	}
	if got, _ := config.ReadKey(a.keysDir, false); !bytes.Equal(got, pub.Bytes()) {
		t.Fatal("public key not saved")
	}
	if !a.haveKeys.public || !a.haveKeys.private || a.gpgOptions().PrivateKeyPath != config.KeyFile(a.keysDir, true) {
		t.Fatalf("haveKeys=%+v opts=%+v", a.haveKeys, a.gpgOptions())
	}

	// 重新打开设置读出已导入的密钥；移除并保存后删除文件
	a.openSettings()
	if len(a.settingsPub.keys) != 1 || a.settingsPub.keys[0].Fingerprint != fp {
		t.Fatalf("reopened slot = %+v", a.settingsPub)
	}
	tt = ui.NewTester(a.settingsView, 560, settingsBaseHeight)
	tt.Frame()
	if err := tt.Click("移除"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	a.saveSettings()
	if got, _ := config.ReadKey(a.keysDir, false); got != nil || a.haveKeys.public {
		t.Fatalf("public key not removed: %q %+v", got, a.haveKeys)
	}
}

// newTestKey 生成一把测试用的密钥，返回公钥与私钥的序列化数据。
func newTestKey(t *testing.T, name, email string) (pub, sec []byte, fp string) {
	t.Helper()
	e, err := openpgp.NewEntity(name, "", email, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var p, s bytes.Buffer
	if err := e.Serialize(&p); err != nil {
		t.Fatal(err)
	}
	if err := e.SerializePrivate(&s, nil); err != nil {
		t.Fatal(err)
	}
	return p.Bytes(), s.Bytes(), gpg.Describe(openpgp.EntityList{e})[0].Fingerprint
}

func TestRecipientSelection(t *testing.T) {
	alicePub, _, aliceFP := newTestKey(t, "alice", "alice@corp.com")
	malicePub, _, _ := newTestKey(t, "malice", "malice@corp.com")
	both := append(append([]byte(nil), alicePub...), malicePub...)

	a, _ := newTestApp(t)
	a.saveConfigFn = func(*config.AppConfig) error { return nil }
	a.openSettings()

	// 未导入或单个公钥：隐藏“加密公钥”，导入前后窗口高度不变
	tt := ui.NewTester(a.settingsView, 560, settingsBaseHeight)
	tt.Frame()
	if tt.HasText("加密公钥:") {
		t.Fatal("recipient list shown without keys")
	}
	a.applyImportedKey(&a.settingsPub, parseKeySlot(alicePub, false))
	tt.Frame()
	tt.Frame()
	if tt.HasText("加密公钥:") {
		t.Fatal("recipient list shown for a single key")
	}
	if a.settingsFitH != settingsBaseHeight {
		t.Fatalf("height after importing one key = %d, want %d", a.settingsFitH, settingsBaseHeight)
	}

	// 多个公钥：列出全部并默认全选，全选时不记录收件人
	a.applyImportedKey(&a.settingsPub, parseKeySlot(both, false))
	tt.Frame()
	for _, s := range []string{"加密公钥:", "alice <alice@corp.com>", "malice <malice@corp.com>"} {
		if !tt.HasText(s) {
			t.Fatalf("missing %q in %q", s, tt.Texts())
		}
	}
	if got := a.draftConfig().GPG.Recipients; len(got) != 0 {
		t.Fatalf("all selected: recipients = %v", got)
	}

	// 只勾选 alice：记录完整指纹，不会因“包含 alice”误选 malice
	if err := tt.Click("malice <malice@corp.com>"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if got := a.draftConfig().GPG.Recipients; !reflect.DeepEqual(got, []string{aliceFP}) {
		t.Fatalf("recipients = %v, want [%s]", got, aliceFP)
	}
	a.saveSettings()
	if a.settingsError != "" || !reflect.DeepEqual(a.cfg.GPG.Recipients, []string{aliceFP}) {
		t.Fatalf("saved: err=%q recipients=%v", a.settingsError, a.cfg.GPG.Recipients)
	}
	keys, _ := gpg.ReadKeys(both)
	if to, err := gpg.SelectRecipients(keys, a.cfg.GPG.Recipients); err != nil || len(to) != 1 {
		t.Fatalf("fingerprint recipient matched %d keys: %v", len(to), err)
	}

	// 重新打开：恢复勾选状态
	a.openSettings()
	if !reflect.DeepEqual(a.settingsSel, []bool{true, false}) {
		t.Fatalf("reopened selection = %v", a.settingsSel)
	}

	// 一个都不选：不能保存
	a.settingsSel = []bool{false, false}
	a.saveSettings()
	if a.settingsError != "请至少选择一个加密公钥" {
		t.Fatalf("err = %q", a.settingsError)
	}

	// 手动填写的邮箱也能对应到勾选
	a.cfg.GPG.Recipients = []string{"malice@corp.com"}
	a.openSettings()
	if !reflect.DeepEqual(a.settingsSel, []bool{false, true}) || a.settingsError != "" {
		t.Fatalf("email selection = %v err=%q", a.settingsSel, a.settingsError)
	}

	// 匹配不到：全选并提示
	a.cfg.GPG.Recipients = []string{"nobody@corp.com"}
	a.openSettings()
	if !reflect.DeepEqual(a.settingsSel, []bool{true, true}) || a.settingsError == "" {
		t.Fatalf("unmatched selection = %v err=%q", a.settingsSel, a.settingsError)
	}
}

func TestCancelDuringSaveWritesNothing(t *testing.T) {
	a, _ := newTestApp(t)
	saved := false
	a.saveConfigFn = func(*config.AppConfig) error { saved = true; return nil }
	var pending func()
	a.async = func(fn func()) { pending = fn }

	pub, _, _ := newTestKey(t, "alice", "alice@example.com")
	a.openSettings()
	a.settingsPub = parseKeySlot(pub, false)
	a.saveSettings()
	a.settingsGen++ // 校验期间关闭设置窗口（同 OnClosed）
	pending()

	if saved {
		t.Fatal("config saved after cancel")
	}
	if data, _ := config.ReadKey(a.keysDir, false); data != nil {
		t.Fatal("key written after cancel")
	}
}

func TestCommitSettingsRollsBack(t *testing.T) {
	dir := t.TempDir()
	if err := config.WriteKey(dir, false, []byte("OLDPUB")); err != nil {
		t.Fatal(err)
	}
	fail := func(*config.AppConfig) error { return errors.New("boom") }
	if err := commitSettings(dir, []byte("NEWPUB"), []byte("NEWPRIV"), &config.AppConfig{}, fail); err == nil {
		t.Fatal("expected error")
	}
	if data, _ := config.ReadKey(dir, false); string(data) != "OLDPUB" {
		t.Fatalf("public key = %q, want restored", data)
	}
	if data, _ := config.ReadKey(dir, true); data != nil {
		t.Fatalf("private key = %q, want removed", data)
	}
}

func TestSuggestedNameRejectsDotDot(t *testing.T) {
	if got := suggestedName("/tmp/blob", gpg.Result{Action: gpg.Decrypt, FileName: ".."}); got != "blob.decrypted" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanupStaleTemp(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	old, _ := os.MkdirTemp("", tempPrefix)
	fresh, _ := os.MkdirTemp("", tempPrefix)
	past := time.Now().Add(-2 * staleTempAge)
	os.Chtimes(old, past, past)
	cleanupStaleTemp(time.Now())
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("stale dir not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh dir removed")
	}
}

func TestSaveSettingsChecksPassphrase(t *testing.T) {
	a, _ := newTestApp(t)
	saved := false
	a.saveConfigFn = func(*config.AppConfig) error { saved = true; return nil }

	e, err := openpgp.NewEntity("alice", "", "alice@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.EncryptPrivateKeys([]byte("right"), nil); err != nil {
		t.Fatal(err)
	}
	var sec bytes.Buffer
	if err := e.SerializePrivateWithoutSigning(&sec, nil); err != nil {
		t.Fatal(err)
	}

	a.openSettings()
	a.settingsPriv = parseKeySlot(sec.Bytes(), true)
	for _, tc := range []struct{ pass, want string }{
		{"", gpg.ErrPassphraseRequired.Error()},
		{"wrong", gpg.ErrWrongPassphrase.Error()},
	} {
		a.settingsDraft.Passphrase = tc.pass
		a.saveSettings()
		if saved || a.settingsError != tc.want {
			t.Fatalf("pass %q: saved=%v err=%q", tc.pass, saved, a.settingsError)
		}
		if data, _ := config.ReadKey(a.keysDir, true); data != nil {
			t.Fatalf("pass %q: private key written", tc.pass)
		}
	}

	a.settingsDraft.Passphrase = "right"
	a.saveSettings()
	if !saved || a.settingsError != "" || a.cfg.GPG.Passphrase != "right" {
		t.Fatalf("correct passphrase: saved=%v err=%q", saved, a.settingsError)
	}
}
