package main

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gpgbox/pkg/gpg"
)

// TestMainView 渲染主界面的各个状态，检查关键文字与按钮。
// 设置 GPGBOX_SNAPSHOT_DIR 时把每个状态的画面写成 PNG，便于人工检查。
func TestMainView(t *testing.T) {
	a, _ := newTestApp(t)
	a.saveDialog = func(string) (string, error) { return "", nil }
	tt := ui.NewTesterWith(a.view, mainWidth, mainBaseHeight, ui.TesterOptions{Dark: os.Getenv("GPGBOX_SNAPSHOT_DIR") != ""})
	snap := func(name string) {
		dir := os.Getenv("GPGBOX_SNAPSHOT_DIR")
		if dir == "" {
			return
		}
		f, err := os.Create(filepath.Join(dir, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		png.Encode(f, tt.Image())
	}
	expect := func(texts ...string) {
		t.Helper()
		for _, s := range texts {
			if !tt.HasText(s) {
				t.Errorf("missing %q in %q", s, tt.Texts())
			}
		}
	}
	gone := func(texts ...string) {
		t.Helper()
		for _, s := range texts {
			if tt.HasText(s) {
				t.Errorf("unexpected %q in %q", s, tt.Texts())
			}
		}
	}

	disabled := func(label string, want bool) {
		t.Helper()
		info, ok := tt.AccessByRole(ui.RoleButton, label)
		if !ok {
			t.Fatalf("button %q not found", label)
		}
		if info.Disabled != want {
			t.Errorf("%q disabled = %v, want %v", label, info.Disabled, want)
		}
	}

	// 未选文件、未配置密钥
	expect("文件:", "选择…", "也可以把文件拖到窗口中", "尚未配置密钥")
	if _, ok := tt.AccessByRole(ui.RoleButton, "偏好设置"); !ok {
		t.Error("settings icon button not found")
	}
	disabled("加密", true)
	disabled("解密", true)
	gone("停止")
	snap("1-empty")

	// 选中看起来已加密的文件
	a.haveKeys.public, a.haveKeys.private = true, true
	file := filepath.Join(t.TempDir(), "report.xlsx.gpg")
	os.WriteFile(file, []byte("x"), 0o600)
	a.acceptFile(file)
	tt.Frame()
	expect("· OpenPGP 加密文件")
	gone("尚未配置密钥")
	disabled("加密", false)
	disabled("解密", false)
	if enc, _ := tt.Find("加密"); true {
		if dec, _ := tt.Find("解密"); dec.X < enc.X {
			t.Errorf("默认按钮“解密”应在最右: enc=%v dec=%v", enc, dec)
		}
	}
	snap("2-selected")

	// 处理中只有进度与“停止”
	a.working, a.action, a.progress = true, gpg.Decrypt, 0.45
	tt.Frame()
	expect("正在解密… 45%", "停止")
	for _, b := range []string{"加密", "解密"} {
		if _, ok := tt.AccessByRole(ui.RoleButton, b); ok {
			t.Errorf("button %q shown while working", b)
		}
	}
	disabled("选择…", true)
	snap("3-working")

	if err := tt.Click("停止"); err != nil {
		t.Fatal(err)
	}
	expect("已停止", "解密")

	// 完成：结果与导出
	a.working, a.runID = true, a.runID+1
	a.finishAction(a.runID, gpg.Result{Action: gpg.Decrypt, Duration: 1234 * time.Millisecond, Output: "x"}, nil)
	tt.Frame()
	expect("✓ 解密完成，耗时 1.23 秒", "导出…")
	gone(revealLabel())
	a.exported, a.status = "/tmp/report.xlsx", "已导出到 report.xlsx"
	tt.Frame()
	expect("✓ 已导出到 report.xlsx", revealLabel())
	snap("4-done")

	// 失败：原因显示在左下角，可直接重试
	a.working, a.runID = true, a.runID+1
	a.finishAction(a.runID, gpg.Result{Action: gpg.Decrypt}, gpg.ErrWrongPassphrase)
	tt.Frame()
	expect("解密失败: 私钥密码错误")
	disabled("解密", false)
	snap("5-error")
}

func TestSettingsView(t *testing.T) {
	a, _ := newTestApp(t)
	a.openSettings()
	tt := ui.NewTester(a.settingsView, 560, 460)
	for _, s := range []string{"密钥", "公钥:", "私钥:", "私钥密码:", "输出格式:", "保存", "取消"} {
		if !tt.HasText(s) {
			t.Errorf("missing %q in %q", s, tt.Texts())
		}
	}
	if dir := os.Getenv("GPGBOX_SNAPSHOT_DIR"); dir != "" {
		f, _ := os.Create(filepath.Join(dir, "6-settings.png"))
		png.Encode(f, tt.Image())
		f.Close()
	}
}

// TestSettingsBaseHeight 校验设置窗口的初始高度恰好容纳内容，
// 显示、换行或清除提示时高度都不变。
func TestSettingsBaseHeight(t *testing.T) {
	a, _ := newTestApp(t)
	a.openSettings()
	tt := ui.NewTester(a.settingsView, 560, 900)
	tt.Frame()
	if a.settingsFitH != settingsBaseHeight {
		t.Fatalf("natural height = %d, settingsBaseHeight = %d", a.settingsFitH, settingsBaseHeight)
	}

	// 在自然高度下按钮完整可见，且不被挤压
	tt.SetSize(560, settingsBaseHeight)
	tt.Frame()
	if r, ok := tt.Find("保存"); !ok || r.Y+r.H > float32(settingsBaseHeight-settingsPadding) {
		t.Fatalf("保存 clipped at natural height: %+v", r)
	}

	// 提示出现、换行或消失时，高度都不变
	for _, msg := range []string{
		"私钥密码错误",
		"公钥 msm-cargo20230628 (カーゴスタッフ連携ファイル暗号用) 没有可用的加密密钥，可能已过期或被吊销，请重新导入公钥文件",
		"",
	} {
		a.settingsError = msg
		tt.Frame()
		tt.Frame()
		if a.settingsFitH != settingsBaseHeight {
			t.Fatalf("height with message %q = %d, want %d", msg, a.settingsFitH, settingsBaseHeight)
		}
	}
	a.settingsPub = keySlot{keys: []gpg.KeyInfo{{Fingerprint: "A"}}}
	a.settingsPriv = keySlot{keys: []gpg.KeyInfo{{Fingerprint: "B"}}}
	tt.Frame()
	tt.Frame()
	if a.settingsFitH != settingsBaseHeight {
		t.Fatalf("height with mismatch warning = %d", a.settingsFitH)
	}
}

// TestMainBaseHeight 校验主窗口的初始高度恰好容纳内容；窗口拉高或压矮时
// 测得的自然高度不变（用于设置最小高度）；错误信息换行时也放得下。
func TestMainBaseHeight(t *testing.T) {
	a, _ := newTestApp(t)
	a.haveKeys.public = true
	file := filepath.Join(t.TempDir(), "report.xlsx")
	os.WriteFile(file, []byte("x"), 0o600)
	a.acceptFile(file)

	tt := ui.NewTester(a.view, 500, mainBaseHeight)
	tt.Frame()
	if a.mainNaturalH != mainBaseHeight {
		t.Fatalf("natural height = %d, mainBaseHeight = %d", a.mainNaturalH, mainBaseHeight)
	}
	if r, ok := tt.Find("加密"); !ok || r.Y+r.H > float32(mainBaseHeight-mainPad) {
		t.Fatalf("加密 clipped at natural height: %+v", r)
	}

	for _, h := range []int{900, 200} {
		tt.SetSize(mainMinWidth, h)
		tt.Frame()
		tt.Frame()
		if a.mainNaturalH != mainBaseHeight {
			t.Fatalf("natural height at window height %d = %d, want %d", h, a.mainNaturalH, mainBaseHeight)
		}
	}

	// 各个状态都放得下，不改变自然高度
	a.working, a.action = true, gpg.Encrypt
	tt.Frame()
	tt.Frame()
	if a.mainNaturalH != mainBaseHeight {
		t.Fatalf("natural height while working = %d", a.mainNaturalH)
	}
	a.working = false
	a.setStatus(statusInfo, "已停止")
	tt.Frame()
	tt.Frame()
	if a.mainNaturalH != mainBaseHeight {
		t.Fatalf("natural height with one-line status = %d", a.mainNaturalH)
	}

	a.setStatus(statusError, "加密失败: 公钥 Alice Example (工作) 没有可用的加密密钥，可能已过期或被吊销，请重新导入公钥文件后再试")
	tt.Frame()
	tt.Frame()
	if a.mainNaturalH < mainBaseHeight {
		t.Fatalf("natural height with wrapped error = %d, want >= %d", a.mainNaturalH, mainBaseHeight)
	}
}
