package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gpgbox/pkg/gpg"
)

// view 构建主界面，布局沿用系统小工具的习惯：上面是“文件”一行，
// 下面一条分隔线；底栏左侧是“设置…”与状态，右侧是操作按钮，默认按钮在最右。
// 整个窗口都可以拖入文件。它始终在主线程执行，不阻塞。
func (a *app) view(c *ui.Context) {
	t := windowThemeFor(c.Theme())
	c.SetTheme(t)

	var form, bottom ui.Element
	root := ui.Column(c).Fill().Padding(mainPad).Children(func() {
		form = ui.Form(c, func() {
			a.fileField(c, t)
		}).Shrink(0)

		// 窗口拉高时，多出的空间留在表单与底栏之间。
		ui.Spacer(c).MinHeight(mainMinGap)

		bottom = ui.Column(c).Gap(14).Shrink(0).Children(func() {
			ui.Divider(c)
			ui.Row(c).Gap(12).AlignItems(ui.Center).MinHeight(28).Children(func() {
				if iconButton(c, t, gearIcon, "偏好设置").Clicked() {
					a.openSettings()
				}
				a.statusArea(c, t)
				a.actionButtons(c)
			})
		})
	})

	if a.working {
		a.dragOver = false
	} else {
		a.dragOver = root.FileDragOver()
		if files := root.DroppedFiles(); len(files) > 0 {
			a.acceptFile(files[0])
		}
	}

	a.aboutModal(c)
	a.fitMainMin(c, form, bottom)
}

const (
	mainWidth    = 520
	mainMinWidth = 440
	mainPad      = 20
	mainMinGap   = 20
	// mainBaseHeight 是主界面内容的自然高度，作为窗口初始内容区高度。
	// 由 TestMainBaseHeight 校验。
	mainBaseHeight = 150
)

// mainNaturalHeight 由上一帧的布局算出主界面内容需要的高度：
// 表单 + 最小间距 + 底栏 + 上下内边距。
func mainNaturalHeight(form, bottom ui.Element) int {
	fb, bb := form.LayoutBounds(), bottom.LayoutBounds()
	if fb.H == 0 || bb.H == 0 {
		return 0 // 首帧还没有布局
	}
	return int(fb.H+bb.H+0.999) + mainMinGap + 2*mainPad
}

// fitMainMin 让主窗口的最小高度跟随内容（例如错误信息换行时）。
func (a *app) fitMainMin(c *ui.Context, form, bottom ui.Element) {
	h := mainNaturalHeight(form, bottom)
	a.mainNaturalH = h
	fitWindowMin(c, a.win, mainMinWidth, h, &a.mainMin)
}

// fileField 是“文件”一行：只读路径框与“选择…”，下方是大小或拖放提示。
func (a *app) fileField(c *ui.Context, t *ui.Theme) {
	desc := "也可以把文件拖到窗口中"
	name := ""
	if a.inputFile != "" {
		// 路径过长时输入框只露出开头，所以框里只放文件名，目录放在下方。
		name = filepath.Base(a.inputFile)
		desc = formatSize(a.inputSize) + " · " + shortDir(a.inputFile)
		if looksEncrypted(a.inputFile) {
			desc += " · OpenPGP 加密文件"
		}
	}
	ui.Field(c, "文件:", func() {
		ui.Column(c).Gap(4).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				in := ui.TextInput(c, &name).ReadOnly(true).
					Placeholder("选择要加密或解密的文件").Background(paletteFor(t).input).Grow(1)
				if a.dragOver {
					in.Border(1, t.Accent)
				}
				if dialogButton(c, "选择…", false, a.working).Clicked() {
					a.chooseInputFile()
				}
			})
			// 单行显示，目录过长时省略，不让窗口高度跟着变化。
			ui.Text(c, desc).FontSize(11).TextColor(t.TextMuted).SingleLine()
		})
	})
}

// statusArea 是底栏中间的状态：进度、结果或失败原因，结果后附带导出操作。
func (a *app) statusArea(c *ui.Context, t *ui.Theme) {
	ui.Row(c).Grow(1).Gap(6).AlignItems(ui.Center).Children(func() {
		if a.working {
			ui.Spinner(c).Label("处理中")
			ui.Text(c, fmt.Sprintf("正在%s… %d%%", a.action, int(a.progress*100))).
				FontSize(12).TextColor(t.TextMuted)
			return
		}
		if a.status == "" {
			if !a.keysConfigured() {
				ui.Text(c, "尚未配置密钥").FontSize(12).TextColor(t.Warning)
			}
			return
		}
		color, msg := t.TextMuted, a.status
		switch a.statusKind {
		case statusSuccess:
			color, msg = t.Success, "✓ "+msg
		case statusError:
			color = t.Danger
		}
		// 过长时省略，完整内容放在悬停提示里。错误可占两行，其余只占一行。
		text := ui.Text(c, msg).FontSize(12).TextColor(color).Shrink(1).Tooltip(msg)
		if a.statusKind == statusError {
			text.Wrap().MaxLines(2)
		} else {
			text.SingleLine()
		}
		if !a.hasResult() {
			return
		}
		if a.exported == "" {
			if linkButton(c, t, "导出…").Clicked() {
				a.exportResult()
			}
			return
		}
		if linkButton(c, t, revealLabel()).Clicked() {
			mygo.Shell.ShowItemInFolder(a.exported)
		}
	})
}

// actionButtons 是右下角的按钮。处理中只有“停止”；否则是“加密”“解密”，
// 按扩展名猜出的操作作为默认按钮放在最右。
func (a *app) actionButtons(c *ui.Context) {
	ui.Row(c).Gap(10).Shrink(0).Children(func() {
		if a.working {
			if dialogButton(c, "停止", false, false).Clicked() {
				a.stopAction()
			}
			return
		}
		primary, other := gpg.Encrypt, gpg.Decrypt
		if looksEncrypted(a.inputFile) {
			primary, other = gpg.Decrypt, gpg.Encrypt
		}
		noFile := a.inputFile == ""
		if dialogButton(c, other.String(), false, noFile).Clicked() {
			a.startAction(other)
		}
		if dialogButton(c, primary.String(), true, noFile).Clicked() {
			a.startAction(primary)
		}
	})
}

// dialogButton 是与设置窗口一致的标准按钮；primary 为默认按钮（强调色）。
func dialogButton(c *ui.Context, label string, primary, disabled bool) ui.Element {
	var b ui.Element
	if primary {
		b = ui.PrimaryButton(c, label)
	} else {
		b = ui.Button(c, label)
	}
	return b.MinWidth(80).Padding(2.5, 10).Radius(6).Disabled(disabled)
}

// iconButton 是无边框的图标按钮（同 excel-translator 的设置入口）：
// 灰色小图标，悬停或按下时淡淡高亮。label 供辅助技术朗读，并作为悬停提示。
func iconButton(c *ui.Context, t *ui.Theme, icon *ui.SVG, label string) ui.Element {
	b := ui.ButtonBase(c).Size(20, 20).Radius(t.Radius).
		Label(label).Tooltip(label).
		Children(func() {
			ui.Icon(c, icon).Size(12, 12).TextColor(t.TextMuted)
		})
	pal := paletteFor(t)
	switch {
	case b.Pressed():
		b.Background(pal.wash(0.14))
	case b.Hovered():
		b.Background(pal.wash(0.08))
	}
	return b
}

// linkButton 是状态行里的文字按钮，用强调色表示可点击。
func linkButton(c *ui.Context, t *ui.Theme, label string) ui.Element {
	b := ui.ButtonBase(c).Padding(1, 4).Radius(4).Label(label).Children(func() {
		ui.Text(c, label).FontSize(12).TextColor(t.Accent)
	})
	pal := paletteFor(t)
	switch {
	case b.Pressed():
		b.Background(pal.wash(0.14))
	case b.Hovered():
		b.Background(pal.wash(0.08))
	}
	return b
}

// revealLabel 是“在文件管理器中显示”在各平台上的叫法。
func revealLabel() string {
	switch runtime.GOOS {
	case "darwin":
		return "在 Finder 中显示"
	case "windows":
		return "在资源管理器中显示"
	}
	return "打开所在文件夹"
}

// shortDir 返回文件所在目录，主目录缩写为 ~。
func shortDir(path string) string {
	dir := filepath.Dir(path)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if dir == home {
			return "~"
		}
		if rel, ok := strings.CutPrefix(dir, home+string(filepath.Separator)); ok {
			return filepath.Join("~", rel)
		}
	}
	return dir
}
