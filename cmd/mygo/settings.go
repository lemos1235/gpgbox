package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"slices"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gpgbox/pkg/config"
	"gpgbox/pkg/gpg"
)

// openSettings 从当前配置拷贝一份草稿并打开偏好设置窗口，取消时直接丢弃。
func (a *app) openSettings() {
	a.settingsDraft = a.cfg.GPG
	a.settingsDraft.Recipients = append([]string(nil), a.cfg.GPG.Recipients...)
	a.settingsError = ""
	a.settingsGen++
	a.settingsPub = a.loadKeySlot(false)
	a.settingsPriv = a.loadKeySlot(true)
	for _, slot := range []*keySlot{&a.settingsPub, &a.settingsPriv} {
		if slot.err != "" {
			a.settingsError, slot.err = slot.err, ""
		}
	}
	a.settingsSel = a.recipientSelection(a.cfg.GPG.Recipients)

	if a.presentSettings != nil {
		a.presentSettings()
		return
	}
	a.showSettingsWindow()
}

// showSettingsWindow 打开偏好设置窗口，已在显示时只聚焦。
func (a *app) showSettingsWindow() {
	if a.settingsWin != nil && !a.settingsWin.IsDestroyed() {
		a.settingsWin.Show()
		a.settingsWin.Focus()
		return
	}

	win := mygo.NewWindow(mygo.WindowOptions{
		Title: "偏好设置",
		// 尺寸指内容区，不含标题栏；最小高度随内容设置（见 fitSettingsHeight）。
		UseContentSize: true,
		Width:          560,
		Height:         settingsBaseHeight,
		MinWidth:       settingsMinWidth,
		MinHeight:      settingsBaseHeight,
		Content:        ui.View(a.settingsView),
	})
	a.settingsWin = win
	a.settingsFitH = 0
	a.settingsMin = [2]int{}
	win.OnClosed(func() {
		if a.settingsWin == win {
			a.settingsWin = nil
		}
		// 让进行中的检查或保存作废。
		a.settingsGen++
		a.settingsBusy = false
		a.settingsError = ""
	})
}

func (a *app) settingsView(c *ui.Context) {
	t := windowThemeFor(c.Theme())
	c.SetTheme(t)
	pal := paletteFor(t)

	var body, buttons ui.Element
	ui.Column(c).Fill().Padding(settingsPadding).Gap(settingsGap).Children(func() {
		body = ui.Column(c).Gap(settingsGap).Children(func() {
			ui.Form(c, func() {
				a.settingsSection(c, "密钥", func() {
					ui.Field(c, "公钥:", func() {
						a.keyFileField(c, t, &a.settingsPub, false)
					})
					ui.Field(c, "私钥:", func() {
						a.keyFileField(c, t, &a.settingsPriv, true)
					})
					ui.Field(c, "私钥密码:", func() {
						ui.TextInput(c, &a.settingsDraft.Passphrase).Password().
							Placeholder("私钥未加密时留空").Background(pal.input)
					})
				})

				a.settingsSection(c, "加密选项", func() {
					// 公钥文件含多个密钥时才需要选择；只有一个（或未导入）时隐藏。
					if keys := a.settingsPub.keys; len(keys) > 1 {
						ui.Field(c, "加密公钥:", func() {
							ui.Column(c).Gap(6).Children(func() {
								for i, info := range keys {
									singleLineCheckbox(c, &a.settingsSel[i], keyLabel(info))
								}
							})
						})
					}
					ui.Field(c, "输出格式:", func() {
						ui.Checkbox(c, &a.settingsDraft.Armor, "ASCII armor 文本（.asc）")
					})
				})
			}).Gap(20)

		})

		// 用户把窗口拉高时，多出的空间留在按钮上方。
		ui.Spacer(c)

		// 底栏：左侧是提示，右侧是按钮（默认按钮在最右），与主窗口一致。
		// 高度固定、足够放两行提示，提示出现或消失时窗口不变高。
		buttons = ui.Row(c).Gap(12).AlignItems(ui.Center).MinHeight(settingsBarHeight).Children(func() {
			msg, color := a.settingsError, t.Danger
			if msg == "" && a.keysMismatch() {
				msg, color = "公钥与私钥不是同一对，用此公钥加密的文件无法用此私钥解密。", t.Warning
			}
			ui.Text(c, msg).FontSize(12).TextColor(color).Wrap().MaxLines(2).
				Tooltip(msg).Grow(1).Shrink(1)
			ui.Row(c).Gap(10).Shrink(0).Children(func() {
				if dialogButton(c, "取消", false, false).Width(80).Clicked() {
					a.cancelSettings()
				}
				if dialogButton(c, "保存", true, a.settingsBusy).Width(80).Clicked() {
					a.saveSettings()
				}
			})
		})
	})

	a.fitSettingsHeight(c, body, buttons)
}

const (
	settingsMinWidth = 480
	settingsPadding  = 20
	// settingsBarHeight 是底栏高度，容纳两行 12pt 提示。
	settingsBarHeight = 34
	settingsGap       = 14
	// settingsBaseHeight 是未显示检查结果时内容的自然高度，作为窗口初始高度，
	// 避免首帧先以别的高度出现再跳动。由 TestSettingsBaseHeight 校验。
	settingsBaseHeight = 341
)

// settingsNaturalHeight 由上一帧的布局算出内容的自然高度：
// 内边距 + 表单区 + 两个间距（表单、Spacer、按钮之间）+ 按钮区。
func settingsNaturalHeight(body, buttons ui.Element) int {
	b, r := body.LayoutBounds(), buttons.LayoutBounds()
	if b.H == 0 || r.H == 0 {
		return 0 // 首帧还没有布局
	}
	return int(math.Ceil(float64(b.H + r.H + 2*settingsGap + 2*settingsPadding)))
}

// fitSettingsHeight 让窗口高度跟随内容：显示或清除检查结果、出现错误提示时
// 自动伸缩，最小高度也随之调整，避免按钮被压出窗口。
// 只在自然高度变化时调整，用户手动调整的大小在此之前保持不变。
func (a *app) fitSettingsHeight(c *ui.Context, body, buttons ui.Element) {
	h := settingsNaturalHeight(body, buttons)
	if h == 0 || h == a.settingsFitH {
		return
	}
	a.settingsFitH = h
	win := a.settingsWin
	if win == nil || win.IsDestroyed() {
		return
	}
	// 先放宽最小高度，内容变矮时窗口才能缩回去。
	fitWindowMin(c, win, settingsMinWidth, h, &a.settingsMin)
	w, _ := win.ContentSize()
	win.SetContentSize(w, int(math.Ceil(float64(float32(h)*c.Zoom()))))
}

// keySlot 是设置草稿中的一个密钥：从文件导入的原始数据与展示信息。
// 保存设置时才写入固定位置，取消则丢弃。
type keySlot struct {
	data     []byte        // 密钥数据；nil 表示未导入
	identity string        // 如 "alice <a@example.com>"，多个密钥时附带数量
	keys     []gpg.KeyInfo // 文件中的全部密钥，用于选择收件人与判断公钥私钥是否同一对
	// err 是读取或解析失败的原因，只用于传递结果：放进草稿时转为底栏提示。
	err string
}

// loadKeySlot 读取固定位置中已导入的密钥。
func (a *app) loadKeySlot(private bool) keySlot {
	if a.keysDir == "" {
		return keySlot{}
	}
	data, err := config.ReadKey(a.keysDir, private)
	if err != nil {
		return keySlot{err: "读取已导入的密钥失败: " + err.Error()}
	}
	if data == nil {
		return keySlot{}
	}
	return parseKeySlot(data, private)
}

// parseKeySlot 解析密钥数据，得到展示信息；无效时 data 为空、err 为原因。
// 只解析不解锁：私钥密码是否正确在保存时判断。
func parseKeySlot(data []byte, private bool) keySlot {
	keys, err := gpg.ReadKeys(data)
	if err != nil {
		return keySlot{err: "不是有效的 OpenPGP 密钥文件"}
	}
	if private {
		hasPrivate := false
		for _, e := range keys {
			if e.PrivateKey != nil {
				hasPrivate = true
				break
			}
		}
		if !hasPrivate {
			return keySlot{err: "文件中没有私钥（可能选成了公钥）"}
		}
	}
	infos := gpg.Describe(keys)
	id := keyLabel(infos[0])
	if len(infos) > 1 {
		id += fmt.Sprintf(" 等 %d 个密钥", len(infos))
	}
	return keySlot{data: data, identity: id, keys: infos}
}

// keyLabel 是密钥的展示名，如 "alice (工作) <a@example.com>"。
func keyLabel(info gpg.KeyInfo) string {
	if info.Email == "" {
		return info.Title()
	}
	return info.Title() + " <" + info.Email + ">"
}

// singleLineCheckbox 是文字只占一行的复选框：过长时省略，悬停显示全文，
// 避免密钥名称折行后与左侧标签错位、撑高窗口。点击文字同样切换勾选。
func singleLineCheckbox(c *ui.Context, checked *bool, label string) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Shrink(1).Children(func() {
		ui.Checkbox(c, checked, "").Label(label)
		if ui.Text(c, label).SingleLine().Shrink(1).Tooltip(label).Clicked() {
			*checked = !*checked
		}
	})
}

// recipientSelection 按配置中的收件人得出每个公钥是否勾选。
// 未指定时全选；手动填写的邮箱、用户名等也按 gpg.SelectRecipients 的规则匹配。
func (a *app) recipientSelection(recipients []string) []bool {
	keys := a.settingsPub.keys
	sel := make([]bool, len(keys))
	all := func() []bool {
		for i := range sel {
			sel[i] = true
		}
		return sel
	}
	if len(recipients) == 0 || len(keys) <= 1 {
		return all()
	}
	if entities, err := gpg.ReadKeys(a.settingsPub.data); err == nil {
		if to, err := gpg.SelectRecipients(entities, recipients); err == nil {
			for _, info := range gpg.Describe(to) {
				for i, k := range keys {
					if k.Fingerprint == info.Fingerprint {
						sel[i] = true
					}
				}
			}
			return sel
		}
	}
	a.settingsError = "原来指定的加密公钥在公钥文件中找不到，已改为全部选中"
	return all()
}

// selectedRecipients 返回勾选的公钥（只有一个公钥时返回全部）。
func (a *app) selectedRecipients() []gpg.KeyInfo {
	keys := a.settingsPub.keys
	if len(keys) <= 1 {
		return keys
	}
	var out []gpg.KeyInfo
	for i, k := range keys {
		if a.settingsSel[i] {
			out = append(out, k)
		}
	}
	return out
}

// keyFileField 是一个密钥字段：只读框里是密钥身份，旁边是“移除”与“导入…”。
// 导入失败的原因显示在底栏，不在这里增加行，窗口高度不变。
func (a *app) keyFileField(c *ui.Context, t *ui.Theme, slot *keySlot, private bool) {
	pal := paletteFor(t)
	identity := slot.identity
	ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
		ui.TextInput(c, &identity).ReadOnly(true).
			Placeholder("未导入").Background(pal.input).Grow(1)
		if slot.data != nil {
			if iconButton(c, t, xIcon, "移除").Clicked() {
				*slot = keySlot{}
				a.settingsError = ""
				if slot == &a.settingsPub {
					a.settingsSel = nil
				}
			}
		}
		if ui.Button(c, "导入…").Padding(2.5, 10).Radius(6).Clicked() {
			a.importKeyFile(slot, private)
		}
	})
}

// importKeyFile 选择密钥文件并读进草稿。文件在后台读取与解析；
// 无效时保留原有密钥，只显示原因。
func (a *app) importKeyFile(slot *keySlot, private bool) {
	win := a.settingsWin
	startDir := a.startDir(false)
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:          win,
			Title:           "导入密钥",
			DefaultPath:     startDir,
			ShowHiddenFiles: true,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		var next keySlot
		if data, rerr := os.ReadFile(paths[0]); rerr != nil {
			next.err = "无法读取文件: " + rerr.Error()
		} else {
			next = parseKeySlot(data, private)
		}
		// 设置窗口已关闭时丢弃结果，避免写进下次打开的草稿。
		if win == nil || win.IsDestroyed() {
			return
		}
		win.Update(func() {
			if a.settingsWin != win {
				return
			}
			a.applyImportedKey(slot, next)
		})
	}()
}

// applyImportedKey 把导入结果放进草稿：成功则替换；失败保留原有密钥，
// 原因显示在底栏。
func (a *app) applyImportedKey(slot *keySlot, next keySlot) {
	if next.data == nil {
		role := "公钥"
		if slot == &a.settingsPriv {
			role = "私钥"
		}
		a.settingsError = "导入" + role + "失败：" + next.err
		return
	}
	a.settingsError = ""
	*slot = next
	if slot == &a.settingsPub {
		a.settingsSel = a.recipientSelection(nil) // 新的公钥文件：默认全选
	}
}

// settingsSection 画出分组框：标题压在框线之上，字段由外层 Form 统一对齐。
func (a *app) settingsSection(c *ui.Context, legend string, fn func()) {
	t := c.Theme()
	pal := paletteFor(t)
	ui.Column(c).Gap(0).Children(func() {
		ui.Text(c, legend).FontSize(13).Bold().
			Background(t.Background).Padding(0, 0, 4)
		ui.Column(c).Padding(14).Gap(8).Radius(6).
			Border(1, t.Border).Background(pal.panel).Children(fn)
	})
}

// draftConfig 把草稿整理成一份完整配置。
func (a *app) draftConfig() config.AppConfig {
	cfg := *a.cfg
	cfg.GPG = a.settingsDraft
	// 全部勾选时留空，表示加密给公钥文件中的全部密钥；
	// 否则记录所选公钥的完整指纹，精确匹配。
	cfg.GPG.Recipients = nil
	if sel := a.selectedRecipients(); len(sel) < len(a.settingsPub.keys) {
		for _, k := range sel {
			cfg.GPG.Recipients = append(cfg.GPG.Recipients, k.Fingerprint)
		}
	}
	cfg.Normalize()
	return cfg
}

// keysMismatch 报告草稿中公钥与私钥都已导入，但加密用的公钥里没有私钥
// 对应的那把，即加密后的文件无法用此私钥解密。
func (a *app) keysMismatch() bool {
	pub, priv := a.selectedRecipients(), a.settingsPriv.keys
	if len(pub) == 0 || len(priv) == 0 {
		return false
	}
	for _, p := range pub {
		if slices.ContainsFunc(priv, func(k gpg.KeyInfo) bool { return k.Fingerprint == p.Fingerprint }) {
			return false
		}
	}
	return true
}

// validateKeys 校验草稿中的密钥能否解析、解锁，收件人能否匹配，
// 公钥能否用于加密。pub、priv 为 nil 表示未导入。
func validateKeys(g config.GPGConfig, pub, priv []byte) error {
	if pub != nil {
		keys, err := gpg.ReadKeys(pub)
		if err != nil {
			return fmt.Errorf("公钥无法读取: %w", err)
		}
		to, err := gpg.SelectRecipients(keys, g.Recipients)
		if err != nil {
			return err
		}
		if err := gpg.CheckEncryptionKeys(to); err != nil {
			return err
		}
	}
	if priv != nil {
		keys, err := gpg.ReadKeys(priv)
		if err != nil {
			return fmt.Errorf("私钥无法读取: %w", err)
		}
		if err := gpg.CheckPrivateKeys(keys, g.Passphrase); err != nil {
			return err
		}
	}
	return nil
}

// runSettingsTask 在后台执行 work（读取、解锁私钥可能耗时较长），
// 再回到主线程执行 done。期间按钮禁用；设置窗口关闭或重新打开后结果作废。
func (a *app) runSettingsTask(work func() error, done func(error)) {
	if a.settingsBusy {
		return
	}
	a.settingsBusy = true
	a.settingsError = ""
	gen := a.settingsGen
	win := a.settingsWin
	a.invalidateSettings()

	a.async(func() {
		err := work()
		apply := func() {
			if gen != a.settingsGen {
				return
			}
			a.settingsBusy = false
			done(err)
			a.invalidateSettings()
		}
		if win != nil {
			if !win.IsDestroyed() {
				win.Update(apply)
			}
			return
		}
		a.update(apply)
	})
}

func (a *app) cancelSettings() {
	a.settingsError = ""
	if a.settingsWin != nil && !a.settingsWin.IsDestroyed() {
		a.settingsWin.Close()
	}
}

func (a *app) saveSettings() {
	if len(a.settingsPub.keys) > 1 && len(a.selectedRecipients()) == 0 {
		a.settingsError = "请至少选择一个加密公钥"
		a.invalidateSettings()
		return
	}
	next := a.draftConfig()
	pub, priv := a.settingsPub.data, a.settingsPriv.data
	keysDir := a.keysDir
	save := a.saveConfigFn
	if save == nil {
		save = config.Save
	}
	// 后台只做耗时的校验（解锁私钥）；写入在主线程的回调里进行，
	// 这样设置窗口在校验期间被取消或关闭时（回调作废）不会写入任何东西。
	a.runSettingsTask(func() error {
		return validateKeys(next.GPG, pub, priv)
	}, func(err error) {
		if err == nil {
			err = commitSettings(keysDir, pub, priv, &next, save)
		}
		if err != nil {
			a.settingsError = err.Error()
			return
		}
		*a.cfg = next
		a.refreshKeys()
		a.invalidate()
		if a.settingsWin != nil && !a.settingsWin.IsDestroyed() {
			a.settingsWin.Close()
		}
	})
}

// commitSettings 把密钥写入固定位置并保存配置。任何一步失败都会把已写入的
// 密钥恢复原样，避免磁盘上留下新密钥与旧配置（收件人指纹等）混在一起的状态。
func commitSettings(keysDir string, pub, priv []byte, next *config.AppConfig, save func(*config.AppConfig) error) (err error) {
	if keysDir == "" {
		return errors.New("无法确定密钥的保存位置")
	}
	oldPub, err := config.ReadKey(keysDir, false)
	if err != nil {
		return fmt.Errorf("读取原有公钥失败: %w", err)
	}
	oldPriv, err := config.ReadKey(keysDir, true)
	if err != nil {
		return fmt.Errorf("读取原有私钥失败: %w", err)
	}
	defer func() {
		if err != nil {
			_ = config.WriteKey(keysDir, false, oldPub)
			_ = config.WriteKey(keysDir, true, oldPriv)
		}
	}()

	if err := config.WriteKey(keysDir, false, pub); err != nil {
		return fmt.Errorf("保存公钥失败: %w", err)
	}
	if err := config.WriteKey(keysDir, true, priv); err != nil {
		return fmt.Errorf("保存私钥失败: %w", err)
	}
	if err := save(next); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	return nil
}

func (a *app) invalidateSettings() {
	if a.settingsWin != nil && !a.settingsWin.IsDestroyed() {
		a.settingsWin.Invalidate()
	}
}
