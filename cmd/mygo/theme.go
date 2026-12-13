package main

import "github.com/egoist/mygo/ui"

// palette 收纳不在 ui.Theme 字段里、但界面各处直接使用的颜色。
// 深色沿用偏暗的中性灰阶：窗口比面板暗一档，控件比面板亮；
// 浅色按同样的层次关系给出。两套配色随系统外观切换。
type palette struct {
	background ui.Color // 窗口背景
	panel      ui.Color // 分组框
	input      ui.Color // 输入框

	// overlay 是悬停蒙层的基色：深色界面用白，浅色用黑。
	overlay ui.Color
}

var darkPalette = palette{
	background: ui.Hex("#323232"),
	panel:      ui.Hex("#393939"),
	input:      ui.Hex("#222222"),
	overlay:    ui.Hex("#ffffff"),
}

var lightPalette = palette{
	background: ui.Hex("#eef0f3"),
	panel:      ui.Hex("#ffffff"),
	input:      ui.Hex("#ffffff"),
	overlay:    ui.Hex("#000000"),
}

// paletteFor 选出与主题明暗配套的配色。
func paletteFor(t *ui.Theme) *palette {
	if t.Dark {
		return &darkPalette
	}
	return &lightPalette
}

// wash 把悬停蒙层的基色按 alpha 混合出来，用于无边框控件的悬停与按下反馈。
func (p *palette) wash(alpha float32) ui.Color {
	return ui.RGBA(p.overlay.R, p.overlay.G, p.overlay.B, alpha)
}

// windowThemeFor 是主窗口与设置窗口共用的主题：中性灰阶配色，强调色为系统蓝。
func windowThemeFor(base *ui.Theme) *ui.Theme {
	if base.Dark {
		return darkWindowTheme
	}
	return lightWindowTheme
}

// 主题只依赖系统外观的明暗，构建一次复用。
var (
	darkWindowTheme  = buildSettingsTheme(ui.DarkTheme())
	lightWindowTheme = buildSettingsTheme(ui.LightTheme())
)

func buildAppTheme(base *ui.Theme) *ui.Theme {
	t := *base
	// 中性灰阶配色；强调色在 buildSettingsTheme 中换成蓝色。
	if base.Dark {
		t.Background = darkPalette.background
		t.Surface = ui.Hex("#4a4a4a")
		t.SurfaceHover = ui.Hex("#575757")
		t.SurfacePressed = ui.Hex("#3a3a3a")
		t.Border = ui.Hex("#4d4d4d")
		t.Text = ui.Hex("#e8e8e8")
		t.TextMuted = ui.Hex("#a3a3a3")
		t.Accent = ui.Hex("#6a6a6a")
		t.AccentHover = ui.Hex("#7a7a7a")
		t.AccentPressed = ui.Hex("#5a5a5a")
		t.AccentText = ui.Hex("#ffffff")
		t.Danger = ui.Hex("#e57373")
		t.Warning = ui.Hex("#e0a94a")
		t.Success = ui.Hex("#7bc47f")
		t.Selection = ui.RGBA(255, 255, 255, 0.25)
		t.Focus = ui.RGBA(255, 255, 255, 0.45)
		t.Inverse = ui.Hex("#e8e8e8")
		t.InverseText = ui.Hex("#222222")
		t.Scrollbar = ui.RGBA(255, 255, 255, 0.3)
	} else {
		t.Background = lightPalette.background
		t.Surface = ui.Hex("#eef1f4")
		t.SurfaceHover = ui.Hex("#e6eaef")
		t.SurfacePressed = ui.Hex("#dce1e7")
		t.Border = ui.Hex("#d3d9e0")
		t.Text = ui.Hex("#1b1f24")
		t.TextMuted = ui.Hex("#59616b")
		t.Accent = ui.Hex("#3c424a")
		t.AccentHover = ui.Hex("#4a515a")
		t.AccentPressed = ui.Hex("#2f353c")
		t.AccentText = ui.Hex("#ffffff")
		t.Danger = ui.Hex("#d92d20")
		t.Warning = ui.Hex("#b54708")
		t.Success = ui.Hex("#067647")
		t.Selection = ui.RGBA(16, 24, 40, 0.1)
		t.Focus = ui.RGBA(16, 24, 40, 0.4)
		t.Inverse = ui.Hex("#1b1f24")
		t.InverseText = ui.Hex("#ffffff")
		t.Scrollbar = ui.RGBA(16, 24, 40, 0.28)
	}
	t.Radius = 3
	return &t
}

func buildSettingsTheme(base *ui.Theme) *ui.Theme {
	t := *buildAppTheme(base)
	if base.Dark {
		t.Accent = ui.Hex("#0067e1")
		t.AccentHover = ui.Hex("#1a7ae8")
		t.AccentPressed = ui.Hex("#0058c4")
	} else {
		t.Accent = ui.Hex("#0067e1")
		t.AccentHover = ui.Hex("#0058c4")
		t.AccentPressed = ui.Hex("#004aab")
	}
	return &t
}
