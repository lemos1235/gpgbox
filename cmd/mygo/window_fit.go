package main

import (
	"math"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// fitWindowMin 让窗口的最小尺寸恰好容纳 contentW × contentH 的内容区
// （单位是界面布局的 DIP，按 c.Zoom() 换算到窗口）；窗口内容区比它矮时拉高。
//
// mygo 的 SetMinimumSize 限制的是整个窗口（含标题栏和边框），
// 所以要加上窗口与内容区的差值。*last 记录上次设置的值，未变化时不重复设置。
func fitWindowMin(c *ui.Context, win *mygo.Window, contentW, contentH int, last *[2]int) {
	if win == nil || win.IsDestroyed() || contentH <= 0 {
		return
	}
	z := float64(c.Zoom())
	w := int(math.Ceil(float64(contentW) * z))
	h := int(math.Ceil(float64(contentH) * z))
	if *last == [2]int{w, h} {
		return
	}
	*last = [2]int{w, h}

	fw, fh := win.Size()
	cw, ch := win.ContentSize()
	win.SetMinimumSize(w+fw-cw, h+fh-ch)
	if ch < h {
		win.SetContentSize(max(cw, w), h)
	}
}
