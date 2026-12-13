package main

import (
	"log"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gpgbox/pkg/config"
	"gpgbox/pkg/version"
)

// appDisplayName 应用在窗口标题、菜单与关于对话框中显示的名称。
const appDisplayName = "GPGBox"

// displayVersion 返回展示给用户的版本号。构建脚本会通过 ldflags 注入
// version.Full；开发环境下回退到 mygo.json 里的版本号，再不行就显示 dev。
func displayVersion() string {
	if version.Full != "" && version.Full != "dev" {
		return version.Full
	}
	if v := mygo.App.Version(); v != "" {
		return v
	}
	return version.Full
}

func main() {
	cfg, err := config.Load()
	if err != nil {
		// 钥匙串读取失败时 cfg 仍然有效，只是没有密码。
		log.Printf("加载配置失败: %v", err)
		if cfg == nil {
			cfg = config.DefaultConfig()
		}
	}

	// 清理上次崩溃或被强制结束时遗留的临时结果。
	go cleanupStaleTemp(time.Now())

	a := newApp(cfg)
	if dir, err := config.KeysDir(); err != nil {
		log.Printf("无法使用密钥目录: %v", err)
	} else {
		a.keysDir = dir
		a.refreshKeys()
	}

	mygo.App.SetName(appDisplayName)
	mygo.App.SetVersion(displayVersion())
	a.installMenu()

	// 退出前停止后台任务并清理尚未导出的临时结果文件。
	mygo.App.OnQuit(a.shutdown)

	mygo.App.WhenReady(func() {
		a.win = mygo.NewWindow(mygo.WindowOptions{
			Title: appDisplayName,
			// 尺寸指内容区，不含标题栏。最小高度在首帧按内容实际高度设置（见 fitMainMin）。
			UseContentSize: true,
			Width:          mainWidth,
			Height:         mainBaseHeight,
			MinWidth:       mainMinWidth,
			StateKey:       "main",
			Content:        ui.View(a.view),
		})
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
