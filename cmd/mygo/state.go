package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"gpgbox/pkg/config"
	"gpgbox/pkg/gpg"
)

// statusKind 决定状态行的颜色。
type statusKind int

const (
	statusNone    statusKind = iota
	statusInfo               // 进行中、已停止等，灰色
	statusSuccess            // 完成，绿色
	statusError              // 失败，红色
)

// app 保存界面的全部状态。
// 所有字段只在主线程读写：后台 goroutine 通过 win.Update 回到主线程修改状态。
type app struct {
	win *mygo.Window
	cfg *config.AppConfig

	// keysDir 是已导入密钥的固定目录（见 config.KeysDir），为空表示不可用。
	keysDir  string
	haveKeys struct{ public, private bool } // 固定位置是否已有公钥、私钥

	inputFile   string
	inputSize   int64
	lastOpenDir string
	lastSaveDir string
	aboutOpen   bool

	// 当前或最近一次运行
	working  bool
	runID    uint64
	action   gpg.Action
	cancel   context.CancelFunc
	progress float64
	result   gpg.Result
	tempDir  string // 结果所在的临时目录，导出后仍保留以便再次导出
	exported string // 最近一次导出的位置，用于“在 Finder 中显示”
	// jobs 统计仍在运行的后台任务（包括已停止但尚未退出的），退出时等待它们清理。
	jobs sync.WaitGroup

	status     string
	statusKind statusKind

	dragOver     bool   // 上一帧是否有文件拖到窗口上方
	mainNaturalH int    // 上一帧主界面内容的自然高度
	mainMin      [2]int // 上次给主窗口设置的最小内容尺寸

	// 偏好设置窗口与草稿，取消时不污染 cfg
	settingsWin   *mygo.Window
	settingsBusy  bool    // 正在后台检查或保存
	settingsPub   keySlot // 草稿中的公钥，保存时才写入固定位置
	settingsPriv  keySlot // 草稿中的私钥
	settingsGen   uint64  // 每次打开或关闭设置窗口递增，使过期的后台结果作废
	settingsDraft config.GPGConfig
	settingsSel   []bool // “加密公钥”中每个公钥是否勾选，与 settingsPub.keys 对应
	settingsError string
	settingsFitH  int    // 上次按内容调整到的高度
	settingsMin   [2]int // 上次给设置窗口设置的最小内容尺寸

	// 可注入的依赖，便于测试
	saveConfigFn    func(*config.AppConfig) error
	presentSettings func()
	alert           func(title, message string)
	// saveDialog 弹出保存对话框，返回用户选择的路径；取消时返回空串。
	saveDialog func(defaultPath string) (string, error)
	// async 在后台执行耗时操作，测试中可替换为同步执行。
	async func(fn func())
}

func newApp(cfg *config.AppConfig) *app {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	return &app{cfg: cfg, async: func(fn func()) { go fn() }}
}

func (a *app) invalidate() {
	if a.win != nil {
		a.win.Invalidate()
	}
}

// update 在主线程执行 fn 并刷新界面；没有窗口时（测试中）直接执行。
func (a *app) update(fn func()) {
	if a.win != nil {
		a.win.Update(fn)
		return
	}
	fn()
}

func (a *app) setStatus(kind statusKind, msg string) {
	a.statusKind = kind
	a.status = msg
}

func (a *app) gpgOptions() gpg.Options {
	g := a.cfg.GPG
	return gpg.Options{
		PublicKeyPath:  a.keyPath(false),
		PrivateKeyPath: a.keyPath(true),
		Passphrase:     g.Passphrase,
		Recipients:     append([]string(nil), g.Recipients...),
		Armor:          g.Armor,
	}
}

// keysConfigured 报告是否至少导入了一个密钥。
func (a *app) keysConfigured() bool {
	return a.haveKeys.public || a.haveKeys.private
}

// keyPath 返回已导入的公钥或私钥文件；未导入时返回空串。
func (a *app) keyPath(private bool) string {
	have := a.haveKeys.public
	if private {
		have = a.haveKeys.private
	}
	if !have {
		return ""
	}
	return config.KeyFile(a.keysDir, private)
}

// refreshKeys 重新检查固定位置是否已有密钥。启动和保存设置后调用。
func (a *app) refreshKeys() {
	a.haveKeys.public, a.haveKeys.private = false, false
	if a.keysDir == "" {
		return
	}
	for _, private := range []bool{false, true} {
		if info, err := os.Stat(config.KeyFile(a.keysDir, private)); err == nil && info.Mode().IsRegular() {
			if private {
				a.haveKeys.private = true
			} else {
				a.haveKeys.public = true
			}
		}
	}
}

// hasResult 报告是否有可导出的结果。
func (a *app) hasResult() bool {
	return !a.working && a.result.Output != ""
}

// acceptFile 接收用户选择或拖入的文件。处理中不接受新文件。
func (a *app) acceptFile(path string) {
	if path == "" || a.working {
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		a.showAlert(mygo.MessageWarning, "无法打开", "请选择一个文件")
		return
	}
	a.cleanupResult()
	a.inputFile = path
	a.inputSize = info.Size()
	a.lastOpenDir = filepath.Dir(path)
	a.progress = 0
	a.setStatus(statusNone, "")
	a.invalidate()
}

// looksEncrypted 按扩展名猜测文件是否为加密文件，用于突出“解密”按钮。
func looksEncrypted(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".gpg", ".pgp", ".asc":
		return true
	}
	return false
}

// startAction 在后台执行加密或解密。
func (a *app) startAction(action gpg.Action) {
	if a.working {
		return
	}
	if a.inputFile == "" {
		a.showAlert(mygo.MessageWarning, "未选择文件", "请先选择要处理的文件")
		return
	}
	opts := a.gpgOptions()
	switch {
	case action == gpg.Encrypt && opts.PublicKeyPath == "":
		a.showAlert(mygo.MessageWarning, "未配置公钥", "请先在偏好设置中选择公钥文件")
		return
	case action == gpg.Decrypt && opts.PrivateKeyPath == "":
		a.showAlert(mygo.MessageWarning, "未配置私钥", "请先在偏好设置中选择私钥文件")
		return
	}

	a.cleanupResult()
	tempDir, err := os.MkdirTemp("", tempPrefix)
	if err != nil {
		a.setStatus(statusError, fmt.Sprintf("创建临时目录失败: %v", err))
		a.invalidate()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.runID++
	id := a.runID
	a.working = true
	a.action = action
	a.cancel = cancel
	a.tempDir = tempDir
	a.progress = 0
	a.setStatus(statusInfo, "正在"+action.String()+"…")
	a.invalidate()

	// 进度按整数百分比变化时才刷新界面，避免每次读取都重绘。
	lastPct := -1
	opts.Progress = func(done, total int64) {
		if total <= 0 {
			return
		}
		pct := int(done * 100 / total)
		if pct == lastPct {
			return
		}
		lastPct = pct
		a.update(func() {
			if id == a.runID && a.working {
				a.progress = float64(pct) / 100
			}
		})
	}

	src := a.inputFile
	dst := filepath.Join(tempDir, "result")
	a.jobs.Add(1)
	go func() {
		res, err := gpg.Execute(ctx, action, src, dst, opts)
		// 已停止或正在退出：临时目录由本任务自己删除。此时输出文件已关闭，
		// Windows 上也能删掉，不会把（可能是明文的）结果留在临时目录。
		if ctx.Err() != nil {
			_ = os.RemoveAll(tempDir)
		}
		cancel()
		a.jobs.Done()
		a.update(func() {
			if id != a.runID || !a.working {
				// 在 ctx 检查之后才被停止的运行，结果同样作废。
				_ = os.RemoveAll(tempDir)
				return
			}
			a.finishAction(id, res, err)
		})
	}()
}

// finishAction 在主线程处理后台结果；过期的运行直接丢弃。
func (a *app) finishAction(id uint64, res gpg.Result, err error) {
	if id != a.runID || !a.working {
		return
	}
	a.working = false
	a.cancel = nil
	switch {
	case errors.Is(err, context.Canceled):
		a.cleanupResult()
		a.progress = 0
		a.setStatus(statusInfo, "已停止")
	case err != nil:
		a.cleanupResult()
		a.progress = 0
		a.setStatus(statusError, fmt.Sprintf("%s失败: %v", res.Action, err))
	default:
		a.result = res
		a.progress = 1
		a.setStatus(statusSuccess, res.Action.String()+"完成，耗时 "+res.FormattedTime())
		a.exportResult()
	}
}

// stopAction 停止正在进行的操作。
func (a *app) stopAction() {
	if !a.working {
		return
	}
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	// 让迟到的结果失效。临时目录仍被后台任务占用，由它在退出时删除。
	a.runID++
	a.working = false
	a.tempDir = ""
	a.result = gpg.Result{}
	a.exported = ""
	a.progress = 0
	a.setStatus(statusInfo, "已停止")
	a.invalidate()
}

// shutdown 在应用退出时停止后台任务，等它们删除各自的临时目录，再清理结果。
func (a *app) shutdown() {
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	done := make(chan struct{})
	go func() {
		a.jobs.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	a.cleanupResult()
}

// cleanupResult 删除临时结果。
func (a *app) cleanupResult() {
	if a.tempDir != "" {
		_ = os.RemoveAll(a.tempDir)
		a.tempDir = ""
	}
	a.result = gpg.Result{}
	a.exported = ""
}

// exportResult 弹出保存对话框，把结果复制到用户选择的位置。
// 完成后自动调用一次；用户取消后可通过状态行的“导出…”再次导出。
func (a *app) exportResult() {
	if !a.hasResult() {
		return
	}
	id := a.runID
	src := a.result.Output
	defaultPath := filepath.Join(a.startDir(true), suggestedName(a.inputFile, a.result))
	dialog := a.saveDialog
	if dialog == nil {
		dialog = a.nativeSaveDialog
	}

	go func() {
		path, err := dialog(defaultPath)
		if err != nil || path == "" {
			return
		}
		copyErr := copyFile(src, path)
		a.update(func() {
			if copyErr != nil && id != a.runID {
				// 对话框打开期间开始了新操作或换了文件，旧结果已被清理。
				a.showAlert(mygo.MessageWarning, "导出失败", "结果已被清理，请重新处理文件后再导出")
				return
			}
			if copyErr != nil {
				a.showAlert(mygo.MessageError, "导出失败", copyErr.Error())
				return
			}
			a.lastSaveDir = filepath.Dir(path)
			if id == a.runID {
				a.exported = path
				a.setStatus(statusSuccess, "已导出到 "+filepath.Base(path))
			}
		})
	}()
}

func (a *app) nativeSaveDialog(defaultPath string) (string, error) {
	return mygo.Dialog.Save(mygo.SaveDialogOptions{
		Parent:            a.win,
		Title:             "导出文件",
		DefaultPath:       defaultPath,
		CreateDirectories: true,
	})
}

// suggestedName 给出导出时的默认文件名。
func suggestedName(input string, res gpg.Result) string {
	base := filepath.Base(input)
	if res.Action == gpg.Encrypt {
		if res.Armor {
			return base + ".asc"
		}
		return base + ".gpg"
	}
	if looksEncrypted(base) {
		if name := strings.TrimSuffix(base, filepath.Ext(base)); name != "" {
			return name
		}
	}
	if n := filepath.Base(res.FileName); res.FileName != "" && n != "." && n != ".." && n != "_CONSOLE" {
		return n
	}
	return base + ".decrypted"
}

func (a *app) chooseInputFile() {
	if a.working {
		return
	}
	startDir := a.startDir(false)
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      a.win,
			Title:       "选择文件",
			DefaultPath: startDir,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		a.update(func() { a.acceptFile(paths[0]) })
	}()
}

// startDir 返回文件对话框的起始目录。
func (a *app) startDir(forSave bool) string {
	if forSave && a.lastSaveDir != "" {
		return a.lastSaveDir
	}
	if a.lastOpenDir != "" {
		return a.lastOpenDir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	downloads := filepath.Join(home, "Downloads")
	if info, err := os.Stat(downloads); err == nil && info.IsDir() {
		return downloads
	}
	return home
}

// showAlert 在主窗口上显示系统提示框。
func (a *app) showAlert(kind mygo.MessageType, title, message string) {
	a.showMessage(a.win, kind, title, message)
}

// showMessage 在 parent 上显示系统提示框：message 为加粗标题，detail 为下方说明。
func (a *app) showMessage(parent *mygo.Window, kind mygo.MessageType, message, detail string) {
	if a.alert != nil {
		a.alert(message, detail)
		return
	}
	go func() {
		_, _ = mygo.Dialog.Message(mygo.MessageOptions{
			Parent:  parent,
			Type:    kind,
			Title:   appDisplayName, // Windows 上是窗口标题，macOS 不显示
			Message: message,
			Detail:  detail,
		})
	}()
}

// formatSize 把字节数格式化为 B / KB / MB / GB。
func formatSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	v, units := float64(n)/unit, []string{"KB", "MB", "GB", "TB"}
	i := 0
	for v >= unit && i < len(units)-1 {
		v /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// tempPrefix 是结果临时目录的名称前缀。
const tempPrefix = "gpgbox-"

// staleTempAge 是启动时清理残留临时目录的年龄下限。只清理足够旧的目录，
// 避免删掉同时运行的另一个实例仍在使用的结果。
const staleTempAge = 24 * time.Hour

// cleanupStaleTemp 删除崩溃或被强制结束时遗留在临时目录中的结果（可能是明文）。
func cleanupStaleTemp(now time.Time) {
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), tempPrefix+"*"))
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || now.Sub(info.ModTime()) < staleTempAge {
			continue
		}
		_ = os.RemoveAll(dir)
	}
}

// copyFile 把 src 复制到 dst：先写同目录下权限为 0600 的临时文件，
// 成功后再改名替换，失败时不会留下或覆盖成残缺的 dst。
func copyFile(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+"-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
