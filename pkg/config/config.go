// Package config 读写 GPGBox 的持久化配置（config.toml）。
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/zalando/go-keyring"
)

const (
	AppName  = "GPGBox"
	FileName = "config.toml"

	// keyringUser 是私钥密码在系统钥匙串中的账户名，服务名为 AppName。
	keyringUser = "private-key-passphrase"
)

// AppConfig 是应用的全部持久化配置。
type AppConfig struct {
	GPG GPGConfig `toml:"gpg" json:"gpg"`
}

// GPGConfig 描述加解密的选项。公钥与私钥本身不在这里：导入后保存在
// 配置目录下的固定位置（见 KeysDir、KeyFile）。
type GPGConfig struct {
	// Passphrase 是私钥密码；私钥未加密时留空。
	// 由 Save/Load 存放在系统钥匙串中，不写入配置文件。
	Passphrase string `toml:"-" json:"passphrase"`
	// Recipients 限定加密给公钥文件中的哪些密钥，留空表示全部。
	// 设置界面记录所选密钥的完整指纹；手动填写邮箱、用户名或密钥 ID 也能匹配。
	Recipients []string `toml:"recipients" json:"recipients"`
	// Armor 为真时输出 ASCII armor 文本（.asc），否则输出二进制（.gpg）。
	Armor bool `toml:"armor" json:"armor"`
}

// DefaultConfig 返回默认配置：未配置任何密钥。
func DefaultConfig() *AppConfig {
	return &AppConfig{}
}

// Normalize 清理用户输入中的空白与空收件人。
func (cfg *AppConfig) Normalize() {
	cfg.GPG.Recipients = CleanList(cfg.GPG.Recipients)
}

// CleanList 去掉空白项与首尾空格，返回非 nil 切片，便于 TOML 输出 `[]`。
func CleanList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it = strings.TrimSpace(it); it != "" {
			out = append(out, it)
		}
	}
	return out
}

// Dir 返回配置目录，必要时创建。
func Dir() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("获取用户配置目录失败: %w", err)
	}
	dir := filepath.Join(configDir, AppName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("创建配置目录失败: %w", err)
	}
	// MkdirAll 不会修改已存在目录的权限。
	_ = os.Chmod(dir, 0o700)
	return dir, nil
}

// Path 返回配置文件的完整路径。
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, FileName), nil
}

// Load 读取配置文件并从系统钥匙串取回私钥密码；文件不存在时返回默认配置。
// 钥匙串读取失败时仍返回已读到的配置（密码为空）以及错误。
func Load() (*AppConfig, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	return load(path)
}

func load(path string) (*AppConfig, error) {
	cfg, err := LoadFrom(path)
	if err != nil {
		return nil, err
	}

	pass, err := keyring.Get(AppName, keyringUser)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
	case err != nil:
		return cfg, fmt.Errorf("从系统钥匙串读取私钥密码失败: %w", err)
	default:
		cfg.GPG.Passphrase = pass
	}
	return cfg, nil
}

const keysDirName = "keys"

// KeysDir 返回保存已导入密钥的目录（配置目录下的 keys），必要时创建。
func KeysDir() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, keysDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("创建密钥目录失败: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	return dir, nil
}

// KeyFile 返回 dir 中公钥或私钥的固定文件名。
func KeyFile(dir string, private bool) string {
	if private {
		return filepath.Join(dir, "private.key")
	}
	return filepath.Join(dir, "public.key")
}

// ReadKey 读取已导入的公钥或私钥；未导入时返回 nil, nil。
func ReadKey(dir string, private bool) ([]byte, error) {
	data, err := os.ReadFile(KeyFile(dir, private))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// WriteKey 把密钥原样保存到固定位置（权限 0600）；data 为空时删除已导入的密钥。
func WriteKey(dir string, private bool, data []byte) error {
	path := KeyFile(dir, private)
	if len(data) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

// LoadFrom 从指定路径读取配置文件，不访问钥匙串。
func LoadFrom(path string) (*AppConfig, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}

	cfg := DefaultConfig()
	if err := toml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	cfg.Normalize()
	return cfg, nil
}

// Save 把私钥密码存入系统钥匙串，其余配置写入配置文件。
func Save(cfg *AppConfig) error {
	path, err := Path()
	if err != nil {
		return err
	}
	return save(cfg, path)
}

func save(cfg *AppConfig, path string) error {
	// 记下原密码，写配置文件失败时恢复；读不到（非“不存在”）时无法回滚，照常保存。
	old, getErr := keyring.Get(AppName, keyringUser)
	canRollback := getErr == nil || errors.Is(getErr, keyring.ErrNotFound)
	if err := storePassphrase(cfg.GPG.Passphrase); err != nil {
		return fmt.Errorf("保存私钥密码到系统钥匙串失败: %w", err)
	}
	if err := SaveTo(cfg, path); err != nil {
		if canRollback {
			_ = storePassphrase(old)
		}
		return err
	}
	return nil
}

// storePassphrase 写入或清除钥匙串中的私钥密码。
func storePassphrase(pass string) error {
	if pass == "" {
		if err := keyring.Delete(AppName, keyringUser); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return err
		}
		return nil
	}
	return keyring.Set(AppName, keyringUser, pass)
}

// SaveTo 把配置（不含私钥密码）原子地写入指定路径，权限为 0600。
func SaveTo(cfg *AppConfig, path string) error {
	cfg.Normalize()
	data, err := toml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("序列化配置失败: %w", err)
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("写入配置文件失败: %w", err)
	}
	return nil
}

// writeFileAtomic 先写同目录下的临时文件再改名替换，
// 避免中途失败留下残缺文件，并保证最终权限为 perm。
func writeFileAtomic(path string, data []byte, perm os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), perm); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
