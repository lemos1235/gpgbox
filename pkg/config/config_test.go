package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestLoadMissingReturnsDefault(t *testing.T) {
	cfg, err := LoadFrom(filepath.Join(t.TempDir(), "none.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, DefaultConfig()) {
		t.Fatalf("got %+v", cfg)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	in := &AppConfig{GPG: GPGConfig{
		Passphrase: "p@ss",
		Recipients: []string{" a@example.com", "", "0xDEADBEEF"},
		Armor:      true,
	}}
	if err := SaveTo(in, path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("perm = %o, want 600", perm)
	}

	out, err := LoadFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	want := GPGConfig{
		Recipients: []string{"a@example.com", "0xDEADBEEF"},
		Armor:      true,
	}
	if !reflect.DeepEqual(out.GPG, want) {
		t.Fatalf("got %+v, want %+v", out.GPG, want)
	}
}

func TestPassphraseKeptInKeyring(t *testing.T) {
	keyring.MockInit()
	path := filepath.Join(t.TempDir(), FileName)
	// 已有文件权限过宽时也要收紧。
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := save(&AppConfig{GPG: GPGConfig{Passphrase: "p@ss"}}, path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "p@ss") {
		t.Fatalf("passphrase written to file: %s", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("perm = %o, want 600", info.Mode().Perm())
	}
	cfg, err := load(path)
	if err != nil || cfg.GPG.Passphrase != "p@ss" {
		t.Fatalf("load: %+v, %v", cfg, err)
	}

	// 清空密码会从钥匙串删除。
	if err := save(&AppConfig{}, path); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get(AppName, keyringUser); err != keyring.ErrNotFound {
		t.Fatalf("passphrase not deleted: %v", err)
	}
}

func TestKeyStorage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if data, err := ReadKey(dir, false); data != nil || err != nil {
		t.Fatalf("empty: %q %v", data, err)
	}
	if err := WriteKey(dir, true, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(KeyFile(dir, true))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stat: %v %v", info, err)
	}
	if data, _ := ReadKey(dir, true); string(data) != "secret" {
		t.Fatalf("read = %q", data)
	}
	if data, _ := ReadKey(dir, false); data != nil {
		t.Fatalf("public key should be separate: %q", data)
	}
	// 空数据表示删除，重复删除不报错。
	for range 2 {
		if err := WriteKey(dir, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	if data, _ := ReadKey(dir, true); data != nil {
		t.Fatalf("not removed: %q", data)
	}
}

func TestSaveRollsBackKeyring(t *testing.T) {
	keyring.MockInit()
	if err := keyring.Set(AppName, keyringUser, "old"); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "missing-dir", FileName)
	if err := save(&AppConfig{GPG: GPGConfig{Passphrase: "new"}}, bad); err == nil {
		t.Fatal("save into missing dir should fail")
	}
	if got, _ := keyring.Get(AppName, keyringUser); got != "old" {
		t.Fatalf("keyring = %q, want old", got)
	}
}
