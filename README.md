# GPGBox

A lightweight desktop tool for encrypting and decrypting files with GPG. Built with
[MyGo](https://github.com/egoist/mygo), with OpenPGP implemented by
[ProtonMail/go-crypto](https://github.com/ProtonMail/go-crypto) — no local `gpg` installation required.

<p align="center"><img src="demo/screenshot.png" alt="GPGBox main window and settings" width="760"></p>

> The UI is currently in Chinese; menu and button labels are given below in the form
> **English** (中文).

## Usage

1. Open the app and click ⚙️ in the bottom-left corner (or the **Settings…** (设置…) menu item,
   `Cmd/Ctrl+,`). Import your public and private keys and enter the private key passphrase.
   Keys and passphrase are validated on save, and any problem is reported right away.
2. Choose or drag in a file, then click **Encrypt** (加密) or **Decrypt** (解密).
3. When done, pick an export location in the save dialog. If you cancel it, click
   **Export…** (导出…) to reopen it. After exporting, click **Show in Finder** (在 Finder 中显示).

## Configuration

The config directory is `~/Library/Application Support/GPGBox/` on macOS and `%APPDATA%\GPGBox\`
on Windows. It can be opened via the **Open Config Directory** (打开配置目录) menu item.

- **Keys**: public and private keys imported in Settings are copied to `keys/public.key` and
  `keys/private.key` in the config directory (mode `0600`), so the original files are no longer needed.
- **Passphrase**: stored in the system keychain (macOS Keychain / Windows Credential Manager),
  never written to any file.
- **Other options**: stored in `config.toml`:

```toml
[gpg]
recipients = []  # Encryption keys: fingerprints of the keys selected in Settings when the public key file contains several; empty means all
armor = false    # true for ASCII-armored output (.asc), false for binary (.gpg)
```

## Development

```bash
go tool mygo dev    # Dev mode, rebuilds automatically on code changes
make test           # Run tests
make darwin-arm64   # Build for darwin/arm64
make windows-amd64  # Build for windows/amd64
```

Build output goes to `build/<os>-<arch>/`.

## License

[MIT](LICENSE)
