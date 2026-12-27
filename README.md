# MonbanVPN

**[日本語](README_ja.md)** | **[English](README_en.md)**

Windows と macOS の標準機能だけで接続できる、メールの確認コードつきのリモートアクセス VPN です。Yamaha RTX の下に置いた Linux サーバーで動かし、NAT の変更だけで切り替えられます。

A remote-access VPN with e-mail code authentication that works with the VPN clients built into Windows and macOS. It runs on a Linux server behind a Yamaha RTX, and switching over takes only a NAT change.

![構成図 / Network diagram](docs/images/topology.svg)

| | 日本語 | English |
|---|---|---|
| 概要 / Overview | [README_ja.md](README_ja.md) | [README_en.md](README_en.md) |
| ダウンロード / Download | [RHEL 系 (RPM)](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm)、[Ubuntu (deb)](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb) | [EL10 (RPM)](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm), [Ubuntu (deb)](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb) |
| 導入と設定 / Installation | [docs/install.md](docs/install.md) | [Summary](README_en.md#installation) |
| 利用者の接続方法 / Connecting | [docs/connect.md](docs/connect.md) | [Summary](README_en.md#connecting-from-a-device) |
| 変更履歴 / Changelog | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |
| 安全性 / Security assurance | [docs/security.md](docs/security.md) | [docs/security.md](docs/security.md) |
| 開発記録 / Development history | [docs/HISTORY.md](docs/HISTORY.md) | [docs/HISTORY.md](docs/HISTORY.md) |

前の名前は `secure_gate`、`vpngate_secure` です。筑波大学の「VPN Gate」とは関係ありません。 / Formerly `secure_gate` and `vpngate_secure`. Not related to the University of Tsukuba's "VPN Gate".

ライセンス / License: [MIT](LICENSE) © 2026 Masaru Sanuki, University of Tsukuba
