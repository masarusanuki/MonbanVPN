# 変更履歴 / Changelog

版の番号は[セマンティックバージョニング](https://semver.org/lang/ja/)に従います。1.0.0 より前は、互換性のない変更で 2 番目の数字を上げます。
Versions follow [Semantic Versioning](https://semver.org/). Before 1.0.0, incompatible changes raise the second number.

判断の理由と、検証で見つけた不具合は [docs/HISTORY.md](docs/HISTORY.md) にあります。
See [docs/HISTORY.md](docs/HISTORY.md) for the reasoning and the defects found in testing.

## [0.2.0] - 2026-12-27

### 重要 / Important

- RPM の名前を `vpngate` から `vpngate_secure` に変えました。筑波大学の「VPN Gate」とまぎらわしいためです。サービス名 (`vpngate-core` など)、コマンド名、設定ファイルの場所は変わりません。
- The RPM is now called `vpngate_secure` instead of `vpngate`, to avoid confusion with the University of Tsukuba's "VPN Gate". Service names (`vpngate-core` and so on), commands and file locations are unchanged.
- 0.1.0 からは上書きで更新できません。下の「0.1.0 からの更新」に従ってください。
- 0.1.0 cannot be upgraded in place. Follow "Upgrading from 0.1.0" below.

### 追加 / Added

- 1 つのアカウントで、複数の端末を同時に接続できるようにしました。新しいユーザーの初期値は 5 台で、1〜10 台から選べます。
- Several devices can be connected with one account at the same time. New users may use 5 devices by default, adjustable from 1 to 10.
- 接続状況、接続履歴、通信記録、Web 記録、通信量に端末名を記録し、端末ごとに絞り込みと CSV 保存ができるようにしました。ユーザーごとのログ画面に、使った端末の一覧を加えました。
- Device names are recorded in the connection status, connection history, traffic records, web records and traffic volume. Each can be filtered by device and saved as CSV. The per-user log page lists the devices used.
- 確認コードのメールに端末名を書くようにしました。
- Code e-mails now name the device.
- 管理画面の下に版の番号を表示します。
- The console shows the version at the bottom of each page.
- いつも最新版を指すダウンロード用のリンクを用意しました。
- A download link that always points to the latest version.
- この変更履歴を加えました。
- Added this changelog.

### 変更 / Changed

- 固定 IP のユーザーも複数の端末を使えます。最初の 1 台が固定 IP を使い、残りは自動で割り当てます。
- Users with a fixed IP can use several devices too. The first one gets the fixed IP and the others are assigned automatically.
- 確認コードの送信数の上限 (1 時間に 10 通) を、使える端末が 1 台増えるごとに 5 通増やしました。
- The limit of 10 code e-mails per hour grows by 5 for each additional device allowed.
- RTX の設定例を、準備から復旧まで詳しく書きました。
- The RTX configuration example now covers everything from preparation to rollback.
- Web プロキシが初期状態でオフであることを、手引きに明記し、試験で確認するようにしました。動作は変わりません。
- The guides now state that the web proxy is off by default, and a test checks it. Behaviour is unchanged.

### 0.1.0 からの更新 / Upgrading from 0.1.0

設定、利用者、ログは残ります。作業中は VPN が切れます。
Settings, users and logs are kept. The VPN is down during the upgrade.

```bash
sudo tar czpf /root/vpngate-backup.tar.gz /etc/vpngate /var/lib/vpngate /etc/strongswan/swanctl/conf.d
sudo dnf remove --noautoremove vpngate
sudo dnf install ./vpngate_secure-0.2.0-1.el10.noarch.rpm
[ ! -e /etc/vpngate/config.toml.rpmsave ] || sudo mv /etc/vpngate/config.toml.rpmsave /etc/vpngate/config.toml
sudo vpngate-setup --admin 管理者名 --email 管理者のメールアドレス
```

最初の設定で `--wan` を指定していた場合は、最後のコマンドにも同じ指定を付けてください。省略すると、インターネット側のインターフェースは自動検出に戻ります。最後のコマンドで、管理者のパスワードを設定し直します。共通フレーズと鍵は、今のものがそのまま使われます。既存のユーザーの端末数の上限は変わらないので、必要なら「ユーザー」画面で増やしてください。
If you passed `--wan` during the first setup, pass it again in the last command; otherwise the Internet-side interface goes back to automatic detection. The last command asks for the administrator's password again. The shared phrase and keys are kept. Existing users keep their current device limit; raise it on the user page if needed.

## [0.1.0] - 2026-12-26

最初の版です。主な機能は次のとおりです。
The first release. Main features:

- Windows / macOS の標準機能で接続できる L2TP/IPsec VPN (共通フレーズ、ユーザー名、パスワード)
- L2TP/IPsec VPN for the clients built into Windows and macOS (shared phrase, user name, password)
- ユーザーごとに選べる、メールの確認コードによる多要素認証
- E-mail code authentication, selectable per user
- ユーザー、アドレス、アクセス制限、メール、ログを扱う Web 管理画面
- Web console for users, addresses, access restrictions, mail and logs
- 改ざんを検知できる監査ログ、宛先 IP とプロトコルの記録、通信量の表示
- Tamper-evident audit log, records of destination IPs and protocols, and traffic volume
- 任意で使える Web プロキシ (利用者への説明と同意つき)
- Optional web proxy, with notice to and consent from users
- Yamaha RTX の内側に置き、NAT の変更だけで切り替える構成
- Can sit behind a Yamaha RTX and be switched in by changing only its NAT

[0.2.0]: https://github.com/masarusanuki/vpngate_secure/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/masarusanuki/vpngate_secure/releases/tag/v0.1.0
