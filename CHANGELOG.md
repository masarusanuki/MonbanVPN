# 変更履歴 / Changelog

版の番号は[セマンティックバージョニング](https://semver.org/lang/ja/)に従います。1.0.0 より前は、互換性のない変更で 2 番目の数字を上げます。
Versions follow [Semantic Versioning](https://semver.org/). Before 1.0.0, incompatible changes raise the second number.

判断の理由と、検証で見つけた不具合は [docs/HISTORY.md](docs/HISTORY.md) にあります。
See [docs/HISTORY.md](docs/HISTORY.md) for the reasoning and the defects found in testing.

## [1.0.0] - 2026-12-27

最初の正式版です。実機の Windows での接続、3 つの OS での自動試験、パッケージの署名がそろいました。  
The first stable release: a real Windows PC connects, the tests run by themselves on three operating systems, and the package is signed.

### 追加 / Added

- **Windows の利用者に渡す設定パッケージ (ZIP) を作れるようになりました。** 展開して `setup.cmd` をダブルクリックするだけで、接続の追加、接続後に認証ページを自動で開く設定、使い方の説明までそろいます。PowerShell を開く必要はありません。管理画面の「端末の設定」か、`monban_vpn_ctl client-file windows-zip ファイル名` で作れます。共通フレーズは入っていないので、これまでどおり別に伝えてください。  
  **A setup package (ZIP) for Windows users.** They extract it and double-click `setup.cmd`: the connection, the automatic sign-in page and the instructions are all set up, with no PowerShell to open. Build it from the console or with `monban_vpn_ctl client-file windows-zip FILE`. It does not contain the shared phrase, so keep telling users that separately.

### セキュリティ / Security

- **RPM に署名を付けました。** 公開鍵を登録し、`dnf` に `--setopt=localpkg_gpgcheck=1` を付けて入れると、偽物や書き換えられたものを断ります。手順と鍵の指紋は[手引き](docs/install.md#手順-4-monbanvpn-を入れる)にあります。これまでのコマンドでも更新できますが、その場合、署名の有無は確かめられません。0.9.2 以前の RPM と、Ubuntu 用の deb には署名がありません。  
  **The RPM is now signed.** Import the public key and install with `dnf --setopt=localpkg_gpgcheck=1`, and forged or altered packages are refused. The steps and the key fingerprint are in the [guide](docs/install.md#手順-4-monbanvpn-を入れる) (in Japanese). The previous command still works but does not check that a signature is present. RPMs up to 0.9.2 and the Ubuntu deb are not signed.

### 変更 / Changed

- **使い捨ての VM での結合試験を、`tests/vm/vm.sh test` の 1 つのコマンドで動かせるようにしました。** GitHub への変更のたびに、3 つの OS で自動的に動きます。どの試験が何を守っているかは [docs/security.md](docs/security.md) にまとめました。  
  **The end-to-end suites now run with a single command** and on every change in GitHub, on three operating systems. [docs/security.md](docs/security.md) (Japanese) says which test checks which defence.

### 修正 / Fixed

点検で見つかった問題を直しました。どれも公開済みの版にもあります。 / Problems found in a review. All of them are in the released versions too.

- **名前を変えながらログインに失敗し続けると、同じ接続元の利用者と管理者が全員、15 分間入れなくなる問題を直しました。** いつもの場所から入れていた人は、ほかの人の失敗では止めません。登録のない管理者名は 1 つにまとめて数えます。`monban_vpn_ctl access-reset` で、接続元ごとの制限も解けるようにしました。  
  **Repeated failed logins with changing names could shut out every user and administrator at that source address for 15 minutes.** People who have signed in from that place before are no longer stopped by other people's failures, unknown administrator names are counted as one, and `monban_vpn_ctl access-reset` now also clears the per-source limit.
- **確認コードを使う利用者の接続を、パスワードだけを知る人が、同じ接続元から切れてしまう問題を直しました。** 新しい接続には別のアドレスを渡し、コードが入ったときに古い接続を片付けます。  
  **Someone with only the password could disconnect an authorized session of a user who needs a code, from the same source address.** The new connection now gets a different address, and the old one is cleared when the code is entered.
- **認証の途中の接続を、パスワードだけを知る人が追い出せる問題を直しました。** 認証してからアドレスが決まるまでの間は、同じ利用者のほかの接続に譲りません。あわせて、固定 IP を使う利用者 (同時に 1 台の設定) は、前の接続が残っている間はつなぎ直せず、少し待つことになります。前は、別のアドレスが割り当てられていました。  
  **Someone with only the password could push aside a connection that was still being set up.** A reservation is no longer handed to another connection of the same user while it is fresh. Related: a user with a static address and a one-device limit now waits until the previous connection is cleared, instead of silently getting a different address.
- **確認コードの入力前に通していた DNS が、通信の記録に残らない問題を直しました。** TCP の問い合わせは通さないようにしました。  
  **DNS allowed before the code was not written to the traffic log.** TCP queries are no longer allowed.
- **サーバーの経路が増えても、確認コードの前に社内とみなす範囲が古いままになる問題を直しました。** 1 分ごとに見直します。  
  **The destinations treated as internal before the code were frozen when the rules were last written.** They are rechecked every minute.
- **保持期限ですべての記録が消えると、その後ずっと「改ざんが見つかりました」と表示される問題を直しました。**  
  **When log retention removed every record, the log was reported as falsified from then on.**
- **ログイン画面で試された、登録のない名前が警告メールに載ることがある問題を直しました。**  
  **A name typed at the sign-in page could appear in the alert e-mail even though it is not registered.**
- 利用者の一覧で「ロック中」と出る基準が、実際の制限と違っていた点を直しました。 / The "locked" mark in the user list used the wrong threshold.

### 覚えておくこと / Worth knowing

- **`monban_vpn_ctl access-reset` は、接続元の制限だけでなく「VPN から管理画面を開ける利用者」も初期値 (全員) に戻します。** これまでもそうでしたが、どこにも書いていませんでした。実行後は `set access admin_vpn=名前` で設定し直してください。コマンドも、戻したことを画面に出すようにしました。  
  **`monban_vpn_ctl access-reset` also resets who may open the console over the VPN back to everyone**, not just the source-address limits. That was always true but undocumented; the command now says so, and `set access admin_vpn=NAME` puts it back.
- RTX などのルーターでは、**UDP 500 と UDP 4500 に加えて ESP の転送も要ります** (自分でグローバル IP を持つ端末が使います)。手引きが 2 つだけと書いていたのを直しました。  
  Routers must forward **ESP as well as UDP 500 and 4500**; the guide said only the two.

## [0.9.2] - 2026-12-27

### セキュリティ / Security

- **確認コードを入力しない接続を繰り返しても、社内の回線でインターネットを使い続けられないようにしました。** 1 時間に 3 回あると、その利用者は、次の接続からコードを入力するまでインターネットも使えません。コードを入力すると、すぐ元に戻ります。管理者には、警告の通知先へメールで知らせます。  
  **Connecting again and again without entering the code no longer gives continued use of the office internet line.** After three such connections within an hour, that user gets no internet either until the code is entered. Entering the code restores normal use at once. Administrators are told by e-mail at the alert address.

## [0.9.1] - 2026-12-27

### 修正 / Fixed

- **多要素認証を使うと、Windows が接続の 2〜3 秒後に VPN を切り、ログインできない問題を直しました。** Windows の通信確認を認証ページへ転送していたため、Windows が「認証が必要な回線」とみなして切っていました。  
  **With multi-factor authentication on, Windows dropped the VPN two or three seconds after connecting, so signing in was impossible.** The connectivity check Windows makes was redirected to the sign-in page, which made Windows treat the VPN as a network needing a login and hang up.

### 変更 / Changed

- **確認コードを入力する前でも、インターネットは使えるようになりました。社内には、これまでどおり入力するまで届きません。** 確認コードのメールを同じ端末で読めます。**社内でグローバル IP を使っている場合は、更新したらすぐに、その範囲を `sudo monban_vpn_ctl set network 'intranet_networks=範囲'` で指定してください。** 指定するまでは、コードの入力前でも届きます。これまでどおり何も通さないようにするには `sudo monban_vpn_ctl set network before_code=none` を実行します。Web 通信を記録する設定のときは、これまでどおり何も通しません。  
  **The internet can now be used before the code is entered. The internal network still cannot.** The e-mail with the code can therefore be read on the same device. **If your internal network uses public IP addresses, list them right after updating with `sudo monban_vpn_ctl set network 'intranet_networks=RANGES'`;** until then they can be reached before the code is entered. To block everything as before, run `sudo monban_vpn_ctl set network before_code=none`. When web traffic is recorded, everything stays blocked as before.

## [0.9.0] - 2026-12-27

### 変更 / Changed

- **VPN で接続した端末から、管理画面を開けるようになりました。更新すると、認証を終えた VPN の利用者全員が `https://10.99.0.1:8443/` のログイン画面まで開けます。** ログインには、これまでどおり管理者のパスワードと確認コードが必要です。管理する人だけに絞るには `sudo monban_vpn_ctl set access admin_vpn=ユーザー名`、これまでどおり閉じるには `sudo monban_vpn_ctl set access admin_vpn=` を実行します。「アクセス制限」画面でも変えられます。  
  **The console can now be opened from devices on the VPN. After updating, every VPN user who has finished signing in can reach the login page at `https://10.99.0.1:8443/`.** Logging in still needs an administrator's password and code. To allow only certain people, run `sudo monban_vpn_ctl set access admin_vpn=NAME`; to keep it closed as before, run `sudo monban_vpn_ctl set access admin_vpn=`. The access page has the same setting.

## [0.8.0] - 2026-12-27

### セキュリティ / Security

- **root で動く部分を、専用の囲いに入れました** (#94)。RHEL 系では SELinux、Ubuntu では AppArmor の方針が付き、更新するだけで有効になります。認証の中心 (core) と、VPN の接続を受ける部分 (xl2tpd と pppd) は、使うファイルと、決まった数個のプログラムにしか触れません。奪われても、シェルや別のプログラムを動かしたり、サーバーのパスワードや SSH の鍵を読んだりはできません。  
  **The parts that run as root are now confined** (#94), by SELinux on RHEL-family systems and AppArmor on Ubuntu. Updating is enough to turn this on. The authentication core and the part that accepts VPN connections (xl2tpd and pppd) can reach only the files they use and a few fixed programs. If taken over, they cannot start a shell or other programs, or read the server's password file or SSH keys.
- **core から systemd と strongSwan への口をなくしました**。どちらも、頼めば囲いの外で命令を実行できる口です。サービスの起動や共通フレーズの反映など、決まった 6 つの操作だけを行う小さな代行 (`monban_vpn_ops`) を通します。  
  **Core can no longer talk to systemd or strongSwan directly.** Either could be asked to run commands outside the confinement. A small helper (`monban_vpn_ops`) now performs six fixed operations, such as starting services and loading the shared phrase.

### 変更 / Changed

- ユーザー名と管理者名に、メールアドレスをそのまま使えるようになりました。64 文字までで、`@` も使えます (これまでは 32 文字まで)。  
  User and administrator names can now be e-mail addresses. They may be up to 64 characters long (previously 32) and contain `@`.
- `monban_vpn_ctl` に `help` と `man` を加えました。全てのコマンドと設定項目に、説明と例が付きます。`man monban_vpn_ctl` でも読めます。  
  `monban_vpn_ctl` now has `help` and `man`, with a description and examples for every command and setting (in Japanese). `man monban_vpn_ctl` works too.
- 初期設定の最後の案内と手引きに、ルーターの内側に置く場合の `public_ip` を書きました。設定しないと Windows から接続できません。  
  The final message of the setup command and the guide now mention `public_ip`, which Windows needs when the server is behind a router.
- pppd は、`/etc/ppp/` の一般の設定とスクリプトを使わなくなりました。MonbanVPN の動作に要る設定は、全て自分で用意しています。  
  pppd no longer uses the general settings and scripts in `/etc/ppp/`. MonbanVPN supplies every setting it needs.

### 修正 / Fixed

- Web プロキシを止めたときに、害のないエラー (Traceback) がログに出ていました。  
  Stopping the web proxy no longer leaves a harmless error (traceback) in the log.

### 既知の問題 / Known issues

- **囲いがあっても、VPN の中身は守れません**: core は利用者の情報とファイアウォールを扱うので、奪われると、VPN の利用者になりすまされたり、通信の遮断を外されたりします。このサーバーは、引き続き VPN 専用にしてください。  
  **Confinement does not protect the VPN itself**: Core handles user data and the firewall, so whoever takes it over can impersonate VPN users or lift the blocking. Keep the server dedicated to the VPN.
- **0.7.0 以前から更新した直後は、接続を受ける部分だけ、まだ囲いの外で動いています**: 接続中の人を切らないためです。サーバーを再起動するか、`sudo systemctl restart monban_vpn_l2tp` を実行すると囲いに入ります。接続中の人は切れます。  
  **Right after updating from 0.7.0 or earlier, the part that accepts connections is still unconfined**, so that connected users are not dropped. Reboot the server or run `sudo systemctl restart monban_vpn_l2tp` to confine it. This disconnects current users.

## [0.7.0] - 2026-12-27

### 追加 / Added

- ブラウザーがなくても、`monban_vpn_ctl` で利用者の追加や変更、設定、共通フレーズの表示と変更、接続の確認と切断、端末用ファイルの作成ができるようになりました。  
  `monban_vpn_ctl` can now add and change users, change settings, show and change the shared phrase, list and drop connections, and create device files, so no browser is needed.
- 利用者を追加すると、本人に渡すサーバーアドレス、共通フレーズ、ユーザー名、パスワードをまとめて表示します (画面とコマンド)。メールが未設定で確認コードを送れないときは、その場で知らせます。  
  Adding a user now shows everything to hand over: server address, shared phrase, user name and password (console and command). It also warns you if verification codes cannot be sent because mail is not configured.

### 修正 / Fixed

- ディスク不足などで切断の記録に失敗し、削除した利用者の接続だけが残っていると、プロキシ設定の保存が途中で止まることがありました。その場合も、残りの利用者の切断とプロキシへの反映を最後まで行います。  
  Saving the proxy settings could stop halfway if a deleted user's connection was still recorded, for example after the disk filled up. The remaining users are now disconnected and the proxy is updated in that case too.

### 内部 / Internal

- 全ての関数に型を書き、CI で型検査 (mypy) と静的検査 (ruff) を行うようにしました。  
  Every function now has type annotations, and CI runs type checks (mypy) and static checks (ruff).

## [0.6.0] - 2026-12-27

### 変更 / Changed

- 名前を **MonbanVPN** に変えました。日本語の「門番」からです。コマンド、サービス、設定の場所は `monban_vpn` か `monban_vpn_○○` になります。更新すると、設定、利用者、ログは自動で移ります。**更新中は接続中の利用者が切れます。**  
  The project is now called **MonbanVPN**, after the Japanese word for gatekeeper. Commands, services and paths are named `monban_vpn` or `monban_vpn_*`. Settings, users and logs move automatically when you update. **Connected users are disconnected during the update.**
- 前の名前のパッケージは、どの版からでも、新しいパッケージを入れると自動で入れ替わります。前の名前で作ったバックアップも復元できます。  
  Installing the new package replaces the old one automatically, whichever version you have. Backups made under the previous names can still be restored.
- 自作のスクリプトや監視、ダウンロードの自動化で古い名前を使っている場合は、書き換えてください。手引きのとおりに作った定期バックアップは、自動で `/etc/cron.d/monban_vpn_backup` に替えます。  
  Update your own scripts, monitoring and automated downloads if they use the old names. The scheduled backup described in the guide is changed to `/etc/cron.d/monban_vpn_backup` automatically.
- strongSwan などの設定ファイルを手で変えていた場合、変更は引き継がれません。元のファイルを `/etc/monban_vpn/old/` に残すので、必要な分を書き写してください。  
  Manual changes to the strongSwan and similar files are not carried over. The previous files are kept in `/etc/monban_vpn/old/` for reference.
- RHEL 系で更新すると、`remove failed` や `Unit ... not found` のような警告が出ます。古い名前のファイルがすでに移っているためで、問題はありません。  
  On RHEL-family systems the update prints warnings such as `remove failed` and `Unit ... not found`. They only mean the old files have already moved, and are harmless.

| 種類 / Kind | 0.5.0 | 0.6.0 から / From 0.6.0 |
|---|---|---|
| RPM / deb | `secure_gate` / `secure-gate` | `monban_vpn` / `monban-vpn` |
| コマンド / Commands | `secure_gate_ctl`、`secure_gate_setup` | `monban_vpn_ctl`、`monban_vpn_setup` |
| サービスと専用ユーザー / Services and system users | `secure_gate_○○` | `monban_vpn_○○` |
| 設定、データ、ログ / Settings, data, logs | `/etc/secure_gate` など / and so on | `/etc/monban_vpn`、`/var/lib/monban_vpn`、`/var/log/monban_vpn` |

これより下の説明に出てくる名前は、当時のものです。それより前の名前との対応は、0.5.0 の表にあります。
The entries below use the names of their time. The table under 0.5.0 lists the earlier names.

## [0.5.0] - 2026-12-27

### 変更 / Changed

- 名前を `vpngate_secure` から `secure_gate` に変えました。リポジトリ、パッケージ、コマンド、サービス、設定の場所が全て変わります。更新すると、設定、利用者、ログは自動で移ります。**更新中は接続中の利用者が切れます。**  
  The project is now called `secure_gate` instead of `vpngate_secure`. The repository, packages, commands, services and paths all change. Settings, users and logs move automatically when you update. **Connected users are disconnected during the update.**
- 前のパッケージは、新しいパッケージを入れると自動で入れ替わります。0.1.0 からも、同じ手順で更新できるようになりました。  
  Installing the new package replaces the old one automatically. This now works from 0.1.0 as well.
- 自作のスクリプトや監視、ダウンロードの自動化で古い名前を使っている場合は、書き換えてください。手引きのとおりに作った定期バックアップは、自動で `/etc/cron.d/secure_gate_backup` に替えます。  
  Update your own scripts, monitoring and automated downloads if they use the old names. The scheduled backup described in the guide is changed to `/etc/cron.d/secure_gate_backup` automatically.
- strongSwan などの設定ファイルを手で変えていた場合、変更は引き継がれません。元のファイルを `/etc/secure_gate/old/` に残すので、必要な分を書き写してください。  
  Manual changes to the strongSwan and similar files are not carried over. The previous files are kept in `/etc/secure_gate/old/` for reference.
- 前の名前で作ったバックアップも、そのまま復元できます。  
  Backups made under the previous names can still be restored.
- RHEL 系で更新すると、`remove failed` や `Unit ... not found` のような警告が出ます。古い名前のファイルがすでに移っているためで、問題はありません。  
  On RHEL-family systems the update prints warnings such as `remove failed` and `Unit ... not found`. They only mean the old files have already moved, and are harmless.
- ライセンスを MIT に決めました。著作権表示を残せば、自由に使い、改変し、配布できます。  
  The license is now MIT: use, modify and redistribute it freely, as long as the copyright notice is kept.

| 種類 / Kind | 0.3.1 まで / Up to 0.3.1 | 0.4.0 | 0.5.0 から / From 0.5.0 |
|---|---|---|---|
| RPM / deb | `vpngate_secure` / `vpngate-secure` | `vpngate_secure` / `vpngate-secure` | `secure_gate` / `secure-gate` |
| コマンド / Commands | `vpngate-ctl`、`vpngate-setup` | `vpngate_secure_ctl`、`vpngate_secure_setup` | `secure_gate_ctl`、`secure_gate_setup` |
| サービスと専用ユーザー / Services and system users | `vpngate-○○` | `vpngate_secure_○○` | `secure_gate_○○` |
| 設定、データ、ログ / Settings, data, logs | `/etc/vpngate` など / and so on | `/etc/vpngate_secure` など / and so on | `/etc/secure_gate`、`/var/lib/secure_gate`、`/var/log/secure_gate` |

これより下の説明に出てくる名前は、当時のものです。
The entries below use the names of their time.

## [0.4.0] - 2026-12-27

### 変更 / Changed

- 名前を全て `vpngate_secure` に揃えました。「VPN Gate」との読み違いを防ぐためです。更新すると、設定、利用者、ログは新しい場所へ自動で移ります。**更新中は接続中の利用者が切れます。**  
  Everything is now named `vpngate_secure`, so it cannot be mistaken for "VPN Gate". Settings, users and logs move to the new places automatically when you update. **Connected users are disconnected during the update.**
- 自作のスクリプトや監視で古い名前を使っている場合は、書き換えてください。手引きのとおりに作った `/etc/cron.d/vpngate-backup` は、自動で `/etc/cron.d/vpngate_secure_backup` に替えます。  
  Update your own scripts and monitoring if they use the old names. `/etc/cron.d/vpngate-backup`, if created as the guide describes, is changed to `/etc/cron.d/vpngate_secure_backup` automatically.
- 0.3.1 までに作ったバックアップも、そのまま復元できます。  
  Backups made with 0.3.1 and earlier can still be restored.
- RHEL 系で更新すると、`/etc/vpngate: remove failed` や `Unit vpngate-core.service not found` のような警告が出ます。古い名前のファイルがすでに移っているためで、問題はありません。  
  On RHEL-family systems the update prints warnings such as `/etc/vpngate: remove failed` and `Unit vpngate-core.service not found`. They only mean the old files have already moved, and are harmless.
- strongSwan などの設定ファイルを手で変えていた場合、変更は引き継がれません。元のファイルを `/etc/vpngate_secure/old/` に残すので、必要な分を書き写してください。  
  Manual changes to the strongSwan and similar files are not carried over. The previous files are kept in `/etc/vpngate_secure/old/` for reference.
- deb の名前は `vpngate-secure` のままです。deb の名前には下線を使えないためです。  
  The deb is still called `vpngate-secure`, because Debian package names cannot contain underscores.

| 種類 / Kind | 0.3.1 まで / Up to 0.3.1 | 0.4.0 から / From 0.4.0 |
|---|---|---|
| コマンド / Commands | `vpngate-ctl`、`vpngate-setup` | `vpngate_secure_ctl`、`vpngate_secure_setup` |
| サービス / Services | `vpngate-core` など 5 つ / and four more | `vpngate_secure_core` など / and so on |
| システムのユーザー / System users | `vpngate-admin`、`vpngate-portal` | `vpngate_secure_admin`、`vpngate_secure_portal` |
| 設定 / Settings | `/etc/vpngate` | `/etc/vpngate_secure` |
| データ / Data | `/var/lib/vpngate` | `/var/lib/vpngate_secure` |
| ログ / Logs | `/var/log/vpngate` | `/var/log/vpngate_secure` |
| nftables、firewalld | `vpngate` | `vpngate_secure` |

これより下の、0.3.1 までの説明に出てくるコマンドと場所は、当時の名前です。
Commands and paths in the entries below, up to 0.3.1, use the names of that time.

## [0.3.1] - 2026-12-27

セキュリティの修正版です。更新したあと、**`sudo systemctl restart vpngate-l2tp` を実行するか、サーバーを再起動してください**。L2TP のサービスの修正はそこで有効になります。接続中の利用者は切れます。
This is a security release. After updating, **run `sudo systemctl restart vpngate-l2tp` or reboot**. The L2TP service fix takes effect then, and connected users are disconnected.

### 変更 / Changed

- `wan_iface` から入って VPN 以外へ抜ける通信を、既定で遮断します。サーバーをルーターとしても使っている場合は、更新の前に `/etc/vpngate/config.toml` へ `route_others = true` を書き足してください。コンテナなどの公開ポートと、サーバーや LAN の側から始めた通信には影響しません。  
  Traffic that enters on `wan_iface` and leaves anywhere but the VPN is now blocked by default. If the server is also a router, add `route_others = true` to `/etc/vpngate/config.toml` before updating. Published container ports and connections started from the server or the LAN are not affected.
- 内部用のポートを 570〜578 に変えました。端末やルーターの設定を変える必要はありません。  
  Internal ports moved to 570-578. Nothing changes on devices or routers.
- `vpngate-ctl` でのバックアップの作成と復元を、監査ログに残し、通知先にもメールで知らせます。  
  Creating and restoring backups with `vpngate-ctl` is now logged and reported by e-mail.

### セキュリティ / Security

0.3.0 を Fable 5.2 で点検し、見つかった次の問題を直しました。インターネットから誰でも悪用できるものはありませんでした。詳しくは[開発記録](docs/HISTORY.md)と、ラベル `security` の Issue にあります。
Version 0.3.0 was audited with Fable 5.2, and the problems below are fixed. None could be exploited by just anyone on the Internet. See the [development history](docs/HISTORY.md) and the issues labelled `security` for details.

- [中] Web 画面から core への接続数の上限が効いていない (#57 の直し漏れ)  
  [Medium] The connection cap between the web processes and core was never applied (incomplete fix of #57)
- [中] 管理画面へのログインを同時に試すと、core がメモリーを使い過ぎる  
  [Medium] Parallel console logins could exhaust memory in core
- [中] L2TP のサービスを奪われると、サーバー全体の root を取られる (#67 の直し漏れ)  
  [Medium] Taking over the L2TP service meant full root on the server (incomplete fix of #67)
- [中] サーバーの一般ユーザーが、内部用のポートを先に使える (#69)  
  [Medium] Local users of the server could take the internal ports first (#69)
- [軽] わざと失敗を続けて、管理者がログインできないようにできる (#62 の直し漏れ)  
  [Low] Deliberate failures could keep administrators from signing in (incomplete fix of #62)
- [軽] DHCP の応答を待つ間にパスワードを変えても、古いパスワードの接続が成立する (#63 の直し漏れ)  
  [Low] A sign-in waiting for DHCP survived a password reset (incomplete fix of #63)
- [軽] 遮断ルールの変更に失敗すると、利用者を切断できない (#55 の直し漏れ)  
  [Low] Users were not disconnected if changing the firewall failed (incomplete fix of #55)
- [軽] 記録に失敗すると、確認コードを何度でも試せる  
  [Low] Code attempts were not limited while the log could not be written
- [軽] 監査ログの先頭を消しても、古い版のログと偽れば検査を通る (#61 の直し漏れ)  
  [Low] Cutting the start of the audit log passed verification if disguised as an old version (incomplete fix of #61)
- [軽] 細工したバックアップを復元すると、IPsec の設定に命令を入れられる  
  [Low] Restoring a crafted backup could inject commands into the IPsec settings
- [軽] 入力の確認の細かな漏れ (#68 の直し漏れ)  
  [Low] Small gaps in input checks (incomplete fix of #68)
- [軽] VPN と関係のない通信も、サーバーを通り抜けられる  
  [Low] Traffic unrelated to the VPN could pass through the server
- [軽] LAN の別の機器が使っているアドレスを、端末に渡すことがある  
  [Low] A device could be given an address already used on the LAN
- [軽] プロキシが、標準の Squid と同じユーザーで動く  
  [Low] The proxy ran as the same user as the system's own Squid
- [軽] Ubuntu で、初期設定の前に標準の xl2tpd が IPsec なしで待ち受ける  
  [Low] On Ubuntu the stock xl2tpd listened without IPsec before setup
- [軽] LAN から何も送らない接続を溜めると、管理画面が遅くなる (#45 の直し漏れ)  
  [Low] Idle connections from the LAN slowed the console (incomplete fix of #45)
- [軽] 同時に使える端末の数を減らしても、接続中の端末が残る  
  [Low] Lowering the device limit left extra devices connected
- [軽] 配布と手引きの改善  
  [Low] Distribution and documentation

### 修正 / Fixed

- 別のサーバーのバックアップを復元すると、HTTPS の復号で証明書の警告が出続けることがある問題を直しました。  
  After restoring a backup from another server, HTTPS inspection could keep causing certificate warnings. This is fixed.

### 既知の問題 / Known issues

- **プロキシの記録には、抜け道がある**: プロキシを通るのは TCP 80 番と 443 番だけです。ほかのポートの Web サイトは、宛先の IP アドレスとポートが通信記録に残りますが、サイト名や URL は残りません。また、復号しない接続のサイト名は端末の自己申告なので、偽ることができます。実際の宛先は、通信記録の IP アドレスで確かめてください。  
  **Proxy records can be evaded**: Only TCP ports 80 and 443 go through the proxy. For sites on other ports the traffic log has the IP address and port, but no site name or URL. Site names of connections that are not decrypted are reported by the device and can be false. Check the real destination by the IP address in the traffic log.
- **core は実質的に完全な root で、SELinux と AppArmor による制限もない**: core は systemd にサービスの起動を頼むため、奪われるとサーバー全体の root を取られます。SELinux と AppArmor は有効のまま使えますが、vpngate_secure のプロセスを個別に制限する方針は入っていません。守りは、Web 画面を権限のないユーザーで動かし、core に渡せる操作を絞ることで行っています。  
  **Core is effectively full root, with no SELinux or AppArmor confinement**: Core asks systemd to start services, so taking it over means root on the server. SELinux and AppArmor can stay on, but no policy confines the vpngate_secure processes. Protection relies on running the web pages as unprivileged users and limiting what they can ask core to do.
- 署名のないパッケージ (#70) と、確認コードのメールの上限 (#71) は、[0.2.0](#020---2026-12-27) に書いたままです。  
  Unsigned packages (#70) and the limit on code e-mails (#71) remain as described under [0.2.0](#020---2026-12-27).

## [0.3.0] - 2026-12-27

### 追加 / Added

- Ubuntu Server 24.04 / 26.04 LTS に対応しました。`vpngate-secure` という名前の deb で配布します。機能は RPM と同じです。  
  Ubuntu Server 24.04 and 26.04 LTS are now supported, with a deb called `vpngate-secure`. It has the same features as the RPM.
- バックアップを使って、RHEL 系と Ubuntu の間で引っ越せます。  
  Backups can be used to move between EL10 and Ubuntu.

### 変更 / Changed

- リポジトリを公開しました。ログインしなくてもダウンロードできます。  
  The repository is now public, so downloads no longer need a GitHub login.
- `vpngate-setup` に `--no-firewall` を加えました。firewalld にも ufw にも効きます。これまでの `--no-firewalld` も使えます。  
  `vpngate-setup` has a new `--no-firewall` option that covers both firewalld and ufw. The old `--no-firewalld` still works.

### 修正 / Fixed

- gunicorn が新しくなると、管理画面と認証ページが起動しなくなる問題を、先回りして直しました。  
  A newer gunicorn would have stopped the console and the sign-in page from starting. This is fixed in advance.

## [0.2.0] - 2026-12-27

### 重要 / Important

- RPM の名前を `vpngate` から `vpngate_secure` に変えました。筑波大学の「VPN Gate」とまぎらわしいためです。サービス名 (`vpngate-core` など)、コマンド名、設定ファイルの場所は変わりません。  
  The RPM is now called `vpngate_secure` instead of `vpngate`, to avoid confusion with the University of Tsukuba's "VPN Gate". Service names (`vpngate-core` and so on), commands and file locations are unchanged.
- 0.1.0 からは上書きで更新できません。下の「0.1.0 からの更新」に従ってください。  
  0.1.0 cannot be upgraded in place. Follow "Upgrading from 0.1.0" below.

### 追加 / Added

- 1 つのアカウントで、複数の端末を同時に接続できるようにしました。新しいユーザーの初期値は 5 台で、1〜10 台から選べます。  
  Several devices can be connected with one account at the same time. New users may use 5 devices by default, adjustable from 1 to 10.
- 接続状況、接続履歴、通信記録、Web 記録、通信量に端末名を記録し、端末ごとに絞り込みと CSV 保存ができるようにしました。ユーザーごとのログ画面に、使った端末の一覧を加えました。  
  Device names are recorded in the connection status, connection history, traffic records, web records and traffic volume. Each can be filtered by device and saved as CSV. The per-user log page lists the devices used.
- 確認コードのメールに端末名を書くようにしました。  
  Code e-mails now name the device.
- 管理画面の下に版の番号を表示します。  
  The console shows the version at the bottom of each page.
- いつも最新版を指すダウンロード用のリンクを用意しました。  
  A download link that always points to the latest version.
- 設定、利用者、ログを、暗号化した 1 つのファイルにバックアップして、復元できるようにしました。管理画面の「設定」か `vpngate-ctl backup` で作り、`vpngate-ctl restore` で戻します。  
  Settings, users and logs can be backed up to one encrypted file and restored. Create it on the settings page or with `vpngate-ctl backup`, and restore it with `vpngate-ctl restore`.
- README を日本語版と英語版に分けました。  
  The README now has separate Japanese and English versions.
- この変更履歴を加えました。  
  Added this changelog.

### 変更 / Changed

- 固定 IP のユーザーも複数の端末を使えます。最初の 1 台が固定 IP を使い、残りは自動で割り当てます。  
  Users with a fixed IP can use several devices too. The first one gets the fixed IP and the others are assigned automatically.
- 確認コードの送信数の上限 (1 時間に 10 通) を、使える端末が 1 台増えるごとに 5 通増やしました。  
  The limit of 10 code e-mails per hour grows by 5 for each additional device allowed.
- RTX の設定例を、準備から復旧まで詳しく書きました。  
  The RTX configuration example now covers everything from preparation to rollback.
- Web プロキシが初期状態でオフであることを、手引きに明記し、試験で確認するようにしました。動作は変わりません。  
  The guides now state that the web proxy is off by default, and a test checks it. Behaviour is unchanged.
- 利用者の追加、変更、パスワード再設定、ロック解除、削除に、管理者パスワードの入力が必要になりました。  
  Adding, changing, unlocking or deleting users and resetting their passwords now requires the administrator's password.
- 接続先を 1 分に 1,000 種類より多く使った人の通信記録は、残りを「(その他)」の行にまとめます。  
  When one user contacts more than 1,000 distinct destinations in a minute, the rest are counted in a single "(その他)" (others) row.
- 英数字、ハイフン、下線以外を含む端末名は、確認コードのメールでは「不明」と表示します。管理画面には元の名前が出ます。  
  Device names with anything other than letters, digits, hyphens and underscores appear as "不明" (unknown) in code e-mails. The console still shows them.
- `wan_iface` に `ppp0` のような名前は使えなくなりました。PPPoE の終端はルーターで行ってください。  
  `wan_iface` no longer accepts names such as `ppp0`. Terminate PPPoE on the router.

### セキュリティ / Security

公開前の点検で見つけた問題を直しました。0.1.0 を使っている場合は、更新してください。
Problems found in a review before this release are fixed. If you run 0.1.0, please upgrade.

- [重大] 少数の接続で認証ページと管理画面を止められる  
  [High] A few idle connections could block the sign-in page and the console
- [重大] 認証前の DNS への接続で、全員の接続処理を止められる  
  [High] Slow DNS connections before MFA could stop sign-ins for everyone
- [重大] VPN 利用者が、ほかの人の IPsec の接続を横取りできる  
  [High] A VPN user could divert another user's IPsec connection
- [重大] プロキシの管理用の照会から、ほかの人が開いている URL が見える  
  [High] The proxy's management page exposed URLs other users were opening
- [中] ログイン中の管理画面を乗っ取られると、利用者を自由に変えられる  
  [Medium] A hijacked console session could change users freely
- [中] パスワードだけを知る人が、本人の認証済みの接続を切れる  
  [Medium] Someone with only the password could disconnect the user's verified sessions
- [中] 1 つのアカウントで、割り当てるアドレスを使い切れる  
  [Medium] One account could use up the address pool
- [中] LAN の DHCP を使う設定で、同じ人の 2 台が同時に接続すると両方切れる  
  [Medium] With LAN DHCP, two devices of one user connecting together were both dropped
- [中] 攻撃者が決めた文章が、確認コードのメールに載る  
  [Medium] Text chosen by an attacker appeared in code e-mails
- [中] 記録を際限なく増やして、ディスクを埋められる  
  [Medium] Records could be grown without limit to fill the disk
- [中] ディスクがいっぱいになると、利用者を切断できない  
  [Medium] Users could not be disconnected when the disk was full
- [中] サーバーで PPPoE を使うと、認証前の遮断が効かないことがある  
  [Medium] With PPPoE on the server itself, blocking before MFA could fail
- [中] Web 画面のプロセスを奪われると、core を止められる  
  [Medium] A compromised web process could stall core
- [中] VPN の名前から、Windows 用スクリプトに命令を入れられる  
  [Medium] The VPN name could inject commands into the Windows script
- [中] 共通フレーズを知る人が、ほかの人の接続へパケットを送り込める  
  [Medium] Someone with the shared phrase could inject packets into another user's connection
- [軽] 警告メールを止めたり、記録を残さずに設定を変えたりできる  
  [Low] Alerts could be silenced and some changes left no record
- [軽] 監査ログの先頭を消しても検査を通る。syslog 転送が止まることがある  
  [Low] Removing the start of the audit log passed verification; syslog forwarding could stop
- [軽] わざと失敗を続けて、ほかの人を締め出せる  
  [Low] Deliberate failures could lock other people out
- [軽] パスワードを変えても、接続の途中だった人は入れる  
  [Low] A sign-in in progress survived a password reset
- [軽] 切断した人のアドレスが、すぐ別の人に割り当てられる  
  [Low] A freed address was given to someone else at once
- [軽] 遮断の細かな漏れ (利用者どうしの通信、サーバー内からのプロキシ利用)  
  [Low] Small gaps in blocking (client-to-client, proxy use from the server itself)
- [軽] パッケージを削除しても、転送とファイアウォールの許可が残る  
  [Low] Removing the package left forwarding and firewall openings behind
- [軽] L2TP のサービスの権限が広い  
  [Low] The L2TP service had broad privileges
- [軽] CSV とログの表示を乱す文字  
  [Low] Characters that could disturb CSV files and log displays

### 既知の問題 / Known issues

- **サーバーの一般ユーザーが、内部用のポートを先に使える**: 認証ページとプロキシが使うポート (10080 など) は 1024 より大きいため、サービスが止まっている間に、サーバーにログインできる一般ユーザーが先に開けます。偽の認証ページを出されるおそれがあります。このサーバーには、管理者以外のアカウントを作らないでください。  
  **Local users of the server can take the internal ports first**: The sign-in page and the proxy use ports above 1024 (such as 10080), so a user who can log in to the server could open them while a service is down and show a fake sign-in page. Do not create accounts for anyone but administrators on this server.
- **RPM に署名がない**: GPG の署名がないため、ダウンロードしたファイルは、リリースのページにある SHA-256 と見比べて確かめてください。  
  **The RPM is not signed**: There is no GPG signature. Check downloads against the SHA-256 on the release page.
- **パスワードを知る人が、確認コードのメールを上限まで送らせられる**: 1 時間に 30 通 (初期値の 5 台の場合) の上限に達すると、本人もしばらくコードを受け取れません。心当たりのないコードが続くときは、管理画面でパスワードを再設定してください。  
  **Someone with a user's password can use up that user's code e-mails**: Once the hourly limit is reached (30 with the default of 5 devices), the user cannot receive codes for a while either. If unexpected codes keep arriving, reset the password in the console.

### 0.1.0 からの更新 / Upgrading from 0.1.0

0.5.0 からは、特別な手順は要りません。最新のパッケージを入れるだけで、設定、利用者、ログが移ります。既存のユーザーの端末数の上限は 1 台のままなので、必要なら「ユーザー」画面で増やしてください。
From 0.5.0 on, no special steps are needed: install the latest package and settings, users and logs are carried over. Existing users keep their limit of one device; raise it on the user page if needed.

## [0.1.0] - 2026-12-26

最初の版です。主な機能は次のとおりです。
The first release. Main features:

- Windows / macOS の標準機能で接続できる L2TP/IPsec VPN (共通フレーズ、ユーザー名、パスワード)  
  L2TP/IPsec VPN for the clients built into Windows and macOS (shared phrase, user name, password)
- ユーザーごとに選べる、メールの確認コードによる多要素認証  
  E-mail code authentication, selectable per user
- ユーザー、アドレス、アクセス制限、メール、ログを扱う Web 管理画面  
  Web console for users, addresses, access restrictions, mail and logs
- 改ざんを検知できる監査ログ、宛先 IP とプロトコルの記録、通信量の表示  
  Tamper-evident audit log, records of destination IPs and protocols, and traffic volume
- 任意で使える Web プロキシ (利用者への説明と同意つき)  
  Optional web proxy, with notice to and consent from users
- Yamaha RTX の内側に置き、NAT の変更だけで切り替える構成  
  Can sit behind a Yamaha RTX and be switched in by changing only its NAT

[1.0.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.9.2...v1.0.0
[0.9.2]: https://github.com/masarusanuki/MonbanVPN/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/masarusanuki/MonbanVPN/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/masarusanuki/MonbanVPN/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/masarusanuki/MonbanVPN/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/masarusanuki/MonbanVPN/releases/tag/v0.1.0
