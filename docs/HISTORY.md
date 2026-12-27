# 開発記録 / Development history

判断の理由と、検証で見つけた不具合の記録です。変更ごとの差分は Git のコミットを参照してください。
Design decisions and the defects found during verification. See the Git commits for the diffs.

コミットは、初版の完成後に部品ごとに分けて作成しました。順番は依存関係の順で、実際の作業時刻とは一致しません。
The initial commits were split by component after the first version was complete. They are in dependency order, not in the order the work happened.

## 1.0.0 (2026-12-27)

最初の正式版。要件 1〜47 を満たし、実機の Windows で接続できることを確かめ、試験を自動で回せるようにした。  
The first stable release: requirements 1-47, a real Windows PC connecting, and the tests running by themselves.

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 46 | RPM に署名を付ける | Sign the RPM |
| 47 | Windows の利用者が、PowerShell を開かずに設定できるようにする | Let Windows users set up without opening PowerShell |

### 主な判断 / Key decisions

- Windows に渡すものは ZIP にし、中に `setup.cmd`、PowerShell スクリプト、使い方の説明を入れた。`setup.cmd` は自分で管理者として開き直し、実行の許可と「別のパソコンから来たファイル」の印を外してからスクリプトを動かす。バッチファイルの文字コードは環境で変わるので、`setup.cmd` は ASCII だけにし、日本語は説明と PowerShell 側に置いた。  
  The Windows download is a ZIP holding `setup.cmd`, the PowerShell script and the instructions. `setup.cmd` re-opens itself as administrator and unblocks the script before running it. Batch files are read in whatever code page the machine uses, so `setup.cmd` is ASCII only and the Japanese text lives in the other two files.
- 署名した実行ファイル (.exe や .msi) にはしなかった。署名用の証明書がなく、署名のないものは Windows が強く警告するため。ZIP と `setup.cmd` なら証明書なしで動く。  
  No signed .exe or .msi: there is no code-signing certificate, and Windows warns loudly about unsigned ones. A ZIP with a `setup.cmd` needs no certificate.

- 秘密鍵は、合言葉を付けて管理者の手元にだけ置き、GitHub には預けない。預ければ署名を自動にできるが、アカウントを乗っ取られたときに、偽物にも正しい署名が付いてしまう。代わりに、公開のたびに人が署名する。  
  The private key stays with the maintainer, protected by a passphrase, and is not stored on GitHub. Storing it there would allow automatic signing, but whoever took over the account could then sign forged packages. A person signs each release instead.
- 署名の道具は通信しないコンテナの中で動かし、署名の後、その公開鍵だけを登録した状態で確かめる。  
  Signing runs in a container without network access. The result is then checked with only that public key imported.
- 鍵は RSA 4096 とし、期限を付けない。期限が切れると、公開済みの RPM も確かめられなくなるため。  
  The key is RSA 4096 and does not expire, because RPMs already published could no longer be checked after expiry.
- `dnf` は、ファイルを直接指定すると署名の有無を確かめない。手順に、確かめる指定を加えた。  
  `dnf` does not require a signature when given a file directly, so the steps now include the option that does.

### 検証 / Verification

- 単体試験 193 件 (壊れたパケットを当てる試験を含む) と、Ubuntu 24.04・26.04・Rocky Linux 10 の使い捨て VM での 9 組の結合試験 + 更新試験 (315〜316 項目) を行った。0.9.2 からの更新も 3 つの OS で確かめた。試験一式は `tests/vm/vm.sh test` の 1 コマンドで動き、GitHub でも変更のたびに動く。  
  193 unit tests (including one that throws malformed packets at the parsers), and nine end-to-end suites plus the update test on throwaway virtual machines running Ubuntu 24.04, 26.04 and Rocky Linux 10 (315-316 checks). Updating from 0.9.2 was checked on all three. One command runs the whole set, and GitHub runs it on every change.
- 公開の前に、**試験そのもの**も点検した。「守りを外しても通ってしまう」試験が 5 件見つかり、直した。例: HTTP/3 の遮断は、受け手がいないだけでも通っていた。番号の総当たり対策は、IPsec の有無で落ちていても通っていた。拒否の記録を調べる仕組みは、壊れていても通っていた。  
  The tests themselves were reviewed before the release. Five of them would have passed with the defence removed and were fixed. For example, the HTTP/3 block passed merely because nothing was listening; the L2TP id-guessing limit passed even when the packets died one rule earlier; and the check for confinement denials passed even if the detector was broken.
- 実機の Windows では、接続して確認コードを入力できることを確かめた (0.9.2 で利用者が確認)。**Windows 用の設定パッケージ (ZIP) は、実機ではまだ試していない。** macOS と RTX の実機、実際のメールサーバーでも試していない。  
  A real Windows PC connects and the code can be entered (confirmed by a user on 0.9.2). **The Windows setup package has not been tried on a real machine.** Not tested with real macOS or RTX hardware, or a real mail server.

### 外部の点検 / Review

公開の前に、4 つの領域 (遮断ルール、認証とセッション、画面、鍵と権限) を分けて点検した。見つかった問題は 0.9.2 以前にもあり、この版で直した。  
Before the release, four areas were reviewed separately (the firewall rules, authentication and sessions, the web tier, keys and privileges). The problems found were present in 0.9.2 and earlier and are fixed in this release.

- 失敗の回数を接続元ごとにも数えていたため、名前を変えながら失敗を重ねると、同じ場所の全員が 15 分間入れなくなった。いつもの場所の人は巻き込まないようにし、登録のない管理者名はまとめて数えるようにした。  
  Failures were also counted per source address, so repeated failures with changing names shut out everyone at that address for 15 minutes. People with a history at that address are no longer affected, and unknown administrator names now share one counter.
- 1 台だけの利用者が同じ接続元からつなぎ直したときにアドレスを引き継ぐ仕組みが、認証済みの接続も切っていた。切れている接続のアドレスだけを引き継ぐようにした。  
  The rule that let a single-device user keep their address on reconnect also dropped an authorized session. It now applies only when the old link is already gone.
- 保持期限で監査ログがすべて消えると、鎖のつなぎ目が食い違い、以後ずっと「改ざんあり」と出た。  
  When log retention removed every record, the hash chain restarted from the wrong value and the log was reported as falsified from then on.
- 確認コードの前に通していた DNS が、通信の記録を通らず、記録に残らなかった。TCP の問い合わせも通していた。  
  DNS allowed before the code skipped the traffic log, and TCP queries were allowed as well.
- 確認コードの前に社内とみなす範囲は、ルールを書いた時点の経路で決まっていた。後から経路が増えても古いままだったので、1 分ごとに見直すようにした。  
  The destinations treated as internal before the code were frozen at the time the rules were written; they are now rechecked every minute.

## 0.9.2 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 45 | パスワードが漏れても、コードを入力しない接続の繰り返しで、インターネットを使い続けられないようにする | A leaked password must not allow continued internet use by reconnecting without entering the code |

### 主な判断 / Key decisions

- 時間切れで切るだけでは、同じパスワードで接続し直せば使い続けられた。そこで、1 時間に 3 回で、入力前の通信を止める。接続そのものは断らない。断ると、正しい利用者も入れなくなるため。  
  A timeout alone could be avoided by reconnecting with the same password. After three connections in an hour, traffic before the code is stopped. The connection itself is not refused, because that would also lock out the real user.
- 終わり方では区別せず、待っている接続も数える。時間切れの前に自分で切る方法と、同時に何本もつなぐ方法を防ぐため。履歴から数えるので、サービスを再起動しても回数は消えない。  
  How a connection ended does not matter, and waiting connections count too. This covers hanging up just before the timeout and opening several connections at once. The count comes from the connection history, so restarting the service does not clear it.
- 本人がコードを入力すると、回数は 0 に戻る。漏れたパスワードを使う人も、そこからまた 3 回使える。完全に防ぐには、何も通さない設定にするか、パスワードを変える。  
  The count returns to zero when the real user enters a code, which also gives someone with the leaked password three more tries. To rule this out, block everything before the code or change the password.

### 検証 / Verification

- 単体試験 168 件と、Ubuntu 24.04・26.04・Rocky Linux 10 の仮想マシンでの 9 組の結合試験 (284 項目、Rocky は 286) を行った。0.9.1 からの更新も 3 つの OS で確かめた。  
  168 unit tests, and nine end-to-end suites on Ubuntu 24.04, 26.04 and Rocky Linux 10 virtual machines (284 checks, 286 on Rocky). Updating from 0.9.1 was checked on all three.
- Rocky の 6 組目は、最初の実行で 1 件失敗した。攻撃役が、接続の許可が反映される 0.05 秒前に送信し、正しく遮断されたため、検査が成り立っていなかった。通信できるのを待つように試験を直し (1 項目増)、やり直して成功した。  
  One check in suite 6 failed on the first run on Rocky. The attacking client sent its packets 0.05 seconds before its connection was allowed, so they were correctly blocked and the check had nothing to look at. The test now waits until the client can communicate (one more check), and it passed when run again.
- 公開後に、利用者が実機の Windows で、メールのコードを入力して接続できることを確かめた (0.9.1 で直した切断が起きない)。コードを入力しない接続を繰り返したときの動きは、実機では確かめていない。  
  After the release, a user confirmed on a real Windows PC that they can connect and enter the code from the e-mail, without the disconnection fixed in 0.9.1. The limit on repeated connections has not been tried on a real device.

## 0.9.1 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 44 | 確認コードの入力前は、メールを読めるようにし、社内への通信だけを止める | Before the code is entered, let users read mail and block only the internal network |

### 見つかった不具合 / Defect found

- 実機の Windows で多要素認証を使うと、接続の 2〜3 秒後に Windows から切断された。記録では、直前に Windows の通信確認 (`connecttest.txt`) を認証ページへ転送していた。Windows は、これを「認証が必要な回線」と判断して VPN を切る。これまでの試験の端末役は Linux で、この動作がなかった。  
  A real Windows PC with multi-factor authentication hung up two or three seconds after connecting. The logs show that its connectivity check (`connecttest.txt`) had just been redirected to the sign-in page. Windows takes that as a network needing a login and drops the VPN. The Linux clients used in testing do not behave this way.

### 主な判断 / Key decisions

- 確認コードの前にインターネットを通すと、パスワードだけを知られた場合に、社内の回線を使われるおそれがある。それでも、メールを読めずログインできないことを避けるため、利用者の希望により初期値とした。何も通さない設定も残した。  
  Allowing the internet before the code means someone with only a stolen password could use the office line. It is still the default, as requested, because otherwise users cannot read the mail they need to sign in. Blocking everything remains an option.
- 社内かどうかは、プライベート IP、サーバーの経路、設定した範囲で決める。グローバル IP の社内は自動では見分けられないので、範囲を指定してもらう。  
  Internal destinations are private addresses, networks the server has routes to, and configured ranges. Internal networks on public addresses cannot be recognized automatically and must be listed.
- 何も通さない設定でも、Windows の通信確認には決まった応答を返し、切断させない。外へは何も通さない。  
  Even when everything is blocked, the connectivity check from Windows gets a fixed answer so that it stays connected. Nothing is forwarded.

### 検証 / Verification

- 単体試験 165 件と、Ubuntu 24.04・26.04・Rocky Linux 10 の仮想マシンでの 9 組の結合試験 (276 項目、Rocky は 278) を行った。0.9.0 からの更新も 3 つの OS で確かめ、更新前からの接続はそのまま使えた。  
  165 unit tests, and nine end-to-end suites on Ubuntu 24.04, 26.04 and Rocky Linux 10 virtual machines (276 checks, 278 on Rocky). Updating from 0.9.0 was checked on all three, and existing connections kept working.
- 24.04 では、最初の実行で 1 件だけ失敗した。転送中の常駐プロセスの CPU 使用が、上限の 0.05 秒に対して 0.08 秒だった。5〜60 MB を送って測り直すと 0〜0.01 秒で、転送量に比例しなかったため、測定の揺れと判断した。1 組目をやり直して成功した。  
  One check failed on the first run on 24.04: the daemons used 0.08 s of CPU during a transfer, over the 0.05 s limit. Measured again with 5 to 60 MB, it was 0 to 0.01 s and did not grow with the amount sent, so it was judged to be measurement noise. The suite passed when run again.
- 公開時は実機の Windows で確かめていなかった。その後、0.9.2 の公開後に、利用者が接続できることを確かめた。  
  Not checked on a real Windows PC at release time. A user confirmed that it works after 0.9.2 was released.

## 0.9.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 43 | VPN で接続した端末から管理画面を開けるようにする。初期状態でも開けておく | Let devices on the VPN open the console, by default |

### 主な判断 / Key decisions

**VPN からの管理画面の許可を、利用者の名前で決める理由 / Why console access over the VPN is granted by user name**
- IP アドレスではなく、認証を終えた接続の利用者で見分ける。固定 IP を割り当てなくても絞れ、同じ IP が後で別の人に渡っても許可は移らない。VPN の端末は、`admin_allow` の範囲に入るアドレスを持っていても、この設定だけに従う。  
  Access follows the user of a signed-in connection, not an IP address. No fixed IP is needed, and access does not pass to whoever gets the address next. VPN devices follow only this setting, even when their address falls within `admin_allow`.
- 初期値は、利用者の希望により全員 (`*`) とした。管理しない人もログイン画面までは届くので、手引きでは管理する人だけに絞ることを勧めている。確認コードの入力前の端末からは開けない。  
  The default is everyone (`*`), as requested. People who are not administrators can then reach the login page, so the guide recommends limiting it to those who manage the server. Devices that have not yet entered their code cannot open it.
- 開くのはゲートウェイ IP の管理画面のポートだけで、SSH など、サーバーのほかの口は閉じたままにした。  
  Only the console's port on the gateway IP opens. SSH and the server's other ports stay closed.

### 検証で見つけた不具合 / Defects found

- core を再起動すると、接続中の端末から管理画面を開けなくなった。再起動時に遮断ルールを作る処理だけが、新しい許可を渡していなかった。ルールを作る処理を 1 つにまとめた。  
  After core restarted, connected devices could no longer open the console, because the code that rebuilds the firewall rules at start-up did not pass on the new permission. One function now builds the rules in every case.

### 検証 / Verification

- Rocky Linux 10、Ubuntu 24.04、26.04 で結合テスト 9 組 (267 項目、Rocky は 269 項目) を行い、全て通った。VPN の端末からのログインと操作、確認コードの入力前や許可していない利用者が開けないこと、許可を外すとすぐに閉じること、SSH が閉じたままであることを含む。  
  Nine end-to-end suites (267 checks, 269 on Rocky) passed on Rocky Linux 10, Ubuntu 24.04 and 26.04. They cover logging in and working from a VPN device, refusal before the code is entered and for users not permitted, closing at once when permission is removed, and SSH staying closed.
- 3 つの OS で、端末を接続したまま 0.8.0 から更新した。データと鍵は残り、更新前からの接続でそのまま管理画面を開けた。  
  Upgraded from 0.8.0 with a device connected on all three systems. Data and keys were kept, and the existing connection could open the console.

## 0.8.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 39 | ファームウェアの更新がなかなか当たらない RTX の代わりにする | Take over from an RTX whose firmware updates are hard to apply |
| 40 | 保守回線のような用途にも使えるようにする | Also suit uses such as a maintenance line |
| 41 | 長いメールアドレスをユーザー名に使えるよう、64 文字まで広げる | Allow names of up to 64 characters, so that long e-mail addresses fit |
| 42 | コマンドに `man` と `help` を付け、説明を書く | Give the command `man` and `help`, with descriptions |

### 主な判断 / Key decisions

**囲いを作る前に、core の権限の抜け道をなくした理由 / Why the ways out were closed before confining core**
- SELinux や AppArmor でファイルを制限しても、systemd に頼めば囲いの外で命令を実行できる。strongSwan の制御用の口も、接続時に動かすコマンドを登録できる。先に両方を core から見えなくし、決まった操作だけを行う代行に分けた。  
  Limiting files with SELinux or AppArmor means little while core can ask systemd to run a command outside. strongSwan's control socket can also register commands to run on connection. Both were hidden from core first, and a helper now does the fixed operations.
- 共通フレーズの書き込みも代行へ移した。strongSwan の設定ファイルには実行するコマンドも書けるため、core が書けると抜け道になる。代行は値だけを受け取り、書式を確かめる。  
  Writing the shared phrase also moved to the helper. A strongSwan configuration file can name commands to run, so being able to write it would be a way out. The helper takes only the value and checks its format.
- pppd の設定は core が書き、実行するプログラムや読み込む部品も指定できる。core だけを囲うと、pppd を通して外へ出られるので、xl2tpd と pppd にも別の囲いを作った。  
  Core writes pppd's settings, which can name programs to run and plugins to load. Confining only core would leave that way out, so xl2tpd and pppd have a confinement of their own.

**必要なものだけを許す方針の作り方 / How the policies were built**
- 最初は記録だけの状態で結合テストを流し、足りない許可を洗い出してから有効にした。SELinux では、一般のプログラムをそのまま起動する許可を与えず、`ip` と `nft` だけを許した。そのために、接続追跡の絞り込みに使っていた `sed` をやめ、Python で読むようにした。  
  The policies first ran in record-only mode under the end-to-end tests to find missing permissions, and were then enforced. Under SELinux, core may not start ordinary programs, only `ip` and `nft`. The `sed` that filtered connection tracking was replaced with Python for this.
- SELinux の方針は CIL で書き、パッケージのビルドに開発用のファイルを要らなくした。  
  The SELinux policy is written in CIL, so building the package needs no policy development files.

### 検証で見つけた不具合 / Defects found

- 復元の前に取る控えに、元のファイルの SELinux のラベルまで写していた。置き場所に合ったラベルが付くようにした。  
  Copies made before a restore kept the SELinux labels of the original files. They now get the label of their new location.

### 検証 / Verification

- Rocky Linux 10、Ubuntu 24.04、26.04 で、囲いを有効にして結合テスト 9 組 (253 項目、Rocky は 255 項目) を行い、全て通った。通常の動作で囲いに拒まれたものはなかった。  
  Nine end-to-end suites (253 checks, 255 on Rocky) passed on Rocky Linux 10, Ubuntu 24.04 and 26.04 with the confinement on. It refused nothing in normal operation.
- 奪われた core のつもりで 22 通りの試みを行い、全て拒まれた。シェルや別のプログラムの実行、パスワードのファイルや他のサービスの鍵の読み取り、strongSwan の設定の追加、サービスの停止などである。pppd の設定を通してプログラムや部品を動かす試みも拒まれ、囲いのない状態では成功することも確かめた。  
  Twenty-two attempts from a simulated compromised core were all refused, including running shells and other programs, reading the password file and other services' keys, adding strongSwan settings and stopping services. Attempts to run programs or load plugins through pppd's settings were refused too, and were confirmed to succeed without the confinement.
- 公開済みの 0.7.0 から、端末を接続したまま更新した。データと鍵は残り、更新前からの接続も使えた。core はすぐに、xl2tpd と pppd は次に起動したときから囲いに入る。  
  Upgraded from the published 0.7.0 with a device connected. Data, keys and the connection were kept. Core is confined at once; xl2tpd and pppd from their next start.
- 白紙からの導入と、OS の再起動後に自動で起動して囲いの中で動くことも、3 つの OS で確かめた。  
  Clean installs, and automatic confined start-up after a reboot, were also checked on all three systems.
- 実機の Windows から、ルーターの内側に置いたサーバーへ初めて接続できた (0.7.0、利用者の環境)。最初は、IPsec の確立後に L2TP の通信が届かず切れた。「ルーターのグローバル IP」(`public_ip`) が空だったためで、設定すると端末を変えずに接続できた。コマンドでの設定手順にこの項目がなかったので、書き足した。  
  A real Windows PC connected for the first time to a server behind a router (0.7.0, at a user's site). At first IPsec came up but no L2TP traffic arrived, because the router's global IP (`public_ip`) was empty. Setting it fixed the problem without touching the PC. The command-line setup steps did not mention it and now do.

## 0.7.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 37 | ブラウザーを使わず、CLI で利用者などを発行できる | Issue users and manage the server from the command line, without a browser |
| 38 | 共通フレーズを見える場所に置き、利用者を作れば VPN を使えるようにする | Show the shared phrase where it is easy to find, so that creating a user is enough to connect |

### 主な判断 / Key decisions

**Rust に書き直す前に、型検査を入れた理由 / Why type checks came before any rewrite in Rust**
- これまでの不具合 71 件を見直すと、Rust なら確実に防げたものは 3 件、可能性があるものを含めても 6 件ほどだった。多くは OS の設定や他のソフトとの組み合わせで起きていた。型の食い違いは Python のままでも公開前に見つけられるので、先に行う。Rust を使うかどうかは決めていない ([#75](https://github.com/masarusanuki/MonbanVPN/issues/75))。  
  Of the 71 defects found so far, Rust would clearly have prevented 3, or about 6 counting the uncertain ones. Most came from OS settings or interaction with other software. Type mismatches can be caught before release while staying in Python, so that came first. Whether to use Rust is still undecided ([#75](https://github.com/masarusanuki/MonbanVPN/issues/75)).
- 画面、コマンド、pppd のフックは core の操作を名前の文字列で呼ぶので、型検査が届かない。名前と引数が実際の定義と合うことを単体テストで確かめる。core が受け取る値の型は、実行時には保証されない。値の検査はこれまでどおり core で行う。  
  The web pages, commands and pppd hook call core operations by name, which type checks cannot follow. A unit test compares those names and arguments with the real definitions. Annotations do not guarantee what core receives at run time, so core still validates the values itself.
- 接続のたびに起動する pppd のフックには、型のためのモジュールを読み込ませない。  
  The pppd hook starts on every connection, so it does not load modules needed only for typing.

**CLI の権限と共通フレーズの表示 / CLI authority and showing the phrase**
- CLI は root だけが開ける `root.sock` を使い、画面と同じ core の処理を通る。root は管理者のパスワードを変えられるので、パスワードの再確認は求めない。`root` という名前の管理者が画面で再確認を省けないよう、名前ではなくプログラム内の型で見分ける。  
  The CLI uses `root.sock`, which only root can open, and runs the same core operations as the web console. Root can already reset administrator passwords, so it is not asked for one. The console is recognized by an internal type, not by name, so an administrator called `root` cannot skip the password check on the web.
- 共通フレーズは、管理者パスワードを確かめた後の画面と、root のコマンドにだけ表示する。ログインだけで見える画面には置かず、メールにも書かない。  
  The shared phrase appears only on pages that follow an administrator password check, and in root's commands. It is not on pages that need only a login, and it is never put in mail.

### 検証で見つけた不具合 / Defects found

- 型検査の最初の指摘 21 件に、利用者に影響する不具合はなかった。全ての関数に型を書いた後に 1 件見つかった。切断の記録に失敗して、削除した利用者の接続だけが残っていると、プロキシ設定の保存が途中で止まった。  
  None of the first 21 type errors affected users. One real defect appeared once every function was annotated: saving the proxy settings stopped halfway if a failed disconnect had left a deleted user's connection behind.

### 検証 / Verification

- コマンドだけでアドレスの設定と利用者の作成を行い、表示された値だけで接続できることを結合テストに加えた。  
  An end-to-end suite now sets the addresses and creates a user with commands only, then connects using nothing but the values printed.
- 結合試験 8 組、217 件が、Ubuntu 24.04、26.04、Rocky Linux 10 の VM で通った。26.04 では 1 件が一度失敗した。確認コードが不要な利用者でも、端末が IP を受け取ってから通信が許可されるまでに 0.5 秒ほどの間があり、その間の Web 通信は認証ページへ転送される。試験がこの間を待っていなかったので、待つように直した。  
  All 217 end-to-end checks in eight suites pass in Ubuntu 24.04, 26.04 and Rocky Linux 10 VMs. One check failed once on 26.04: even for users who need no code, there is a gap of about half a second between the device receiving its IP and traffic being allowed, and web requests in that gap are redirected to the sign-in page. The test did not wait for it and now does.
- 公開済みの 0.6.0 から、接続したまま更新した。利用者、履歴、鍵、共通フレーズ、監査ログが引き継がれ、更新後も接続できた。  
  The published 0.6.0 was updated while connected on all three systems. Users, history, keys, the shared phrase and the audit log were kept, and connecting still worked.

## 0.6.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 36 | 名前を MonbanVPN に変える | Rename the project to MonbanVPN |

### 主な判断 / Key decisions

**名前を変え直した理由 / Why it was renamed again**
- 0.5.0 の `secure_gate` に近い「Secure Gate VPN Shield」という VPN アプリが、すでに提供されていた。0.5.0 の前の調査では見落とした。「門番」は、確認コードを確かめてから通す働きに合い、GitHub、PyPI、.com ドメイン、Web 検索で同じ名前の製品は見つからなかった。J-PlatPat で `MonbanVPN` を検索し、同じ名前の商標も見つからなかった。  
  A VPN app called "Secure Gate VPN Shield", close to the 0.5.0 name `secure_gate`, already existed; the check before 0.5.0 missed it. "Monban" means gatekeeper, which fits checking a code before letting anyone in. No product with this name was found on GitHub, PyPI, .com domains or the web, and a J-PlatPat search for `MonbanVPN` found no trademark with the same name.

**表示名と内部の名前 / Display name and internal names**
- 文章と画面では MonbanVPN、コマンドや場所では `monban_vpn` とする。Linux のユーザー名やパッケージ名は、小文字にする決まりや慣習があるため。  
  MonbanVPN is used in text and on screen, and `monban_vpn` in commands and paths, because Linux user and package names are lowercase by rule or convention.

### 検証 / Verification

- 公開済みの版を入れて利用者を作り、接続したまま更新した。Ubuntu 24.04 は 0.5.0 から、26.04 は 0.3.1 と 0.4.0 から (`apt`)、Rocky Linux 10 は 0.5.0 と 0.1.0 から (`rpm`)。利用者、履歴、鍵、共通フレーズ、監査ログ、IP 転送、ファイアウォールの許可、自動起動が引き継がれ、更新後も接続できた。  
  Published versions were installed, given a user and updated while connected: Ubuntu 24.04 from 0.5.0, 26.04 from 0.3.1 and 0.4.0 (`apt`), and Rocky Linux 10 from 0.5.0 and 0.1.0 (`rpm`). Users, history, keys, the shared phrase, the audit log, IP forwarding, firewall permissions and autostart were carried over, and connecting still worked.
- 0.5.0 で作ったバックアップの復元 (24.04) と、更新後の再起動での自動起動 (26.04) も確かめた。  
  Restoring a backup made with 0.5.0 (24.04) and starting automatically after a reboot (26.04) were also checked.
- 結合試験 203 件が、3 つの OS で全て通った。  
  All 203 end-to-end checks pass on the three systems.
## 0.5.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 34 | ライセンスは帰属の表示だけを条件にし、改変は自由にする | License it so that only attribution is required and modification is free |
| 35 | 名前を secure_gate に変える | Rename the project to secure_gate |

### 主な判断 / Key decisions

**名前の重なりを調べた / Checking for clashes**
- GitHub、PyPI、Debian のパッケージ、Web 検索で探し、同じ名前の VPN 製品やパッケージは見つからなかった。小さな認証用の OSS に「SecureGate」という名前のものはある。商標は調べていない。  
  GitHub, PyPI, Debian packages and a web search turned up no VPN product or package with this name. A few small authentication projects are called "SecureGate". Trademarks were not checked.

**パッケージ名の変更も、更新だけで済ませる / The package name changes with an ordinary update**
- 前のパッケージは、新しいものを入れると OS が削除する。その削除の処理は、サービスを無効にし、IP 転送の設定とファイアウォールの許可を消す。引っ越しの最後に、どれも元の状態へ戻す。  
  The OS removes the old package when the new one is installed, and its removal scripts disable services and delete the IP forwarding settings and firewall permissions. The migration puts all of them back at the end.

**MIT ライセンス / MIT license**
- 著作権表示を残すことだけを条件とする、広く知られたライセンスだから。  
  It is widely known and only requires keeping the copyright notice.

### 検証で見つけた不具合 / Defects found during verification

1〜3 は公開前に直した。4 は 0.4.0 に入っていた。
Items 1 to 3 were fixed before release. Item 4 shipped in 0.4.0.

1. **Ubuntu で `apt` を使って更新すると、再起動後に VPN が通信できなくなるところだった / Updating with `apt` on Ubuntu would have broken the VPN after a reboot** — `apt` は新しいパッケージを入れる前に、前のパッケージを完全に削除する。IP 転送の設定と ufw の許可が消えたままになった。`dpkg` での試験では起きなかった。引っ越しの最後に作り直すようにした。 / `apt` removes the old package completely before installing the new one, so the IP forwarding settings and ufw permissions stayed deleted. Testing with `dpkg` did not show this. They are now recreated at the end of the migration.
2. **RPM の更新後に、サービスの自動起動が無効になった / Services were no longer enabled after the RPM update** — 名前の変わったパッケージは新規の導入とみなされ、サービスが初期値の「無効」に戻された。その後で有効にするようにした。 / A renamed package counts as a new installation, which reset the services to disabled. They are now enabled afterwards.
3. **更新後に、不要な初期設定の案内が出た / A needless setup hint appeared after updating** — 引っ越したときは出さないようにした。 / It is no longer shown after a migration.
4. **RPM が、自分自身と競合すると宣言していた / The RPM declared a conflict with itself** — 0.4.0 の改名で、0.1.0 との競合の指定まで書き換えていた。前のパッケージを置き換える指定に変えた。 / The rename in 0.4.0 also changed the entry meant for 0.1.0. It is now replaced by entries that supersede the old packages.

### 検証 / Verification

- 公開済みの版を入れて利用者を作り、接続したまま更新した。Ubuntu 24.04 は 0.3.1 から、26.04 は 0.4.0 から (どちらも `apt`)、Rocky Linux 10 は 0.4.0 と 0.1.0 から。利用者、履歴、鍵、共通フレーズ、監査ログ、IP 転送、ファイアウォールの許可、自動起動が引き継がれ、更新後も接続できた。  
  Published versions were installed, given a user and updated while connected: Ubuntu 24.04 from 0.3.1 and 26.04 from 0.4.0 (both with `apt`), and Rocky Linux 10 from 0.4.0 and 0.1.0. Users, history, keys, the shared phrase, the audit log, IP forwarding, firewall permissions and autostart were carried over, and connecting still worked.
- 0.3.1 と 0.4.0 で作ったバックアップを復元できた。  
  Backups made with 0.3.1 and 0.4.0 can be restored.
- 結合試験 203 件が、3 つの OS で全て通った。26.04 では 1 回目に 1 台が接続できず、関連する 6 件が失敗した。サーバー役と端末役の pppd が同じ VM でほぼ同時に起動し、乱数の種が一致したためで、再実行では通った。  
  All 203 end-to-end checks pass on the three systems. On 26.04, one device failed to connect in the first run, failing six related checks: the server and client pppd started almost together in the same VM and got the same random seed. They passed when rerun.
## 0.4.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 32 | 名前を全て vpngate_secure に揃え、ほかのものと被らないようにする | Name everything vpngate_secure so it cannot clash or be mistaken for something else |

### 主な判断 / Key decisions

**既存のサーバーは、更新だけで引っ越す / Existing servers move by updating**
- パッケージの更新中にサービスを止め、設定、データ、ログ、専用ユーザーの名前を変えてから、新しい名前で起動する。途中で失敗しても、やり直せば続きから進む。  
  During the update the services stop, the settings, data, logs and system users are renamed, and everything starts under the new names. If it fails halfway, running the update again continues from there.
- 古いコマンド名の別名は置かない。残すと、読み違いのもとが残る。  
  No aliases for the old command names, since they would keep the confusion alive.

**変えなかったもの / What was not changed**
- 監査ログの検証鍵、DHCP サーバーへ名乗る端末の番号、バックアップの形式を決める内部の文字列。変えると、過去のログの検査が失敗し、端末の IP アドレスが変わり、古いバックアップを復元できなくなる。画面や設定には出ない。  
  Internal strings that derive the audit log key, the device numbers sent to DHCP servers, and the backup format. Changing them would break verification of past logs, change device addresses and make old backups unreadable. They are not shown anywhere.

**停止しただけの L2TP サービスを「失敗」と表示しない / A stopped L2TP service is not shown as failed**
- xl2tpd は正常に止めても終了コード 1 を返すので、systemd の一覧に failed と残っていた。1 を正常な終了として扱う。  
  xl2tpd exits with code 1 even on a normal stop, so systemd listed it as failed. Code 1 now counts as a normal exit.

### 検証で見つけた不具合 / Defects found during verification

どちらも公開前に直した。
Both were fixed before release.

1. **更新すると、利用者もログも空になった / Users and logs were empty after the update** — データベースのファイル名も変えたのに、引っ越しの処理が改名していなかった。元のデータは残っていたが、新しい空のデータベースで動き出した。書き込み途中の記録と一緒に改名するようにした。 / The database file name changed too, but the migration did not rename it. The old data was still there, but the server started with a new, empty database. It is now renamed together with its write-ahead log.
2. **0.3.1 までのバックアップを復元できなかった / Backups from 0.3.1 and earlier could not be restored** — 同じ理由で、中のデータベースを見つけられなかった。古い名前も受け付けるようにした。 / For the same reason, the database inside was not found. The old name is now accepted.

### 検証 / Verification

- 公開済みの 0.3.1 を入れて利用者と記録を作り、接続したまま 0.4.0 へ更新した (Ubuntu 24.04、26.04、Rocky Linux 10)。利用者、接続履歴、通信と Web の記録、鍵、共通フレーズが残り、監査ログの検査も通った。古い名前のサービス、ユーザー、遮断ルールは残らなかった。  
  Published 0.3.1 was installed, given users and records, and updated to 0.4.0 with a user connected (Ubuntu 24.04, 26.04, Rocky Linux 10). Users, connection history, traffic and web records, keys and the shared phrase were kept, and audit log verification passed. No services, users or firewall rules with the old names remained.
- HTTPS を復号するプロキシが動いたままの更新でも、配布済みの証明書がそのまま使えた (24.04)。  
  Updating with HTTPS inspection running kept the certificate already given to devices working (24.04).
- 0.3.1 で作ったバックアップの復元 (26.04) と、手引きどおりの 0.1.0 からの更新 (Rocky Linux 10) も通った。  
  Restoring a backup made with 0.3.1 (26.04) and upgrading from 0.1.0 as documented (Rocky Linux 10) also worked.
- 結合試験 7 組、203 件が、Ubuntu 24.04、26.04、Rocky Linux 10 の VM で全て通った。新規の導入と削除 (26.04)、再起動後の自動起動と接続 (Rocky Linux 10) も確かめた。SELinux は有効のままで、本製品に対する拒否はなかった。  
  All 203 end-to-end checks in seven suites pass in Ubuntu 24.04, 26.04 and Rocky Linux 10 VMs. A clean install and removal (26.04) and starting and connecting after a reboot (Rocky Linux 10) were also checked. SELinux stayed enforcing and denied nothing to the product.

## 0.3.1 (2026-12-27)

### 0.3.0 の監査 / Audit of 0.3.0

Fable 5.2 の 4 つのエージェントが、Web と認証、通信経路、中核と権限、配布物を分担し、仮想マシンで攻撃を再現しながら調べた。前回の 24 件が本当に塞がっているかも確かめた。指摘は採用する前にコードで確かめ直した。
Four Fable 5.2 agents covered the web and sign-in, the data path, core and privileges, and distribution, reproducing attacks in virtual machines. They also re-checked the 24 earlier fixes. Every finding was confirmed in the code before it was accepted.

前回の直し漏れが 9 件、新しい問題が 8 件、既知の問題の悪化が 1 件あった。認証前の遮断、送信元の詐称、利用者どうしの分離、core 停止時の遮断には、穴は見つからなかった。
Nine findings were gaps in earlier fixes, eight were new, and one known issue was worse than described. No holes were found in blocking before MFA, source spoofing, separation between users, or blocking while core is down.

1. **[中] Web 画面から core への接続数の上限が効いていない / [Medium] The connection cap between the web processes and core was never applied** — 0.2.0 で付けたはずの上限は、値を渡しているだけで使っていなかった。Web 画面のプロセスを奪われると、大量の接続で core の応答を遅らせ、新しいサインインを止められた。上限を実際に効かせ、試験を加えた。 / The cap announced in 0.2.0 was passed in but never used. A compromised web process could slow core and stop new sign-ins with a flood of connections. The cap now works and has a test.
2. **[中] 管理画面へのログインを同時に試すと、core がメモリーを使い過ぎる / [Medium] Parallel console logins could exhaust memory in core** — パスワードの照合は 1 回に 64 MB を使い、同時に走る数に上限がなかった。32 件で約 2 GB になった。同時に 4 件までにした。 / Each password check uses 64 MB and nothing limited how many ran at once; 32 of them took about 2 GB. At most four now run at a time.
3. **[中] L2TP のサービスを奪われると、サーバー全体の root を取られる / [Medium] Taking over the L2TP service meant full root on the server** — L2TP のサービスは権限を絞っていたが root で動くため、systemd に頼めば制限の外で命令を実行できた。必要なもの以外の /run、デバイス、カーネルの設定を見えなくした。pppd が使う窓口も、管理者を作れる窓口から分けた。 / The service had reduced privileges but ran as root, so it could ask systemd to run commands outside its sandbox. It now sees only the parts of /run, the devices and the kernel settings it needs, and pppd no longer shares a socket with the commands that create administrators.
4. **[中] サーバーの一般ユーザーが、内部用のポートを先に使える / [Medium] Local users of the server could take the internal ports first** — 既知の問題としていたもの。調べ直すと、認証サーバーのポートも対象で、利用者のパスワードの照合に使う値を受け取れるおそれがあった。内部用のポートを全て、一般ユーザーが開けない 570〜578 に移した。 / This was a known issue. It also covered the authentication port, so a local user could have received the values used to check passwords. All internal ports moved to 570-578, which ordinary users cannot open.
5. **[軽] わざと失敗を続けて、管理者がログインできないようにできる / [Low] Deliberate failures could keep administrators from signing in** — 管理画面に届く場所から失敗を続けると、管理者のログインが 15 分ずつ止まった。過去 30 日にログインした接続元からは入れるようにし、`vpngate-ctl admin-set` と `admin-code` で制限を解けるようにした。 / Repeated failures from anywhere that can reach the console blocked an administrator's sign-in for 15 minutes at a time. Places used in the last 30 days are now exempt, and `vpngate-ctl admin-set` and `admin-code` lift the block.
6. **[軽] DHCP の応答を待つ間にパスワードを変えても、古いパスワードの接続が成立する / [Low] A sign-in waiting for DHCP survived a password reset** — LAN の DHCP を使う設定だけの問題。アドレスが決まったあとに、利用者の状態をもう一度確かめるようにした。 / Only with LAN DHCP. The account is now checked again once the address is known.
7. **[軽] 遮断ルールの変更に失敗すると、利用者を切断できない / [Low] Users were not disconnected if changing the firewall failed** — 先に遮断ルールを変え、失敗するとそこで止まっていた。失敗しても接続を必ず切り、残った許可は次の接続の前に消すようにした。1 件の失敗で、ほかの人の時間切れの処理が止まることもなくした。 / Disconnecting stopped at the first failure. The connection is now always closed, a leftover permission is cleared before the next connection, and one failure no longer blocks timeouts for others.
8. **[軽] 記録に失敗すると、確認コードを何度でも試せる / [Low] Code attempts were not limited while the log could not be written** — ディスクがいっぱいのときなど、監査ログに書けない間だけ、5 回の上限が効かなかった。記録より先に回数を確かめるようにした。 / The limit of five did not apply while writing the audit log failed, for example on a full disk. The count is now checked first.
9. **[軽] 監査ログの先頭を消しても、古い版のログと偽れば検査を通る / [Low] Cutting the start of the audit log passed verification if disguised as an old version** — データベースを書き換えられる人が、先頭の印を「0.1.0 のもの」に変えると見逃していた。古い形式を受け入れるのは、この版へ更新したときの 1 回だけにした。バックアップの作成と復元も、監査ログに残す。 / Someone able to edit the database could mark the log as coming from 0.1.0. The old format is now accepted only once, when upgrading to this version. Creating and restoring backups on the command line is also logged.
10. **[軽] 細工したバックアップを復元すると、IPsec の設定に命令を入れられる / [Low] Restoring a crafted backup could inject commands into the IPsec settings** — パスフレーズを知る人が作り替えたファイルを、root が復元した場合だけの問題。共通フレーズなどの値だけを取り出し、設定ファイルは作り直すようにした。単純なパスフレーズを断り、復元の途中で失敗したときは元の状態に戻るようにした。 / Only if root restores a file altered by someone who knows its passphrase. Only the values are now taken from the backup and the files are rebuilt. Trivial passphrases are refused, and a failed restore leaves the current state in place.
11. **[軽] 入力の確認の細かな漏れ / [Low] Small gaps in input checks** — 末尾に改行の付いた共通フレーズを保存できた。一覧の件数に負の数を渡すと全件を返した。表示の順序を変える文字が、拒否の記録に残った。 / A shared phrase with a trailing newline could be saved, a negative row limit returned everything, and characters that reorder text reached the log of refused sign-ins.
12. **[軽] VPN と関係のない通信も、サーバーを通り抜けられる / [Low] Traffic unrelated to the VPN could pass through the server** — VPN のために IP 転送を有効にすると、インターネット側の隣の機器が、サーバーを経由して別の LAN へ入れた。`wan_iface` から来た通信は VPN 以外へ転送しないようにした。ルーターとしても使う場合は、`config.toml` の `route_others` を `true` にする。 / Turning on IP forwarding for the VPN also let a neighbour on the Internet side reach another LAN through the server. Traffic arriving on `wan_iface` is no longer forwarded anywhere but the VPN. Set `route_others = true` in `config.toml` if the server is also a router.
13. **[軽] LAN の別の機器が使っているアドレスを、端末に渡すことがある / [Low] A device could be given an address already used on the LAN** — LAN の DHCP サーバーの誤りや偽の DHCP サーバーで起きる。その機器あての通信が、VPN の端末へ届くおそれがあった。使う前に、LAN で使われていないかを確かめるようにした。接続にかかる時間が 0.4 秒延びる。 / This can happen with a faulty or rogue DHCP server, and traffic for that machine might have reached the VPN device. The address is now checked on the LAN before use, which adds 0.4 seconds to connecting.
14. **[軽] プロキシが、標準の Squid と同じユーザーで動く / [Low] The proxy ran as the same user as the system's own Squid** — 同じサーバーで別の Squid を動かすと、そちらから HTTPS 復号用の秘密鍵を読めた。専用のユーザー `vpngate_secure_proxy` で動かすようにした。 / Another Squid on the server could read the private key used for HTTPS inspection. The proxy now has its own user, `vpngate_secure_proxy`.
15. **[軽] Ubuntu で、初期設定の前に標準の xl2tpd が IPsec なしで待ち受ける / [Low] On Ubuntu the stock xl2tpd listened without IPsec before setup** — パッケージを入れてから `vpngate-setup` を実行するまでの間の問題。入れた時点で止めるようにした。`/etc/squid/conf.d/` に設定を足して使っている Squid を、`vpngate-setup` が止めてしまう問題も直した。 / This applied between installing the package and running `vpngate-setup`. It is now stopped at install time. Setup also no longer stops a Squid configured through `/etc/squid/conf.d/`.
16. **[軽] LAN から何も送らない接続を溜めると、管理画面が遅くなる / [Low] Idle connections from the LAN slowed the console** — 5 つの IP アドレスから試すと、ログインに 27 秒かかった。同時に処理できる数を 32 から 96 に増やした。完全には防げないので、`admin_networks` は管理者の端末だけに絞ることを勧める。 / From five addresses, signing in took 27 seconds. The console now handles 96 connections at once instead of 32. This does not rule it out entirely, so limit `admin_networks` to administrators' machines.
17. **[軽] 同時に使える端末の数を減らしても、接続中の端末が残る / [Low] Lowering the device limit left extra devices connected** — 減らした数を超える分を、新しくつないだものから切るようにした。 / Devices over the new limit are now disconnected, newest first.
18. **[軽] 配布と手引きの改善 / [Low] Distribution and documentation** — CI で使う外部の部品を固定し、公開用のパッケージはタグの中身だけから作るようにした。脆弱性の連絡方法を SECURITY.md に書いた。手引きの定期バックアップの例は、cron からコマンドを見つけられず動かないおそれがあったので直した。`wan_iface` には ppp で始まる名前を全て使えないようにした。 / External CI components are pinned, release packages are built only from the tag, and SECURITY.md explains how to report problems. The scheduled backup example in the guide might not have found its command under cron; it is fixed. `wan_iface` now refuses every name starting with ppp.

### 検証で見つけた不具合 / Defects found during verification

1. **一般ユーザーのなりすましを防ぐ規則が、認証ページの返事まで止めた / A rule against impersonation also blocked the sign-in page** — カーネルが L2TP で包んだパケットには、中身を送ったプロセスの持ち主が残る。対象を制御メッセージだけにした。公開前に直した。 / Packets wrapped by the kernel keep the owner of the process that sent the contents. The rule now covers control messages only. Fixed before release.
2. **復元で CA が替わると、HTTPS の復号で警告が出続ける / Certificate warnings after a restore replaced the CA** — プロキシが、前の CA で署名した証明書を使い回していた。起動のたびに作り直すようにした。 / The proxy kept reusing certificates signed by the previous CA. They are now recreated at every start.

### 主な判断 / Key decisions

**内部用のポートは 570〜578 / Internal ports are 570-578**
- 1024 未満なら一般ユーザーは開けない。600 以上は NFS などが自動で使うことがあり、ブラウザーが拒否する番号もあるので、どちらにも当たらない範囲にした。  
  Ordinary users cannot open ports below 1024. The range avoids 600 and above, which NFS and others pick automatically, and numbers browsers refuse.

**core は root のまま / Core stays root**
- ファイアウォールとサービスの起動を扱うため、囲いを厳しくしても systemd 経由で抜けられる。隠さず、既知の問題として書いた。  
  It manages the firewall and starts services, so a tighter sandbox could still be left through systemd. This is documented as a known issue instead.

**監査ログの形式は鍵つきの印で見分ける / The log format is recognized by a keyed mark**
- データベースの版番号で見分ける案は、版番号も書き換えられるので採らなかった。  
  Using the database version was rejected because whoever edits the log can edit that too.

## 0.3.0 (2026-12-27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 31 | Ubuntu でも、同じ作りのパッケージで使えるようにする | Support Ubuntu with a package built the same way |

### 主な判断 / Key decisions

**プログラムは 1 つのまま、違いを 3 か所に集める / One program, with the differences kept in three places**
- OS ごとに分けると、修正のたびに 2 回直すことになる。違いは `vpngate/distro.py`、`packaging/install.sh`、`vpngate-setup` だけに置き、RPM と deb は同じ `install.sh` から作る。  
  Separate versions would mean fixing everything twice. The differences live only in `vpngate/distro.py`, `packaging/install.sh` and `vpngate-setup`, and both packages are built from the same `install.sh`.

**24.04 と 26.04 で同じ deb を使う / One deb for both 24.04 and 26.04**
- Python や pppd の版の違いは、導入先で決まる場所に依存しないことで吸収した。  
  It avoids version-specific paths, so the different Python and pppd versions do not matter.

**deb の名前は `vpngate-secure` / The deb is called `vpngate-secure`**
- deb の名前には下線を使えない。  
  Debian package names cannot contain underscores.

**`apt purge` でも利用者とログを残す / `apt purge` keeps users and logs**
- purge は設定まで消すのが慣例だが、監査ログと鍵は一度消すと戻せない。残した場所を表示し、消し方を手引きに書いた。  
  Purging normally removes everything, but audit logs and keys cannot be recovered. The package prints what it kept, and the guide explains how to delete it.

### 検証で見つけた不具合 / Defects found during verification

1. **管理画面と認証ページが起動しない / The console and sign-in page did not start** — Ubuntu の gunicorn は、起動時に補助グループを外す。その呼び出しが、サービスに付けた制限に当たって強制終了していた。権限のないプロセスなので、許可しても能力は増えない。RHEL 系でも gunicorn の更新で起きるはずの問題だった。 / Ubuntu's gunicorn drops supplementary groups at startup, which our service sandbox killed. Allowing the call gives an unprivileged process nothing new. EL10 would have hit this with a gunicorn update.
2. **端末の特定ができない / Devices could not be identified** — Ubuntu のカーネルには `/proc/net/nf_conntrack` がない。`conntrack` コマンドで同じ情報を読むようにした。 / Ubuntu kernels lack `/proc/net/nf_conntrack`. The same data is now read with the `conntrack` command.
3. **24.04 でプログラムを読み込めない / The program failed to load on 24.04** — argon2 の古い版に、使っていた例外の名前がなかった。両方の版にある名前に変えた。 / The older argon2 lacks an exception name we used. We now use one that both versions have.
4. **標準のサービスとポートを取り合う / Stock services competed for ports** — Ubuntu では、入れただけで xl2tpd と squid が動き出す。`vpngate-setup` が止める。設定を変えて使っている squid は止めない。 / On Ubuntu, xl2tpd and squid start as soon as they are installed. `vpngate-setup` stops them, except a squid whose configuration was changed.
5. **同じ NAT の内側の 2 台目が接続できない / A second device behind the same NAT could not connect** — Ubuntu の strongSwan が標準で読み込む `connmark` プラグインが、vpngate_secure と同じ印 (mark) を別の規則で書き換え、2 台目への返事を 1 台目へ送っていた。読み込まないようにした。 / Ubuntu's strongSwan loads the `connmark` plugin by default. It rewrote the marks vpngate_secure relies on, so replies to the second device went to the first. It is now disabled.
6. **Web プロキシが起動の途中で止まる / The web proxy hung while starting** — Ubuntu の Squid は、内部の補助プログラム (pinger) と通信できないと待ち続ける。vpngate_secure の遮断ルールがその通信を止めていた。使わない機能なのでオフにした。 / Ubuntu's Squid waits forever for a helper (pinger) that our firewall rules block. The helper is not needed and is now off.
7. **接続ごとに動くプログラムが、不要な部品まで読み込む / The per-connection program loaded modules it did not need** — 0.2.0 で入った無駄を除き、一斉接続のときの負荷を減らした。 / Something 0.2.0 introduced. Removing it lowers the load when many people connect at once.

### 検証したこと / What was verified

- Ubuntu 24.04、26.04、Rocky Linux 10 の VM で、同じ結合試験 182 件が全て通った。AppArmor と ufw、SELinux と firewalld は有効のまま。  
  The same 182 end-to-end checks pass in VMs running Ubuntu 24.04, Ubuntu 26.04 and Rocky Linux 10, with AppArmor and ufw, or SELinux and firewalld, left on.
- Ubuntu 24.04 に 100 台が一斉に接続し、全員が通信できた (中央値 58 秒、最後 94 秒。8 台は 2 回目で接続)。VM は CPU をソフトウェアで模擬しているので、実機ではもっと速い。最初の試験では 2 台が通信できなかった。端末役の余分な処理がサーバーと同じ CPU を使っていたため、止めて測り直した。  
  100 devices connected to Ubuntu 24.04 at once and all of them could communicate (median 58 s, last 94 s, 8 needed a second try). The VM emulates its CPU in software, so real machines are faster. In the first run two devices failed, because extra work done by the simulated clients shared the CPU with the server. That work was removed and the test repeated.
- 再起動後の自動起動、RHEL 系のバックアップからの復元、削除と入れ直しを Ubuntu 26.04 で確かめた。  
  Start-up after a reboot, restoring a backup from EL10, and removal and reinstallation were checked on Ubuntu 26.04.

## 0.1.0〜0.2.0 (2026-12-26〜27)

### 要件の追加 / Requirements as they arrived

| # | 日本語 | English |
|---|---|---|
| 1 | Windows / macOS の標準機能で、共通フレーズを使って接続する (Yamaha RTX の代替) | Connect with a shared phrase using only built-in Windows / macOS features (Yamaha RTX replacement) |
| 2 | ユーザーごとにメール多要素認証を設定できる Web 管理画面 | Web console with a per-user switch for e-mail MFA |
| 3 | 認証後に自動でコード入力ページへ誘導する | Lead users to the code page automatically after sign-in |
| 4 | GitHub での管理、RPM での配布 | Keep the work on GitHub, ship as an RPM |
| 5 | IP アドレスの自動割り当てと、管理画面からの設定 | Automatic IP assignment, configurable in the console |
| 6 | ログの強化、所属・最終ログイン・ユーザー別ログ、接続元の情報 | Stronger logs, department, last login, per-user logs, origin details |
| 7 | 速度を落とさない | Do not slow traffic down |
| 8 | アドレスの割り当てを、LAN の DHCP とサーバー発行から選ぶ | Choose between the LAN's DHCP server and local assignment |
| 9 | 管理者が通信を確認できる強制プロキシ | Forced proxy so administrators can review traffic |
| 10 | メールアドレスに関する設定を全て画面で行う | Every e-mail address setting available in the console |
| 11 | 汎用的に使えるパッケージにする | Make the package general-purpose |
| 12 | 管理画面と VPN 接続の、IP アドレスによるアクセス制限 | IP address restrictions for the console and for VPN connections |
| 13 | VPN 接続後にアクセスした IP アドレスとプロトコルの保存 | Store the IP addresses and protocols used after connecting |
| 14 | 導入から接続方法までの手引き。事前に入れるソフト、構成図、使用プロトコル、RPM の入手先を明記する | Guides from installation to connecting, covering prerequisites, a network diagram, the protocols used and where to get the RPM |
| 15 | RTX の下に置き、RTX の NAT を変えるだけで、利用者に通知せず切り替える | Sit behind the RTX and be switched in by changing only its NAT, without notifying users |
| 16 | DHCP でアドレスを取るときに、プロキシの設定も渡す | Deliver the proxy settings when a client gets its address by DHCP |
| 17 | 新規ユーザーへ接続情報を通知する。通知するかは作成時に選ぶ | Send connection details to new users, chosen when the account is created |
| 18 | 構成をシンプルにする | Keep the design simple |
| 19 | 通信量を見られるようにする | Show traffic volume |
| 20 | 非力なマシンでも同時に 100 接続できる | Handle 100 simultaneous connections on a modest machine |
| 21 | RTX の設定例を詳しく書く | Give a detailed RTX configuration example |
| 22 | プロキシはオンとオフを選べるようにし、初期値はオフにする | Make the proxy an on/off option that is off by default |

| 23 | 同じアカウントで複数の端末を同時に接続する | Connect several devices with one account at the same time |
| 24 | ログを端末ごとに保存する | Keep logs per device |
| 25 | 版を管理し、変更履歴を日本語と英語で書く | Manage versions, with a changelog in Japanese and English |
| 26 | RPM の名前を、ほかで使われていないものにする | Use an RPM name that is not already in use |
| 27 | バックアップを取れるようにする | Provide backups |
| 28 | 見つかった問題や開発の記録を Issues にも載せる | Post findings and development history to Issues too |
| 29 | 共通フレーズをユーザーごとに変えられるようにする (方式上できず、見送り) | Let the shared phrase differ per user (declined: not possible with this protocol) |
| 30 | README を日本語版と英語版に分ける | Provide separate Japanese and English READMEs |

### 主な判断 / Key decisions

**方式は L2TP/IPsec (IKEv1 + PSK) / Protocol: L2TP/IPsec (IKEv1 + PSK)**
- 共通フレーズ・ユーザー名・パスワードの 3 つを、Windows と macOS の標準画面だけで扱える方式はこれだけだった。  
  It is the only protocol whose shared phrase, user name and password can all be entered in the stock dialogs of both systems.

**パスワード照合は自作の RADIUS / Password checks go through a small built-in RADIUS server**
- pppd の `chap-secrets` は平文で保存する必要があり、失敗回数も制限できないため。  
  pppd's `chap-secrets` needs plaintext passwords and offers no lockout.

**未認証の間の DNS は外へ転送しない / DNS is not forwarded before MFA**
- 全ての名前に認証ページの IP を返す。DNS トンネルでの持ち出しと、内部ホスト名の調査を防ぐ。  
  Every name resolves to the sign-in page, which blocks DNS tunnelling and probing of internal names.

**プロキシは利用者に知らせて同意を取る / The proxy is disclosed and needs consent**
- 無断の傍受は、通信の秘密とプライバシーの問題になる。接続時に説明を表示し、同意を記録する。本文・入力内容・Cookie は保存しない。管理者による閲覧も監査ログに残す。  
  Covert interception raises legal and privacy problems. Users see a notice and their consent is recorded. Bodies, form input and cookies are never stored, and each administrator lookup is audited.

**汎用化 / Making it general-purpose**
- VPN の名前を設定できるようにし、Python のバージョンに依存しない場所へ配置した。DB には版番号を付け、更新時に自動で変換する。  
  The VPN name is configurable, files no longer depend on the Python version, and the database carries a version so upgrades convert it automatically.
- Fedora も対象にする予定だったが、xl2tpd が配布されていないため見送った。対象は RHEL 10 系とする。  
  Fedora was planned but dropped because it does not ship xl2tpd. The target is the RHEL 10 family.

**通信記録は NFLOG で取る / Traffic records come from NFLOG**
- 以前はカーネルのログに出すだけで、ユーザー名との対応や検索ができなかった。通信の最初のパケットのヘッダーだけを受け取り、ユーザー名とともに DB へ保存する。  
  Destinations used to go only to the kernel log, with no user name and no search. The header of each connection's first packet is now stored in a database with the user name.

**手引きを管理者向けと利用者向けに分ける / Separate guides for administrators and users**
- 導入と設定は `install.md`、接続方法は `connect.md`。RPM にも含める。リポジトリ名は `vpngate_secure` に変更した。  
  `install.md` covers installation and settings, `connect.md` covers connecting. Both ship in the RPM. The repository was renamed to `vpngate_secure`.

**IP アドレスの制限は 2 種類 / Two IP restrictions**
- VPN 接続と管理画面のそれぞれで、接続元を制限する。VPN は、共通フレーズの確認より前に捨てる。  
  One for VPN connections and one for the console. VPN packets are dropped before the shared phrase is even checked.
- 一度はユーザー別の接続元・宛先の制限も実装したが、要件は 2 つだけだったため取り除いた。  
  Per-user origin and destination limits were built as well, then removed because only these two were required.
- 管理画面の接続元は、以前は設定ファイルだけで扱っていた。画面から変えられるようにし、自分を締め出す設定は保存させず、コンソールに解除コマンドを用意した。  
  Console origins used to live only in the config file. They can now be changed in the console, which refuses settings that would lock you out; `vpngate-ctl access-reset` is the way back in.

**ルーターの内側に置き、NAT を打ち消す / Undo the router's NAT on the server**
- Windows は標準設定で、NAT の内側にある L2TP/IPsec サーバーへ接続しない。端末の設定を変えずに済むよう、ルーターのグローバル IP をサーバー自身にも持たせ、届いたパケットの宛先を戻す。  
  By default Windows refuses L2TP/IPsec servers behind NAT. To avoid touching clients, the server also holds the router's global IP and restores the destination of incoming packets.
- 既存の短い共通フレーズとパスワードは、明示的に選んだときだけ登録できる。  
  Existing short phrases and passwords are accepted only when "carry over" is ticked.

**プロキシの自動設定は DHCP と端末用ファイルの両方で配る / Proxy auto-configuration goes out by DHCP and in the device files**
- macOS の VPN は DHCP のオプション 252 を要求しないため、DHCP だけでは届かない。  
  The macOS VPN client does not request DHCP option 252, so DHCP alone would not reach it.

**プロキシの初期値はオフ / The proxy is off by default**
- 実装は以前からこの動作だった。オフの間はプロキシの起動、通信の転送、DHCP と端末用ファイルでの自動設定のどれも行わないことを試験に加え、手引きに明記した。  
  The code already behaved this way. A test now checks that nothing is redirected or advertised by DHCP or device files while it is off, and the guides say so.

**RTX の設定例は公式資料に基づく / The RTX example follows Yamaha's documents**
- RTX 自身の VPN の停止、転送、フィルター、確認、復旧までを載せた。実機では未確認。資料に明記のない動作は、入力後に確認する手順にした。  
  It covers stopping the RTX's own VPN, forwarding, filters, checks and rollback. It has not been run on a real device; behaviour the documents do not state is followed by a check.

**端末は接続要求の名前で区別する / Devices are told apart by the name in the connection request**
- IP アドレスでは、同じ家やオフィスの端末を区別できない。L2TP の接続要求に入るコンピューター名を読み、IPsec の接続ごとの番号で結び付ける。追加のソフトは要らない。自己申告なので、本人確認には使わない。  
  IP addresses cannot separate devices in the same home or office. The computer name in the L2TP request is read and tied to the individual IPsec connection, with no extra software. It is self-reported, so it is never used for authentication.

**RPM の名前だけを変える / Only the RPM name changes**
- 「VPN Gate」は筑波大学の公開 VPN サービスの名前で、同名の Linux 用ソフトもある。`vpngate_secure` に変えた。サービス名や設定の場所まで変えると移行の手間が増えるので、そのままにした。  
  "VPN Gate" is the University of Tsukuba's public VPN service, and Linux tools already use the name. The package became `vpngate_secure`. Service names and paths stayed, because changing them would only make migration harder.

**接続情報のメールに共通フレーズを書かない / The shared phrase is never e-mailed**
- 確認コードも同じメールボックスに届くので、1 通の漏えいで全てが揃わないようにする。  
  One-time codes arrive in the same mailbox, so one leaked message must not contain everything.

**カーネルの L2TP を使い続ける / Keep the kernel L2TP data path**
- 設計を専門に見る AI エージェントに相談して決めた。ユーザー空間の処理に替えると、カーネルへの依存は一部しか減らず、全員の通信が 1 プロセスに集まって遅くなる。strongSwan のユーザー空間 IPsec は、L2TP/IPsec に必要な方式に対応していない。  
  Decided after consulting an AI agent acting as architect. A userspace path would remove only part of the kernel dependency and push everyone's traffic through one process. strongSwan's userspace IPsec does not support the mode L2TP/IPsec needs.
- 弱点は、カーネルだけが更新されて L2TP の部品と版がずれること。版をそろえるパッケージを推奨の依存に加え、足りないときは設定コマンドと管理画面で知らせる。  
  The weak spot is a kernel update without the matching L2TP modules. The package that keeps them in step is now recommended, and both the setup command and the console warn when something is missing.

**簡素化 / Simplification**
- 認証ページの HTTPS 版 (専用のサービスとポート) をやめた。このページは IPsec の内側でしか使われず、二重の暗号化だった。  
  The HTTPS variant of the sign-in page, with its own service and port, was removed. The page is only reachable inside IPsec, so it was encrypted twice.

**通信量はカーネルの数値を読む / Traffic volume comes from kernel counters**
- ppp インターフェースの累計を 5 秒ごとに読み、1 分ごとに DB へ書く。通信を途中で測らないので速度に影響しない。前回の値との差だけを足すので、core が再起動しても二重に数えない。  
  The ppp interface counters are read every 5 seconds and stored every minute. Nothing sits in the data path. Only the difference from the stored value is added, so a restart never counts twice.
- 宛先ごとの量は記録しない。仕組みが大きく増えるため。  
  Per-destination volume is not recorded because it would need far more machinery.

**100 人の一斉接続への備え / Preparing for 100 people connecting at once**
- 確認コードの送信は同時 2 通までにし、混雑で断られたら間隔をあけて送り直す。コードの期限は、送れた時点から数える。  
  Codes are sent two at a time and retried with growing delays when the mail server is busy. A code's lifetime starts when it is actually sent.
- 接続追跡の表を読む処理を、認証の途中から接続後へ移した。表の上限も広げた。  
  Reading the connection-tracking table moved from sign-in to after the connection, and the table's limit was raised.
- 接続の登録は、混雑や core の再起動が終わるまで待つ。それでも登録できなければ切断する。  
  Session registration waits out congestion and core restarts, and disconnects the client if it still fails.
- 通信記録は、同じ宛先なら 1 分間は同じ行に足し、保存期間をほかのログと分けた (初期値 90 日)。検索中も記録が止まらないよう、読み取りは別の接続で行う。  
  Traffic to the same destination is merged into one row per minute, and records have their own retention (90 days by default). Searches use a separate connection so they never hold up recording.
- 同じ接続元で許す失敗の合計を 30 回から 100 回に増やした。同じ拠点の数人の設定ミスで、全員が締め出されるのを防ぐ。ユーザーごとの上限 (5 回) は変えていない。  
  The failure limit per origin address went from 30 to 100, so a few misconfigured devices do not lock out a whole office. The per-user limit of 5 is unchanged.

**共通フレーズはユーザーごとに分けられない / The shared phrase cannot differ per user**
- 要望を受けて検証したが、できなかった。標準機能の L2TP/IPsec (IKEv1 の main mode) では、サーバーが共通フレーズを選ぶ時点で分かるのは相手の IP アドレスだけで、ユーザー名はまだ届いていない (RFC 2409 の 5.4 節)。2 つ登録すると、片方しか使えないことを VM で確かめた。  
  Requested and tested, but not possible. With the built-in L2TP/IPsec clients (IKEv1 main mode), the server must pick the phrase knowing only the peer's IP address; the user name arrives later (RFC 2409, section 5.4). In the VM, with two phrases registered, only one of them worked.
- 個人を見分けるのは、ユーザーごとのパスワードと確認コードの役目とする。共通フレーズは、全員分を管理画面から変更できる。  
  Individuals are told apart by their own password and e-mail code. The phrase can be changed for everyone from the console.

**バックアップは暗号化した 1 つのファイル / Backups are one encrypted file**
- 鍵とパスワード情報が入るため、パスフレーズ (scrypt) と AES-256-GCM で暗号化しないと作れないようにした。復元の前の状態は別の場所に残す。通信記録と Web 記録は大きくなるので含めない。  
  They hold keys and password data, so they are always encrypted with a passphrase (scrypt) and AES-256-GCM. The state before a restore is kept aside. Traffic and web records can be large and are not included.

### 検証で見つけて直した不具合 / Defects found by testing and fixed

使い捨ての VM で実際に IPsec 接続を行って見つけたものです。1 を除き、単体テストでは見つかりませんでした。
Found by making real IPsec connections in a throwaway VM. Except for no. 1, unit tests had not caught them.

1. **遮断ルールの構文エラー / Ruleset syntax error** — conntrack の zone に mark を直接入れられなかった。ハッシュを通す形に変更。 / A mark cannot be assigned to a conntrack zone directly; it is now hashed.
2. **管理画面が起動しない / Console did not start** — gunicorn の設定ファイルで `config` という名前が衝突していた。 / The name `config` clashed with a gunicorn setting.
3. **core の再起動で接続が切れる / Sessions broke when core restarted** — ハッシュの seed が読み直すたびに変わっていた。固定した。 / The hash seed changed on every reload; it is now fixed.
4. **接続元 IP が空 / Origin IP was empty** — xl2tpd は pppd に接続元を渡さない。接続元ごとのロックも効いていなかった。カーネルの情報から求め、不明なら拒否するようにした。 / xl2tpd does not pass the peer address, so the per-origin lockout was ineffective too. It is now read from the kernel, and unknown origins are rejected.
5. **同時接続時に接続元を取り違える / Origins mixed up on simultaneous sign-ins** — `ip l2tp` が指定外のトンネルも返していた。番号の一致を確認するようにした。 / `ip l2tp` also returned other tunnels; the tunnel number is now matched exactly.
6. **遮断ルールの復旧が最大 5 秒遅れる / Up to 5 s to restore a deleted ruleset** — `nft monitor` で検知し、すぐ戻すようにした。 / Deletion is now detected with `nft monitor` and undone at once.
7. **不要な DHCP ポート / Unneeded DHCP port** — strongSwan の既定プラグインが UDP 68 を開いていた。無効にした。 / A default strongSwan plugin opened UDP 68; it is disabled.
8. **接続直後の認証ページ / Sign-in page right after connecting** — 登録が終わる前に開くと「見つからない」と表示された。自動で再確認するようにした。 / Opening it before the session was registered showed "not found"; the page now rechecks by itself.
9. **SELinux が有効だとプロキシが通信できない / The proxy could not connect out with SELinux enforcing** — `NoNewPrivileges` により Squid が `init_t` のまま動き、外への接続を拒否されていた。起動方法を変え、制限を緩めずに解決した。 / `NoNewPrivileges` kept Squid in `init_t`, which may not connect out. Starting it through `env` fixed this without loosening the sandbox.
10. **ルーターの内側でグローバル IP の端末だけ接続できない / Clients with a global IP could not connect behind the router** — xl2tpd の返事の送信元がサーバーの社内 IP になり、IPsec の対象から外れていた。待ち受ける IP を指定した。 / xl2tpd answered from the server's private address, outside the IPsec policy. It now listens on the global IP explicitly.
11. **グローバル IP の設定が、直前まで接続していた端末に効かない / The global IP setting did not apply to clients that had just been connected** — 古い接続追跡が残り、以前の変換を使い続けていた。設定を変えたときに消すようにした。 / Stale connection-tracking entries kept the old translation. They are now cleared when the setting changes.
12. **100 人の一斉接続で約 25 人が失敗 / About 25 of 100 simultaneous sign-ins failed** — 接続元を調べる外部コマンドが人数分起動し、認証の応答が時間切れになっていた。待っている全員で 1 回の結果を共有し、接続時に動くプログラムも軽くした。修正後は 100 人全員が接続できた。 / One external command per user was started to look up the origin, so sign-ins timed out. Waiting users now share one lookup and the per-connection hook is lighter. All 100 connect after the fix.
13. **接続追跡が数万件あると再接続が遅れる / Reconnecting was slow with tens of thousands of tracked flows** — 接続元の詳細を調べる処理が表を何度も読み、認証を遅らせていた。数秒分をまとめて 1 回だけ、別のプロセスで読むようにした。 / Collecting origin details kept re-reading the whole table and delayed sign-ins. Requests are now gathered for a few seconds and the table is filtered once in a separate process.
14. **正しいパケットを捨てていた / Valid packets were dropped** — 並行処理で順序が入れ替わると、IPsec の再送検査が狭すぎて捨てていた。検査の幅を 32 から 1024 に広げ、L2TP の受信バッファーも大きくした。 / Parallel processing reorders packets beyond the default IPsec replay window. It was widened from 32 to 1024, and the L2TP receive buffer was enlarged.

### 公開前の安全性の点検 / Security review before 0.2.0

3 つの AI エージェントが、管理画面、認証とセッション、ネットワークとパッケージを分担して調べた。見つかったものは次のとおりで、全て 0.2.0 で直し、同じ問題が戻らないよう試験を加えた。
Three AI agents reviewed the console, authentication and sessions, and networking and packaging. Everything listed here is fixed in 0.2.0, with tests to keep it fixed.

1. **[重大] 少数の接続で認証ページと管理画面を止められる / [High] A few idle connections could block the sign-in page and the console** — 送信を終えない接続を 16 本開くと、ほかの人がページを開けなくなった。1 つの IP アドレスから開ける接続の数を制限し、15 秒で受信を終えない接続を切るようにした。 / Sixteen connections that never finished sending kept everyone else out. Connections per address are now capped and requests must arrive within 15 seconds.
2. **[重大] 認証前の DNS への接続で、全員の接続処理を止められる / [High] Slow DNS connections before MFA could stop sign-ins for everyone** — ゆっくり送り続ける TCP 接続が core のスレッドを使い尽くした。全体の時間 (5 秒)、同時に処理する数、1 台あたりの数に上限を付けた。 / Slow TCP connections used up threads in core. There is now a total time limit of 5 seconds and caps overall and per device.
3. **[重大] VPN 利用者が、ほかの人の IPsec の接続を横取りできる / [High] A VPN user could divert another user's IPsec connection** — アドレス変換が送信元ポート 500 と 4500 をそのまま使ったため、ほかの人からサーバーへの通信が「返事」とみなされ、攻撃者へ転送された。変換に使うポートを 16384 以上に限り、VPN の中からの ESP を止めた。 / Address translation kept source ports 500 and 4500, so another user's packets to the server were treated as replies and forwarded to the attacker. Translation now uses ports from 16384 up, and ESP from inside the VPN is dropped.
4. **[重大] プロキシの管理用の照会から、ほかの人が開いている URL が見える / [High] The proxy's management page exposed URLs other users were opening** — プロキシを有効にしたときだけの問題。URL の「?」以降も見えた。管理用の照会を全て断るようにした。 / Only when the proxy was on. It showed even the part after "?". All management requests are now refused.
5. **[中] ログイン中の管理画面を乗っ取られると、利用者を自由に変えられる / [Medium] A hijacked console session could change users freely** — 利用者の追加、変更、パスワード再設定、ロック解除、削除のときに、管理者パスワードを確かめるようにした。通知先にもメールで知らせる。 / Adding, changing, unlocking or deleting users and resetting their passwords now asks for the administrator's password, and additions, changes, resets and deletions are reported by e-mail.
6. **[中] パスワードだけを知る人が、本人の認証済みの接続を切れる / [Medium] Someone with only the password could disconnect the user's verified sessions** — 確認コードの入力が済むまで、認証済みの接続を切らないようにした。 / Verified sessions are no longer dropped until the new connection has passed the code check.
7. **[中] 1 つのアカウントで、割り当てるアドレスを使い切れる / [Medium] One account could use up the address pool** — 接続を途中でやめることを繰り返すと、アドレスが仮押さえされ続けた。1 人が仮押さえできる数を、使える端末の数までにした。 / Repeatedly abandoning a connection kept addresses reserved. Reservations are now limited to the user's device limit.
8. **[中] LAN の DHCP を使う設定で、同じ人の 2 台が同時に接続すると両方切れる / [Medium] With LAN DHCP, two devices of one user connecting together were both dropped** — 2 台が同じアドレスを受け取っていた。接続の途中の端末も数えて、別のアドレスを取るようにした。 / Both received the same address. Devices still connecting are now counted, so each gets its own.
9. **[中] 攻撃者が決めた文章が、確認コードのメールに載る / [Medium] Text chosen by an attacker appeared in code e-mails** — 端末名に URL や文章を入れられた。英数字、ハイフン、下線だけの 32 文字までの名前に限って載せ、それ以外は「不明」と書くようにした。警告メールの名前も同じように確かめる。 / A device name could carry a URL or a message. Mails now show only names of up to 32 letters, digits, hyphens and underscores, and say "unknown" otherwise. Names in alerts are checked too.
10. **[中] 記録を際限なく増やして、ディスクを埋められる / [Medium] Records could be grown without limit to fill the disk** — 拒否の記録は 1 分に 1 件へまとめ、件数を残す。通信記録は 1 人 1 分に 1,000 種類の宛先までとし、残りは「(その他)」の行で数える。空きが 200 MB を切ると、監査ログのために通信記録と Web 記録を止める。 / Repeated refusals are merged into one entry per minute with a count. Traffic records keep up to 1,000 distinct destinations per user per minute and count the rest in one row. Below 200 MB of free space, traffic and web records stop so the audit log can continue.
11. **[中] ディスクがいっぱいになると、利用者を切断できない / [Medium] Users could not be disconnected when the disk was full** — 記録より先に通信を止めるようにした。記録に失敗しても、接続は切れたままになる。 / Traffic is now cut before anything is written, and stays cut even if writing fails.
12. **[中] サーバーで PPPoE を使うと、認証前の遮断が効かないことがある / [Medium] With PPPoE on the server itself, blocking before MFA could fail** — 端末のインターフェース名が、インターネット側と同じになり得た。`wan_iface` に ppp で始まる名前を使えないようにした。 / A client's interface could take the same name as the Internet side. Interface names starting with ppp are now refused for `wan_iface`.
13. **[中] Web 画面のプロセスを奪われると、core を止められる / [Medium] A compromised web process could stall core** — Web 画面から core への接続に、時間と同時数の上限を付けた。 / Connections from the web processes to core now have limits on time and number.
14. **[中] VPN の名前から、Windows 用スクリプトに命令を入れられる / [Medium] The VPN name could inject commands into the Windows script** — PowerShell は曲がった引用符も引用符として扱う。名前に使えないようにし、以前の版で保存した名前も無害にしてから書き込む。 / PowerShell also treats curly quotes as quotes. They are refused in the name, and names saved by older versions are escaped.
15. **[中] 共通フレーズを知る人が、ほかの人の接続へパケットを送り込める / [Medium] Someone with the shared phrase could inject packets into another user's connection** — カーネルは L2TP の番号だけで利用者を見分けるため、番号を総当たりで当てると、その人の通信として片方向に送れた。IPsec の接続ごとに、新しい番号を試せる回数を 1 分に 6 回程度までにした。 / The kernel identifies users only by L2TP numbers, so guessing them allowed one-way packets in another user's name. Each IPsec connection may now try only about six new numbers a minute.
16. **[軽] 警告メールを止めたり、記録を残さずに設定を変えたりできる / [Low] Alerts could be silenced and some changes left no record** — 通知先や送信サーバーを変えると、変更前の通知先にも知らせる。省いた通知は後で件数を送る。設定の変更は、反映に失敗しても先に記録する。 / Changing recipients or the mail server now also notifies the previous recipients. Suppressed alerts are summarized later. Changes are logged before they are applied, so failures leave a record.
17. **[軽] 監査ログの先頭を消しても検査を通る。syslog 転送が止まることがある / [Low] Removing the start of the audit log passed verification; syslog forwarding could stop** — 先頭の位置を鍵つきで封印した。更新後に 1 回だけ「ログの起点を封印」と記録されることがある。不正なホスト名で転送が止まり続ける不具合も直した。 / The starting point is now sealed with a key. After upgrading, one entry may note this. An invalid host name no longer stops forwarding for good.
18. **[軽] わざと失敗を続けて、ほかの人を締め出せる / [Low] Deliberate failures could lock other people out** — 過去 30 日に認証を終えた接続元からは、よそでの失敗があっても接続できるようにした。作業中の管理者も、外からの失敗では止まらない。初めての接続元からは、引き続き 15 分間制限される。 / Users can still connect from places where they signed in within the last 30 days, and a working administrator is not blocked by outside failures. New places are still blocked for 15 minutes.
19. **[軽] パスワードを変えても、接続の途中だった人は入れる / [Low] A sign-in in progress survived a password reset** — 利用者の変更や削除のときに、接続の途中のものも取り消すようにした。 / Changing or deleting a user now also cancels connections being set up.
20. **[軽] 切断した人のアドレスが、すぐ別の人に割り当てられる / [Low] A freed address was given to someone else at once** — 前の人あての通信が届くおそれがあった。別の人には、2 時間は後回しにする。 / Packets meant for the previous user might have reached the next one. Such addresses are now used last for two hours.
21. **[軽] 遮断の細かな漏れ (利用者どうしの通信、サーバー内からのプロキシ利用) / [Low] Small gaps in blocking (client-to-client, proxy use from the server itself)** — 利用者どうしの通信を許可しているとき、認証前の端末へ片方向で送れた。サーバーの一般ユーザーが VPN のアドレスを使ってプロキシを使えた。どちらも止めた。 / With client-to-client traffic allowed, packets could be sent one way to devices before MFA. Local users of the server could use the proxy through the VPN address. Both are blocked.
22. **[軽] パッケージを削除しても、転送とファイアウォールの許可が残る / [Low] Removing the package left forwarding and firewall openings behind** — 削除のときに、転送の設定と vpngate_secure のゾーンも消すようにした。残るものと消し方は、手引きに書いた。 / Removal now also deletes the forwarding settings and the vpngate_secure zone. The guide lists what remains and how to remove it.
23. **[軽] L2TP のサービスの権限が広い / [Low] The L2TP service had broad privileges** — 使える権限と書き込める場所を、必要なものだけに絞った。 / Its capabilities and writable paths are now limited to what it needs.
24. **[軽] CSV とログの表示を乱す文字 / [Low] Characters that could disturb CSV files and log displays** — 表計算ソフトが式とみなす全角の記号を無害にし、表示の向きを変える文字などを記録から除いた。8 MB を超える CSV を出力できない不具合も直した。 / Full-width symbols that spreadsheets may treat as formulas are neutralized, and invisible formatting characters are removed from logs. CSV exports over 8 MB now work.

直していないものは、[変更履歴](../CHANGELOG.md)の「既知の問題」に書いた。
What remains is listed under "Known issues" in the [changelog](../CHANGELOG.md).

### 未検証 / Not verified

- 実機の macOS からの接続 (Windows は 0.8.0 の項を参照)。検証には、同じプロトコルと暗号の組み合わせを使う Linux クライアントを用いた。  
  Connections from real macOS machines (for Windows, see 0.8.0). Tests used Linux clients with the same protocols and cipher suites.
- 実機の RTX での NAT 設定。検証では Linux で同じ NAT を再現した。  
  NAT settings on a real RTX. Tests reproduced the same NAT with Linux.
- 100 人が同時に大きなデータを流したときの速度。負荷試験は、CPU をソフトウェアで模擬した VM で行った。  
  Throughput with 100 users transferring at once. The load test ran in a VM with an emulated CPU.
- 実回線での速度、実際のメールサーバーと市販ルーターの DHCP。  
  Throughput on a real line, real mail servers, and DHCP on commercial routers.
