# 開発記録 / Development history

判断の理由と、検証で見つけた不具合の記録です。変更ごとの差分は Git のコミットを参照してください。
Design decisions and the defects found during verification. See the Git commits for the diffs.

コミットは、初版の完成後に部品ごとに分けて作成しました。順番は依存関係の順で、実際の作業時刻とは一致しません。
The initial commits were split by component after the first version was complete. They are in dependency order, not in the order the work happened.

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

### 主な判断 / Key decisions

**方式は L2TP/IPsec (IKEv1 + PSK) / Protocol: L2TP/IPsec (IKEv1 + PSK)**
- 共通フレーズ・ユーザー名・パスワードの 3 つを、Windows と macOS の標準画面だけで扱える方式はこれだけだった。
- It is the only protocol whose shared phrase, user name and password can all be entered in the stock dialogs of both systems.

**パスワード照合は自作の RADIUS / Password checks go through a small built-in RADIUS server**
- pppd の `chap-secrets` は平文で保存する必要があり、失敗回数も制限できないため。
- pppd's `chap-secrets` needs plaintext passwords and offers no lockout.

**未認証の間の DNS は外へ転送しない / DNS is not forwarded before MFA**
- 全ての名前に認証ページの IP を返す。DNS トンネルでの持ち出しと、内部ホスト名の調査を防ぐ。
- Every name resolves to the sign-in page, which blocks DNS tunnelling and probing of internal names.

**プロキシは利用者に知らせて同意を取る / The proxy is disclosed and needs consent**
- 無断の傍受は、通信の秘密とプライバシーの問題になる。接続時に説明を表示し、同意を記録する。本文・入力内容・Cookie は保存しない。管理者による閲覧も監査ログに残す。
- Covert interception raises legal and privacy problems. Users see a notice and their consent is recorded. Bodies, form input and cookies are never stored, and each administrator lookup is audited.

**汎用化 / Making it general-purpose**
- VPN の名前を設定できるようにし、Python のバージョンに依存しない場所へ配置した。DB には版番号を付け、更新時に自動で変換する。
- The VPN name is configurable, files no longer depend on the Python version, and the database carries a version so upgrades convert it automatically.
- Fedora も対象にする予定だったが、xl2tpd が配布されていないため見送った。対象は RHEL 10 系とする。
- Fedora was planned but dropped because it does not ship xl2tpd. The target is the RHEL 10 family.

**通信記録は NFLOG で取る / Traffic records come from NFLOG**
- 以前はカーネルのログに出すだけで、ユーザー名との対応や検索ができなかった。通信の最初のパケットのヘッダーだけを受け取り、ユーザー名とともに DB へ保存する。
- Destinations used to go only to the kernel log, with no user name and no search. The header of each connection's first packet is now stored in a database with the user name.

**手引きを管理者向けと利用者向けに分ける / Separate guides for administrators and users**
- 導入と設定は `install.md`、接続方法は `connect.md`。RPM にも含める。リポジトリ名は `vpngate_secure` に変更した。
- `install.md` covers installation and settings, `connect.md` covers connecting. Both ship in the RPM. The repository was renamed to `vpngate_secure`.

**IP アドレスの制限は 2 種類 / Two IP restrictions**
- VPN 接続と管理画面のそれぞれで、接続元を制限する。VPN は、共通フレーズの確認より前に捨てる。
- One for VPN connections and one for the console. VPN packets are dropped before the shared phrase is even checked.
- 一度はユーザー別の接続元・宛先の制限も実装したが、要件は 2 つだけだったため取り除いた。
- Per-user origin and destination limits were built as well, then removed because only these two were required.
- 管理画面の接続元は、以前は設定ファイルだけで扱っていた。画面から変えられるようにし、自分を締め出す設定は保存させず、コンソールに解除コマンドを用意した。
- Console origins used to live only in the config file. They can now be changed in the console, which refuses settings that would lock you out; `vpngate-ctl access-reset` is the way back in.

**ルーターの内側に置き、NAT を打ち消す / Undo the router's NAT on the server**
- Windows は標準設定で、NAT の内側にある L2TP/IPsec サーバーへ接続しない。端末の設定を変えずに済むよう、ルーターのグローバル IP をサーバー自身にも持たせ、届いたパケットの宛先を戻す。
- By default Windows refuses L2TP/IPsec servers behind NAT. To avoid touching clients, the server also holds the router's global IP and restores the destination of incoming packets.
- 既存の短い共通フレーズとパスワードは、明示的に選んだときだけ登録できる。
- Existing short phrases and passwords are accepted only when "carry over" is ticked.

**プロキシの自動設定は DHCP と端末用ファイルの両方で配る / Proxy auto-configuration goes out by DHCP and in the device files**
- macOS の VPN は DHCP のオプション 252 を要求しないため、DHCP だけでは届かない。
- The macOS VPN client does not request DHCP option 252, so DHCP alone would not reach it.

**プロキシの初期値はオフ / The proxy is off by default**
- 実装は以前からこの動作だった。オフの間はプロキシの起動、通信の転送、DHCP と端末用ファイルでの自動設定のどれも行わないことを試験に加え、手引きに明記した。
- The code already behaved this way. A test now checks that nothing is redirected or advertised by DHCP or device files while it is off, and the guides say so.

**RTX の設定例は公式資料に基づく / The RTX example follows Yamaha's documents**
- RTX 自身の VPN の停止、転送、フィルター、確認、復旧までを載せた。実機では未確認。資料に明記のない動作は、入力後に確認する手順にした。
- It covers stopping the RTX's own VPN, forwarding, filters, checks and rollback. It has not been run on a real device; behaviour the documents do not state is followed by a check.

**端末は接続要求の名前で区別する / Devices are told apart by the name in the connection request**
- IP アドレスでは、同じ家やオフィスの端末を区別できない。L2TP の接続要求に入るコンピューター名を読み、IPsec の接続ごとの番号で結び付ける。追加のソフトは要らない。自己申告なので、本人確認には使わない。
- IP addresses cannot separate devices in the same home or office. The computer name in the L2TP request is read and tied to the individual IPsec connection, with no extra software. It is self-reported, so it is never used for authentication.

**RPM の名前だけを変える / Only the RPM name changes**
- 「VPN Gate」は筑波大学の公開 VPN サービスの名前で、同名の Linux 用ソフトもある。`vpngate_secure` に変えた。サービス名や設定の場所まで変えると移行の手間が増えるので、そのままにした。
- "VPN Gate" is the University of Tsukuba's public VPN service, and Linux tools already use the name. The package became `vpngate_secure`. Service names and paths stayed, because changing them would only make migration harder.

**接続情報のメールに共通フレーズを書かない / The shared phrase is never e-mailed**
- 確認コードも同じメールボックスに届くので、1 通の漏えいで全てが揃わないようにする。
- One-time codes arrive in the same mailbox, so one leaked message must not contain everything.

**カーネルの L2TP を使い続ける / Keep the kernel L2TP data path**
- 設計を専門に見る AI エージェントに相談して決めた。ユーザー空間の処理に替えると、カーネルへの依存は一部しか減らず、全員の通信が 1 プロセスに集まって遅くなる。strongSwan のユーザー空間 IPsec は、L2TP/IPsec に必要な方式に対応していない。
- Decided after consulting an AI agent acting as architect. A userspace path would remove only part of the kernel dependency and push everyone's traffic through one process. strongSwan's userspace IPsec does not support the mode L2TP/IPsec needs.
- 弱点は、カーネルだけが更新されて L2TP の部品と版がずれること。版をそろえるパッケージを推奨の依存に加え、足りないときは設定コマンドと管理画面で知らせる。
- The weak spot is a kernel update without the matching L2TP modules. The package that keeps them in step is now recommended, and both the setup command and the console warn when something is missing.

**簡素化 / Simplification**
- 認証ページの HTTPS 版 (専用のサービスとポート) をやめた。このページは IPsec の内側でしか使われず、二重の暗号化だった。
- The HTTPS variant of the sign-in page, with its own service and port, was removed. The page is only reachable inside IPsec, so it was encrypted twice.

**通信量はカーネルの数値を読む / Traffic volume comes from kernel counters**
- ppp インターフェースの累計を 5 秒ごとに読み、1 分ごとに DB へ書く。通信を途中で測らないので速度に影響しない。前回の値との差だけを足すので、core が再起動しても二重に数えない。
- The ppp interface counters are read every 5 seconds and stored every minute. Nothing sits in the data path. Only the difference from the stored value is added, so a restart never counts twice.
- 宛先ごとの量は記録しない。仕組みが大きく増えるため。
- Per-destination volume is not recorded because it would need far more machinery.

**100 人の一斉接続への備え / Preparing for 100 people connecting at once**
- 確認コードの送信は同時 2 通までにし、混雑で断られたら間隔をあけて送り直す。コードの期限は、送れた時点から数える。
- Codes are sent two at a time and retried with growing delays when the mail server is busy. A code's lifetime starts when it is actually sent.
- 接続追跡の表を読む処理を、認証の途中から接続後へ移した。表の上限も広げた。
- Reading the connection-tracking table moved from sign-in to after the connection, and the table's limit was raised.
- 接続の登録は、混雑や core の再起動が終わるまで待つ。それでも登録できなければ切断する。
- Session registration waits out congestion and core restarts, and disconnects the client if it still fails.
- 通信記録は、同じ宛先なら 1 分間は同じ行に足し、保存期間をほかのログと分けた (初期値 90 日)。検索中も記録が止まらないよう、読み取りは別の接続で行う。
- Traffic to the same destination is merged into one row per minute, and records have their own retention (90 days by default). Searches use a separate connection so they never hold up recording.
- 同じ接続元で許す失敗の合計を 30 回から 100 回に増やした。同じ拠点の数人の設定ミスで、全員が締め出されるのを防ぐ。ユーザーごとの上限 (5 回) は変えていない。
- The failure limit per origin address went from 30 to 100, so a few misconfigured devices do not lock out a whole office. The per-user limit of 5 is unchanged.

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

### 未検証 / Not verified

- 実機の Windows と macOS からの接続。検証には、同じプロトコルと暗号の組み合わせを使う Linux クライアントを用いた。
- Connections from real Windows and macOS machines. Tests used Linux clients with the same protocols and cipher suites.
- 実機の RTX での NAT 設定。検証では Linux で同じ NAT を再現した。
- NAT settings on a real RTX. Tests reproduced the same NAT with Linux.
- 100 人が同時に大きなデータを流したときの速度。負荷試験は、CPU をソフトウェアで模擬した VM で行った。
- Throughput with 100 users transferring at once. The load test ran in a VM with an emulated CPU.
- 実回線での速度、実際のメールサーバーと市販ルーターの DHCP。
- Throughput on a real line, real mail servers, and DHCP on commercial routers.
