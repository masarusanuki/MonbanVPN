# 安全性の確認

MonbanVPN が何を守り、どんな攻撃を想定し、**それをどの試験で確かめているか**の一覧です。確かめていないことも、そのまま書きます。版を公開するたびに見直します。

This page (in Japanese) lists what MonbanVPN protects, the attacks it assumes, **which test checks each defence**, and what is not covered.

## 守るもの

1. 社内のネットワーク — 許可した利用者だけが入れること
2. 利用者のパスワードと確認コード
3. 接続の記録と監査ログ — 後から消されたり、書き換えられたりしないこと
4. サーバー自身 — 踏み台にされないこと
5. 配布するパッケージ — すり替えられないこと

## 試験の見方

- **単体 `クラス.試験名`** — `tests/test_monban_vpn.py`。`python3 -m unittest discover -s tests` で動きます。
- **結合 N「項目名」** — `tests/e2e/runN.py`。使い捨ての VM の中で、実際に IPsec の接続を張って確かめます。N は組の番号です。
- **更新「項目名」** — `tests/e2e/upgrade.py`。公開中の版から更新する試験です。

結合試験と更新試験は `tests/vm/vm.sh test` で動き、GitHub への変更のたびに自動でも動きます ([.github/workflows/vm.yml](../.github/workflows/vm.yml))。使い捨ての VM を作り直すので、前の試験の痕跡は残りません。

## 1. VPN に入るところ

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| 共通フレーズを知らずに接続する | IPsec が張れない。IPsec を通らない L2TP は捨てる | 結合 1「共通フレーズ違いは拒否」「IPsec なしの L2TP は遮断」 | 共通フレーズは利用者全員で同じものを使う。漏れても、パスワードがなければ入れない |
| パスワードの総当たり | 5 回間違えると 15 分遮断。名前ごと、名前 + 接続元ごと、接続元ごとの 3 つで数える | 単体 `Vpn.test_lockout_per_source_and_expiry`、`Vpn.test_lockout_distributed`、`Audited.test_others_cannot_lock_out_a_known_place` | 正しいパスワードが漏れた場合は防げない。確認コードで補う |
| 失敗を重ねて、ほかの人を締め出す (妨害) | いつもの場所 (30 日以内に入れた接続元) からの人は、ほかの人の失敗では止めない。登録のない名前は 1 つにまとめて数える (まとめることの確認は管理画面側だけ) | 単体 `Audited.test_one_source_cannot_lock_out_everyone_else`、`AdminLogin.test_junk_logins_do_not_lock_the_admin_out` | その場所から入った実績のない利用者は、15 分待つか、管理者の解除が要る。解除は `monban_vpn_ctl access-reset` と、画面の「ロックを解除」 |
| 弱い暗号に引き下げさせる | 3DES と DH グループ 2 以下を拒否 | 結合 1「弱い暗号 (3DES/DH2) は拒否」 | 古い Windows のため AES-CBC + SHA1 は許す。AES-GCM を優先する |
| 許可していない場所から接続する | IPsec の入口 (UDP 500/4500、ESP) で捨て、認証時にもう一度確かめる | 結合 3「許可外は共通フレーズが正しくても IPsec を張れない」「許可外になった接続を切断」 | 初期値は制限なし。管理者が設定する必要がある |
| 他人の L2TP セッションに割り込む | IPsec の接続ごとに、使った番号の組を記録し、新しい組を試せる回数を抑える | 結合 6「番号を探して他人の L2TP セッションへ割り込むことはできない」 | — |
| 他人の IPsec を横取りする | サーバーの 500/4500 番を変換先に使わない | 結合 6「サーバーのポート 500 と 4500 は変換に使わない」「横取りの準備をされた後でも、被害役は接続できる」 | — |
| サーバーの一般利用者が、偽の認証サーバーや L2TP サーバーを動かす | L2TP の制御メッセージは root 以外から送れない。認証サーバーの口は 1024 未満で、話せるのは pppd だけ | 結合 7「一般ユーザーは L2TP のサーバーになりすませない」、単体 `Radius.test_origin_comes_from_kernel` | — |
| IPv6 で入る、または IPv6 で社内へ漏れる | IPsec の入口 (IKE/ESP)、VPN から来た IPv6、管理画面、プロキシの出口で、それぞれ IPv6 を捨てる | **試験なし** (試験環境のネットワークは IPv4 だけ) | 製品は IPv4 でだけ動く。端末側の IPv6 は VPN を通らないので、端末の設定で止める必要がある |
| 設定を間違えて、VPN 側のインターフェースを WAN として扱わせる | `wan_iface` に `ppp*` を指定できない | 単体 `Audited.test_ppp_wan_is_refused` | — |
| 使われていない IP を名乗って接続する | 予約した IP 以外は切断する | 単体 `Vpn.test_unreserved_address_is_rejected` | — |

## 2. 確認コード (多要素認証)

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| パスワードだけで社内に入る | コードを入れるまで社内へ通さない | 結合 1「コード入力前: LAN に届かない」「コード入力前: HTTPS/SSH/ping 遮断」「コード入力前: ほかの社内の DNS は使えない」、結合 2「DHCP モード・コード入力前: 社内に届かない」「DHCP モード・コード入力前: インターネットには届く」(端末が社内と同じアドレス帯にいる場合) | 利用者ごとに多要素認証を切ることもできる |
| コードの総当たり | 5 回で切断。再送しても回数は戻らない。期限切れも拒否 | 単体 `Vpn.test_code_expiry_and_attempts`、`Vpn.test_resend_does_not_reset_attempts` | — |
| 他人に届いたコードを使う | コードは接続ごとに別。端末ごとに届く | 単体 `Vpn.test_code_is_bound_to_session`、結合 1「他人のコードは使えない」、結合 5「1 台目のコードでは 2 台目は通らない」 | — |
| 接続と切断を繰り返し、コードを入れずに社内の回線でインターネットを使う | 1 時間に 3 回で、その利用者は入力前の通信も止める | 単体 `Vpn.test_repeated_misses_stop_early_traffic`、`Vpn.test_misses_count_parallel_and_expire`、結合 1「4 回目からは、インターネットにも届かない」 | 3 回までは使える。本人がコードを入れると回数は 0 に戻る。完全に止めるには `before_code=none` |
| 確認メールを大量に送らせる | 1 時間あたりの上限。上限に達しても遮断のまま | 単体 `Vpn.test_mail_flood_limit` | [#71](https://github.com/masarusanuki/MonbanVPN/issues/71) パスワードを知る人は、本人宛のメールを上限まで送らせられる |
| 確認コードのメールを読み取る、または偽のメールサーバーへ送らせる | 送信は必ず TLS で、証明書も確かめる | **試験なし** (試験のメールサーバーの証明書は、OS に信頼させて使っている) | — |
| メールが止まっている隙に入る | 送信に失敗しても、認証待ちのまま遮断 | 単体 `Vpn.test_mail_failure_stays_blocked`、`Busy.test_permanent_mail_error` | — |
| コードを待つ間に居座る | 時間切れで切断 (初期値 10 分、最短 2 分) | 単体 `Vpn.test_timeouts`、`Vpn.test_two_minute_timeout` | — |
| 多要素認証を後から有効にしても、古い接続が残る | 設定を変えたときに、その利用者の接続を切る | 単体 `Vpn.test_enabling_mfa_drops_sessions` | — |
| パスワードだけで、本人の接続を切って妨害する | 認証済みの接続は、コードが入るまで切らない。認証の途中の予約も譲らない | 単体 `Audited.test_password_alone_cannot_take_over_a_live_session`、`Audited.test_password_alone_cannot_disconnect_authorized_sessions`、`Audited.test_password_alone_cannot_steal_a_reservation` | すでに切れている接続のアドレスは、同じ接続元からのつなぎ直しで引き継ぐ |

## 3. 入った後の通信

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| 送信元 IP を詐称して、他人になりすます | 割り当てた IP 以外は、転送の前に捨てる | 結合 1「送信元 IP の詐称を遮断」 | — |
| 利用者どうしで通信する | 既定で遮断 (設定で許可もできる) | 結合 1「利用者どうしは遮断」 | — |
| 拒否した宛先へ届かせる | nftables で拒否 | 結合 1「拒否した宛先は遮断」 | — |
| サーバー自身の管理ポートへ入る | VPN 側からは遮断。許可した利用者だけ、認証後に VPN 側のアドレスで開ける | 結合 1「解放後もサーバー自身の管理ポートは遮断」、結合 8「確認コードの前は、許可した利用者も管理画面を開けない」「ほかの利用者は、VPN から管理画面を開けない」 | — |
| プロキシを踏み台にして、許可外の宛先へ出る | プロキシから出る通信にも同じ制限をかける | 結合 2「プロキシからサーバー自身へは届かない」「拒否した宛先はプロキシ経由でも遮断」、結合 4「プロキシで許可外のポートへは出られない」 | — |
| 確認コードの前に、記録に残らない通信をする | 入力前に通すのは、設定した DNS サーバーへの UDP だけ。それも通信の記録に残す | 結合 1「コード入力前: 設定した DNS サーバーは使える」「通信記録の取りこぼしなし」 | 記録には残るが、DNS の問い合わせ自体は止めていない |
| 記録を避けてプロキシを迂回する | 自動設定に従わない通信も回す。HTTP/3 (UDP 443) は遮断 | 結合 2「HTTP/3 (UDP 443) は遮断」「プロキシ停止時は素通しにならない」、結合 4「設定を無視した端末もプロキシを通る」 | [#93](https://github.com/masarusanuki/MonbanVPN/issues/93) プロキシの記録には抜け道がある |
| WAN 側の隣の機器から、社内へ抜ける | VPN 以外の転送を遮断 (公開ポートと返事を除く) | 結合 7「WAN 側の隣の機器から LAN へ抜けられない」「宛先を変換した公開ポートは通る」「route_others を true にすると、VPN 以外の転送を止めなくなる」「false に戻すと、また止める (公開ポートの例外も戻る)」 (実際に通ることまで確かめているのは Ubuntu だけ。RHEL 系では OS 側のファイアウォールの許可も別に要る) | `route_others = true` にすると通る。すでにルーターとして使っているサーバーでは、`monban_vpn_setup` がこれを自動で有効にし、画面に知らせる |
| core を落として素通しにする | 既定で遮断。ルールが消えたら作り直す。ルールを変えられなくても接続は切る | 結合 1「core 異常終了後も接続継続」「消えた遮断ルールを自動復旧」、単体 `Audit030.test_session_ends_even_if_the_firewall_fails`、`Audited.test_full_disk_still_disconnects` | — |
| ディスクを一杯にして、遮断を失敗させる | 記録に失敗しても遮断を先に行う | 単体 `Audited.test_full_disk_still_disconnects`、`Audited.test_traffic_log_survives_write_errors` | — |
| 1 人で全ての IP を占有する | 同時に使える台数の上限。予約は期限切れで戻す | 単体 `Audited.test_one_user_cannot_hold_all_addresses`、`Vpn.test_max_sessions` | — |

## 4. 管理画面

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| 外から管理画面を開く | 許可したネットワークだけ。ログインは 2 段階 (パスワードとメールのコード) | 単体 `Web.test_guards`、`AdminLogin.test_two_steps`、`AdminLogin.test_admin_addresses`、結合 3「許可外からは開けない」 | 証明書はサーバーが自分で作るので、最初は警告が出る。指紋を確かめる手順は書いていない |
| VPN の利用者が、管理画面のログイン画面を開く | **初期値では、確認を終えた利用者は全員開けます** (締め出されたときの入口として、利用者の希望で初期値にしました)。「VPN から管理画面を開ける利用者」を名前で指定すると、その人だけになります | 結合 8「VPN から管理画面を開ける利用者の設定」「ほかの利用者は、VPN から管理画面を開けない」「確認コードの前は、許可した利用者も管理画面を開けない」 | 初期値のままだと、利用者の誰もがログイン画面まで届く。管理者のパスワードとメールのコードが要るが、名前で絞ることを勧める |
| 失敗の通知に、偽の連絡先を紛れ込ませる | 警告メールに載せる名前は、登録のある利用者・管理者だけ | 単体 `AdminLogin.test_alert_mail_never_carries_an_unknown_name`、`AdminLogin.test_alert_does_not_carry_an_invented_address` | — |
| パスワードだけで操作を呼ぶ | ログイン後のトークンが要る。コードは 1 回限り | 単体 `AdminLogin.test_password_only_cannot_call_api`、`AdminLogin.test_console_code_is_single_use` | — |
| 別のサイトから操作させる (CSRF) | Origin と使い捨ての合い言葉を確かめる | 単体 `Web.test_guards` | — |
| 画面に script を埋め込む (XSS) | 自動で逃がし、CSP で外部の読み込みを禁じる | 単体 `Web.test_pages` (管理画面の全ページ)、`Web.test_portal` (認証ページ)、`Audited.test_quotes_in_the_site_name` | — |
| 認証ページや DNS の接続を占有して、ほかの利用者を認証させない | 1 つの接続元から同時に開ける数を、認証ページ 8・DNS 4・管理画面 20 に制限 | 単体 `Audited.test_slow_and_many_connections_are_cut`、結合 6「1 台が開ける接続の数」「ほかの端末は認証ページを開ける」 | — |
| CSV に数式を仕込む | 先頭に `'` を付ける | 単体 `Web.test_csv_formula` | — |
| 管理画面を乗っ取って、利用者を作る | 利用者の変更には管理者パスワードをもう一度求める。通知先の変更は、前の宛先にも知らせる | 単体 `Audited.test_user_operations_need_the_admin_password`、`Audited.test_changing_the_recipient_is_told_to_the_old_one`、`AdminLogin.test_alert_does_not_carry_an_invented_address` | 管理者のパスワードとメールの両方を取られると防げない |
| 管理画面のパスワードの総当たり | 失敗が続くと遮断。普段の場所からの利用は止めない | 単体 `AdminLogin.test_idle_timeout_and_lockout`、`AdminLogin.test_outside_failures_do_not_lock_the_usual_place`、`AdminLogin.test_code_guess_limit` | — |
| 設定したパスワードが弱い | 12 文字未満と、よくあるものを拒否 | 単体 `AdminLogin.test_weak_passwords` | — |

## 5. サーバーの中

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| core を乗っ取り、サーバー全体を取る | SELinux / AppArmor の専用の囲い。起動できるプログラムも限る | 結合 9 の全項目 (奪われた core のつもりで試み、全て拒まれることを確認) | 囲いの中でも、利用者の情報と鍵、ファイアウォールは扱える。[#119](https://github.com/masarusanuki/MonbanVPN/issues/119) SELinux の方針には、要るものより広い許可が残っている (ほかのサービスの口は、unit の設定で見えないようにしている) |
| systemd や D-Bus に頼んで、囲いの外で実行する | その口を見せない | 結合 7「systemd と D-Bus の口が見えない」「systemd に頼んで外で実行できない」「カーネルの設定を書き換えられない」「ディスクなどのデバイスを開けない」 | — |
| 認証ページのプロセスを乗っ取り、管理操作を呼ぶ | core の受け口を 4 つに分け、呼べる操作を分ける。それぞれ別の利用者・別の権限 | **試験なし** (結合 7「管理者を作れる口は見えない」は、見えないことだけ) | — |
| 代行役 (ops) に、別の操作をさせる | 決まった操作だけ。渡す値は書式を確かめる | 単体 `Ops.test_anything_else_is_refused`、`Ops.test_phrase_is_checked_and_written`、`Ops.test_every_operation` | — |
| 設定ファイルをリンクに差し替え、別のファイルを読ませる | リンクをたどらない | 単体 `Audit030.test_config_links_are_not_followed` | — |
| 囲いに穴を開けたまま公開する | 試験中の拒否の記録を調べ、1 件でもあれば失敗。記録を見つけられること自体も、わざと拒否させて確かめる | 結合 9「これまでの試験で、囲いに拒まれたものはない」「拒否の記録を見つけられる」、更新「囲いに拒まれたものはない」「ファイルのラベルに狂いがない」(ラベルの確認は RHEL 系だけ) | — |
| プロキシの鍵を、標準の squid から読む | 専用の利用者で動かす | 結合 7「プロキシは専用のユーザーで動く」「標準の squid のユーザーは復号用の鍵を読めない」 | — |

## 6. 記録と監査

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| 記録を書き換えて痕跡を消す | ハッシュの鎖で封印し、検査で見つける | 単体 `Audit.test_chain_detects_tampering`、`Audit.test_prune_keeps_chain_valid`、`Audit.test_prune_that_empties_the_log_keeps_the_chain`、`Audit030.test_cutting_the_start_of_the_log_as_an_old_version` (見つけられること)。結合 1・6「ログの改ざん検査」(正常なログを、誤って改ざんと言わないこと) | 鎖は改ざんを**見つける**もので、防ぐものではない。外へ転送 (syslog) すると、より確実 |
| 記録から秘密を読む | パスワード、共通フレーズ、コードは記録しない | 単体 `Audit.test_no_secrets_in_log`、`AdminLogin.test_smtp_password_not_exfiltrated`、結合 1「ログに秘密情報なし」 | — |
| 記録を大量に出し、本当の記録を押し流す | 同じ種類はまとめ、認証待ちの接続からは増やさない | 単体 `Audited.test_scans_are_summarized`、`Audited.test_pending_session_cannot_fill_the_log` | — |
| サーバーの一般利用者が、Web の閲覧記録を偽造する | 記録を受け取る口は、root とプロキシの利用者以外から使えない | **試験なし** | nftables の 1 行で守っている。プロキシの利用者を作れない環境では、その行が出ない |
| 端末名に細工して、画面やメールに紛れ込ませる | 端末名は自己申告として扱い、認証には使わない。メールにも入れない | 単体 `Audited.test_code_mail_never_carries_text_from_the_device`、`Devices.test_parse` | — |
| 通信の記録を取りこぼす | 取りこぼしを数えて画面に出す | 結合 1「通信記録の取りこぼしなし」、単体 `Traffic.test_lost_records_are_reported` | — |

## 7. 鍵とバックアップ

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| バックアップから鍵や利用者を取る | パスフレーズで暗号化し、改ざんも検査 | 単体 `Backup.test_contents_are_encrypted_and_checked`、結合 6「中身は読めない」「パスフレーズが違えば復元しない」 | パスフレーズが弱いと破られる |
| 細工したバックアップを復元させる | 設定を検査して作り直す。失敗したら元のまま | 単体 `Backup.test_crafted_settings_are_rebuilt`、`Backup.test_failed_restore_keeps_the_current_state` | — |
| 鍵ファイルを他人が読める状態にする | 権限が緩いと使わない。持ち主が違っても使わない | 単体 `Crypto.test_vault_rejects_loose_permissions`、`AdminLogin.test_psk_file` | — |
| 巨大な中身のバックアップで、復元するサーバーのメモリーを使い切らせる | 大きすぎる中身は、展開する前に断る | 単体 `Backup.test_huge_contents_are_refused` | 復元できるのは、サーバーの root だけ |
| 利用者に配るファイルから共通フレーズを得る | 入れない。端末で入力してもらう | 単体 `Generated.test_client_files_have_no_psk`、`Generated.test_windows_package` | 共通フレーズは利用者全員で同じものなので、別の方法で伝える |
| 保存したパスワードを取り出す | argon2id で保存。平文は残さない | 単体 `Crypto.test_password_check`、`Crypto.test_vault_binds_context` | — |

## 8. 配布 (パッケージ)

| 想定する攻撃 | 防ぎ方 | 確かめる試験 | 残る危険 |
|---|---|---|---|
| 偽の RPM を入れさせる | GPG で署名 (1.0.0 から)。利用者は公開鍵を登録し、`--setopt=localpkg_gpgcheck=1` を付けて入れる | **自動の試験なし** (署名のたびに手で確認) | 指定を付け忘れると、署名の有無は確かめられない |
| 偽の deb を入れさせる | **なし** | — | Ubuntu 用の deb には署名がない。SHA-256 で確かめる |
| 公開の仕組みを乗っ取って署名させる | 秘密鍵は GitHub に置かず、公開のたびに人が署名する | — | 署名する端末が乗っ取られると防げない |
| 自動検査を書き換える | GitHub Actions の部品を SHA で固定 | — | `main` ブランチの保護は未設定 |
| 更新で設定や鍵が壊れる | 公開中の版からの更新を毎回試す | 更新「利用者、履歴、設定を引き継ぐ」「鍵と共通フレーズを引き継ぐ」「更新前からの接続で通信できる」 | — |

## 確かめていないこと

- **実機での確認** — 実機の Windows は、0.9.2 で「接続してコードを入力できる」ことだけ確かめました。macOS と RTX の実機、実際のメールサーバーでは試していません。端末役はすべて Linux です。
- **第三者 (人) による点検** — 行っていません。公開前の点検は、領域を分けた自動の点検です。
- **使っている部品の脆弱性の定期確認** — 一覧にして追う仕組みはありません。strongSwan、xl2tpd、pppd、Squid、Flask などの更新は OS に任せています。毎週月曜に、その時点の最新のパッケージで全試験を動かすので、更新で壊れたことには気付けます。
- **長時間の運転と高い負荷** — `tests/e2e/load.py` で 100 台の同時接続を試すだけで、何日も動かし続ける試験はしていません。
- **RPM の署名の自動確認** — 署名した後の確認は手作業です。

## 自動で動かしている検査

| 何を見るか | いつ |
|---|---|
| 型検査 (mypy) と静的検査 (ruff) | 変更のたび |
| 単体試験 190 件 | 変更のたび |
| 壊れたパケットを当てる試験 (`tests/test_fuzz.py`) | 変更のたび |
| 使い捨ての VM での結合試験・更新試験 (3 つの OS) | 変更のたびと、毎週月曜 |
| 100 台の同時接続 (負荷試験) | 毎週月曜と、手で動かしたとき |
| コードの静的解析 (GitHub CodeQL、extended) | 変更のたびと、定期 |
| 秘密情報の混入 (GitHub Secret scanning、push protection つき) | 常時 |
| GitHub Actions の部品の更新 (Dependabot) | 毎週 |

## 守り方の決まり

1. 新しい機能には、**正しい使い方の試験と、悪用の試験を両方**書きます。
2. この表に行を足します。試験を書けないものは「試験なし」と正直に書きます。
3. 版を公開する条件は、**全ての試験の成功**、**この表の更新**、**RPM の署名**の 3 つです。
4. 直していない弱点は、修正版と同時に公開します ([SECURITY.md](../SECURITY.md))。
