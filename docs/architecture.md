# 構成

```
端末 ──IKE/ESP──> strongSwan ──> xl2tpd ──> pppd ──RADIUS(127.0.0.1)──> monban_vpn_core
                   (カーネル内で復号・転送)          └─ ip-up/ip-down ──> hook.sock ─┤
ブラウザー ──> monban_vpn_portal ──────────────────────────────> portal.sock ─┤
管理者 ─────> monban_vpn_admin  ──────────────────────────────> admin.sock ──┤
                                                   nftables / SQLite / DHCP / Squid 設定
```

| プロセス | 権限 | 役割 |
|---|---|---|
| monban_vpn_core | root (SELinux / AppArmor の専用の囲いの中) | 認証、セッション、アドレス割り当て、nftables、DB、ログ |
| monban_vpn_portal | 専用ユーザー | 認証ページ。DB にも管理操作にも触れない |
| monban_vpn_admin | 専用ユーザー | 管理画面。操作ごとにログイントークンを core が検証する |
| monban_vpn_l2tp | root (同じく専用の囲いの中。systemd などの口、デバイス、カーネルの設定は見えない) | xl2tpd と pppd |
| monban_vpn_ops | root (囲いの外。依頼ごとに起動し、すぐ終わる) | core に代わって、決まった 6 つの操作だけを行う |
| monban_vpn_proxy | 専用ユーザー | 強制プロキシ (有効時だけ core が起動) |

## 設計上の要点

- **既定で遮断**: nftables の `authorized` に「インターフェース + IP」が載るまで転送しない。通知の失敗、メール不通、core の停止は、どれも遮断側に倒れる。`monban_vpn_l2tp` は遮断ルールがないと起動しない。
- **L2TP の番号の総当たり対策**: カーネルは L2TP の番号だけで利用者を見分けるので、IPsec の接続 (mark) ごとに、使ったことのある番号の組を nftables の集合に持ち、新しい組を試せる回数を抑える。正しい端末が使う組は数個だけ。
- **同じ NAT の内側から複数台**: Windows も macOS も送信元が UDP 1701 固定なので、普通は 2 台目で混線する。strongSwan で SA ごとに mark を付け、conntrack の zone を分け、INPUT の NAT で送信元ポートを変えて区別している。zone のハッシュの seed は必ず固定すること (変わると既存接続が切れる)。
- **接続元の特定**: pppd は接続元を知らないので、RADIUS の NAS-Port → pppN → L2TP トンネル → `ip l2tp` の接続元とたどって IP を得る。特定できない接続は拒否する。詳しい情報 (IPsec SA) は、接続後に conntrack の mark から調べる。
- **IP アドレスの制限**: 接続元は IPsec の入口 (UDP 500/4500 と ESP) で捨て、認証時にもう一度確認する。
- **端末の区別**: 復号したあとの L2TP の接続要求 (SCCRQ) だけを NFLOG で受け取り、Host Name を読む。IPsec の SA ごとの mark と一緒に届くので、同じ IP から同じアカウントで複数台が来ても、接続と端末名が一意に対応する。mark の照会が終わる前は、まだ結び付いていない候補が 1 台のときだけ仮の名前にし、確定後に書いた記録も直す。端末名は自己申告で、認証や許可の判断には使わない。
- **通信記録**: 新しい通信の最初のパケットのヘッダーだけを NFLOG で core に渡し、`traffic.db` にまとめて書く。プロキシへ回す通信は、宛先が書き換わる前に記録する。
- **通信量**: ppp インターフェースの累計を 5 秒ごとに読み、1 分ごとに `history` (接続ごと) と `usage` (利用者・端末・日ごと) へ差分を足す。
- **ルーターの内側に置く場合**: `public_ip` を設定すると、そのアドレスを `lo` に付け、届いた UDP 500/4500 と ESP の宛先を書き戻す。端末からは、サーバー側の NAT が見えなくなる。
- **プロキシの自動設定**: 端末の DHCPINFORM を NFLOG で受け取り、オプション 252 で `http://<ゲートウェイ>/wpad.dat` を返す。自動設定に従わない通信も、nftables で Squid へ回す。
- **カーネルへの依存**: IPsec、L2TP、PPP、nftables は OS 標準のカーネル機能を使い、独自のモジュールはない。`kernel-modules-extra` に入っているのは L2TP の部品だけで、カーネルと同じ版が必要。
- **同じグローバル IP からの多人数接続**: 接続を 65,535 個の zone にハッシュで分ける。100 人が 1 つの IP を共有すると、約 7% の確率でどこかの 2 台が重なり、後の 1 台が接続に失敗し得る。つなぎ直せば別の zone になる。
- **トンネル番号の重複**: xl2tpd は 16 ビットのトンネル番号を乱数で決め、使用中の番号と重なっても気付かない。重なった 2 台は通信できなくなり、つなぎ直すと直る。100 人が接続していると、新しい 1 接続あたり約 0.15%。xl2tpd の制約なので、このパッケージでは直せない。
- **SELinux と AppArmor**: root で動く core と、xl2tpd / pppd を、それぞれ専用の囲いに入れる。方針は `packaging/files/monban_vpn.cil` (RHEL 系) と `packaging/files/apparmor` (Ubuntu)。起動できるプログラムは、core が `ip`、`nft`、`conntrack`、l2tp が pppd と通知用の 2 本だけで、どれも同じ囲いの中で動く。core が使うファイルやプログラムを増やすときは、両方の方針にも足す。足し忘れは結合テスト 9 (`run9.py`) が拒否の記録から見つける。
- **囲いの抜け道をふさぐ**: systemd と strongSwan の口は、頼めば囲いの外で命令を実行できるので core には見せず、`monban_vpn_ops` に決まった操作だけを頼む。値を渡すのは共通フレーズだけで、代行の側でも書式を確かめて書く。pppd の設定は core が書き、プログラムの名前も書けるので、pppd の側も囲う。
- **囲いで守れないもの**: core は利用者の情報、`master.key`、ファイアウォールを扱う。RHEL 系では、種類が `etc_t` の一般の設定ファイルも読める。Web 画面のプロセスと Squid は、専用の囲いではなく、権限のないユーザーで動かして制限する。
- **Squid と AppArmor**: Ubuntu の Squid 用の方針は標準で無効になっており、管理者が有効にすると、MonbanVPN のプロキシは設定を読めず起動しない。
- **RHEL 系と Ubuntu**: プログラムは共通で、違いは 3 か所だけに置く。実行時の場所と名前は `monban_vpn/distro.py`、設置するファイルは `packaging/install.sh` (RPM と deb の両方が使う)、導入時の違いは `monban_vpn_setup`。
- **内部用のポート**: 570〜578 を使う。1024 未満なので、サーバーの一般ユーザーが先に開いて、偽の認証ページや認証サーバーを動かすことはできない。
- **VPN 以外の転送**: `wan_iface` から来て VPN 以外へ抜ける通信は、宛先を変換した公開ポートと返事を除いて遮断する。`route_others` で変えられる。
- **DB の更新**: 版を `PRAGMA user_version` で管理し、起動時に `db.py` の `MIGRATIONS` を順に適用する。
- **速度**: ESP の復号、L2TP、転送はカーネル内で完結し、常駐プロセスを通らない。MPPE との二重暗号化をせず、AES-GCM を優先し、MTU は PPPoE でも分割されない 1350 を既定にしている。Web プロキシを有効にすると、Web 通信だけは Squid を通る。
- **プロキシの出口制限**: Squid から出る通信にも、許可・拒否の宛先を nftables で適用する。プロキシを踏み台にした迂回を防ぐため。
