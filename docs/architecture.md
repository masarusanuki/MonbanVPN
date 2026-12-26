# 構成

```
端末 ──IKE/ESP──> strongSwan ──> xl2tpd ──> pppd ──RADIUS(127.0.0.1)──> vpngate-core
                   (カーネル内で復号・転送)          └─ ip-up/ip-down ──> root.sock ─┤
ブラウザー ──> vpngate-portal ──────────────────────────────> portal.sock ─┤
管理者 ─────> vpngate-admin  ──────────────────────────────> admin.sock ──┤
                                                   nftables / SQLite / DHCP / Squid 設定
```

| プロセス | 権限 | 役割 |
|---|---|---|
| vpngate-core | root (ケーパビリティ限定) | 認証、セッション、アドレス割り当て、nftables、DB、ログ |
| vpngate-portal | 専用ユーザー | 認証ページ。DB にも管理操作にも触れない |
| vpngate-admin | 専用ユーザー | 管理画面。操作ごとにログイントークンを core が検証する |
| vpngate-l2tp | root | xl2tpd と pppd |
| vpngate-proxy | squid | 強制プロキシ (有効時だけ core が起動) |

## 設計上の要点

- **既定で遮断**: nftables の `authorized` に「インターフェース + IP」が載るまで転送しない。通知の失敗、メール不通、core の停止は、どれも遮断側に倒れる。`vpngate-l2tp` は遮断ルールがないと起動しない。
- **同じ NAT の内側から複数台**: Windows も macOS も送信元が UDP 1701 固定なので、普通は 2 台目で混線する。strongSwan で SA ごとに mark を付け、conntrack の zone を分け、INPUT の NAT で送信元ポートを変えて区別している。zone のハッシュの seed は必ず固定すること (変わると既存接続が切れる)。
- **接続元の特定**: pppd は接続元を知らないので、RADIUS の NAS-Port → pppN → L2TP トンネル → conntrack の mark → IPsec SA とたどる。特定できない接続は拒否する。
- **IP アドレスの制限**: 接続元は IPsec の入口 (UDP 500/4500 と ESP) で捨て、認証時にもう一度確認する。
- **通信記録**: 新しい通信の最初のパケットのヘッダーだけを NFLOG で core に渡し、`traffic.db` にまとめて書く。プロキシへ回す通信は、宛先が書き換わる前に記録する。
- **SELinux**: RHEL 標準の方針のまま Enforcing で動く。独自の方針モジュールは追加しない。
- **DB の更新**: 版を `PRAGMA user_version` で管理し、起動時に `db.py` の `MIGRATIONS` を順に適用する。
- **速度**: ESP の復号、L2TP、転送はカーネル内で完結し、常駐プロセスを通らない。MPPE との二重暗号化をせず、AES-GCM を優先し、MTU は PPPoE でも分割されない 1350 を既定にしている。Web プロキシを有効にすると、Web 通信だけは Squid を通る。
- **プロキシの出口制限**: Squid から出る通信にも、許可・拒否の宛先を nftables で適用する。プロキシを踏み台にした迂回を防ぐため。
