# 設定例: RTX の初期値のまま使っている社内 LAN に置く

RTX の LAN 側が工場出荷時の `192.168.100.1/24` のままの社内に、MonbanVPN を 1 台加える例です。IP アドレス、名前、メールアドレスは全て仮のものです。インターネットには、もうつながっている前提です。

![設定例のネットワーク構成図](images/example.svg)

## 使う値

| 項目 | 例の値 | 決め方 |
|---|---|---|
| RTX の外側 (グローバル IP) | `203.0.113.1` | 回線の契約で決まった固定 IP に**置き換える** |
| RTX の内側 | `192.168.100.1` | RTX の初期値 |
| 社内 LAN | `192.168.100.0/24` | RTX の初期値 |
| RTX が DHCP で配る範囲 | `192.168.100.2`〜`192.168.100.191` | RTX の初期値。`show config` の `dhcp scope 1` で確かめる |
| **MonbanVPN サーバー** | `192.168.100.200` | **DHCP の範囲の外から選び**、サーバーに固定で設定する |
| VPN の中でのサーバー | `10.99.0.1` | MonbanVPN の初期値 |
| VPN の端末に配る範囲 | `10.99.0.10`〜`10.99.0.250` | MonbanVPN の初期値 |
| 端末が使う DNS | `192.168.100.1` | RTX。社内に DNS サーバーがあればその IP |
| 管理者 | `boss` / `admin@example.jp` | 自分で決める |
| 利用者 | `taro` / `taro@example.jp` | 自分で決める |

DHCP の範囲にある IP をサーバーに使うと、RTX が同じ IP を別の機器に配り、つながらなくなることがあります。

## 1. サーバーの IP を固定する

Rocky Linux などの例です。`ens18` は、`nmcli device` で表示される名前に置き換えます。SSH で作業していると、IP が変わったところで切れます。

```bash
sudo nmcli connection modify ens18 ipv4.method manual ipv4.addresses 192.168.100.200/24 ipv4.gateway 192.168.100.1 ipv4.dns 192.168.100.1
sudo nmcli connection up ens18
```

## 2. MonbanVPN を設定する

[手引きの手順](install.md#3-インストール)でパッケージを入れてから、サーバーで実行します。

```bash
sudo monban_vpn_setup --admin boss --email admin@example.jp --admin-networks 192.168.100.0/24
sudo monban_vpn_ctl set network server_address=203.0.113.1 public_ip=203.0.113.1 dns1=192.168.100.1
sudo monban_vpn_ctl user-add taro taro@example.jp --mfa off
```

- `server_address` と `public_ip` は、**どちらも RTX の外側の IP** です。サーバー自身の `192.168.100.200` ではありません。
- `--mfa off` は、メールを設定する前に接続を試すためのものです。確認コードを使う設定は「[仕上げ](#5-仕上げ)」にあります。
- 最後のコマンドが、共通フレーズ、ユーザー名、パスワードを表示します。端末の設定に使うので控えます。

## 3. RTX で転送する

RTX で VPN を使っていない場合の例です。**使っている場合は、[RTX からの切り替え](install.md#8-rtx-からの切り替え)に従ってください。** コマンドは実機では確認していません。

先に `show config` で、次の番号を自分の設定と見比べて置き換えます。

- `1000`: NAT ディスクリプター番号。`ip pp nat descriptor 1000` のような行にあります。
- `1`〜`3`: 静的 IP マスカレードの番号。`nat descriptor masquerade static 1000 …` に、すでに使っている番号があれば避けます。
- `200100`〜`200102`: フィルター番号。使っていない番号にします。

```
administrator
nat descriptor masquerade static 1000 1 192.168.100.200 udp 500
nat descriptor masquerade static 1000 2 192.168.100.200 udp 4500
nat descriptor masquerade static 1000 3 192.168.100.200 esp
ip filter 200100 pass * 192.168.100.200 udp * 500
ip filter 200101 pass * 192.168.100.200 udp * 4500
ip filter 200102 pass * 192.168.100.200 esp * *
```

`show config` に `ip pp secure filter in` の行があれば、**その行を写し、番号を 3 つ足して**入力します。入力した内容で全体が置き換わるので、元の番号を省かないでください。全てを拒否するフィルターがあれば、それより前に置きます。

```
pp select 1
ip pp secure filter in (元の番号を全て) 200100 200101 200102
pp select none
```

社外から接続できることを確かめてから `save` で保存します。**UDP 1701 と TCP 8443 は転送しません。**

## 4. 端末で接続する

| 端末の設定項目 | 入れる値 |
|---|---|
| VPN の種類 | L2TP/IPsec (事前共有キー) |
| サーバー | `203.0.113.1` |
| 事前共有キー | 共通フレーズ |
| ユーザー名とパスワード | `taro` と、表示されたパスワード |

詳しい手順は[利用者向けの接続手順](connect.md)にあります。スマートフォンのテザリングなど、**社外の回線から**試します。

| 確かめること | 方法 |
|---|---|
| 接続した | サーバーで `sudo monban_vpn_ctl session-list` を実行すると、`taro` と `10.99.0.10` のような IP が出る |
| 社内に届く | 端末で `\\192.168.100.201` (ファイルサーバー) を開く |
| 管理画面が開く | 社内からは `https://192.168.100.200:8443/`、VPN の端末からは `https://10.99.0.1:8443/` |

- VPN からの通信は、社内の機器には `192.168.100.200` から来たように見えます。このため、RTX や社内の機器に経路を足す必要はありません。
- 利用者の自宅も `192.168.100.0/24` だと、社内と区別できず、社内の機器に届きません。その場合は、どちらかのアドレスを変えます。

## 5. 仕上げ

確認コードを使うよう、メールを設定してから利用者を切り替えます。

```bash
sudo monban_vpn_ctl set settings smtp_host=mail.example.jp smtp_port=587 smtp_user=vpn smtp_from=vpn@example.jp smtp_password
sudo monban_vpn_ctl mail-test admin@example.jp
sudo monban_vpn_ctl user-set taro --mfa on
```

管理画面を開ける VPN の利用者を、管理する人だけに絞ります。

```bash
sudo monban_vpn_ctl set access admin_vpn=taro
```

つながらないときは、手引きの「[つながらないとき](install.md#つながらないとき)」と「[うまく動かないとき](install.md#12-うまく動かないとき)」を見てください。
