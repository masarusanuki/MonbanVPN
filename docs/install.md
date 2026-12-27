# 導入と設定の手引き (管理者向け)

MonbanVPN を新しいサーバーに入れ、最初の利用者が接続できるようにするまでの手順です。
利用者に渡す接続方法は [connect.md](connect.md) にあります。

## 1. この製品の使い方

Yamaha RTX の標準機能だけで多要素認証を行うのは、設定も運用も手間がかかります。MonbanVPN は、**RTX の下に標準的な Linux サーバーを 1 台置き、多要素認証をそのサーバーに受け持たせる**ためのものです。

- RTX は、これまでどおり社内ネットワークの入口として使います。
- ルーターのファームウェアは、更新のたびにネットワーク全体が止まるため、なかなか当てられません。VPN の受け口をサーバーへ移すと、社内のネットワークを止めずに VPN だけを更新できます。RTX 自身の更新は、引き続き必要です。
- 切り替えは、**ネットワーク管理者が RTX の NAT 設定を変えるだけ**です。サーバーアドレス、共通フレーズ、ユーザー名、パスワードを引き継げば、利用者の端末の設定は変わらず、切り替えの通知も要りません。
- 多要素認証は**アカウントごとにオンとオフを選べます**。全員オフで切り替え、準備のできた人から順にオンにできます。
- 元に戻すときも、NAT の設定を戻すだけです。

RTX がない環境でも、インターネットから届くサーバーがあれば使えます。

### 保守用の回線として使う

機器の保守を受け持つ会社や担当者に、社内へ入る経路として渡すこともできます。次のように設定します。

- **担当者ごとにアカウントを作り**、多要素認証をオンにします。会社で 1 つを共用すると、誰が作業したか記録に残りません。
- **作業のないときは「このユーザーの接続を許可する」を外し**、作業の前にだけ付けます。外すと、接続中でもすぐに切れます。コマンドでは `sudo monban_vpn_ctl user-set 名前 --enabled on` (または `off`) です。
- 「アドレス」の「接続を許可する宛先」を、保守する機器の IP だけにします。
- 保守会社の IP が決まっていれば、[アクセス制限](#64-アクセス制限-必要な場合)で、そこからだけ接続できるようにします。
- 作業の後は、接続履歴と通信記録で、接続した時間と通信先の IP を確かめられます。機器の中で行った操作までは残りません。

今の版でできないことは、次のとおりです。

- **接続できる宛先は、利用者ごとに変えられません。** 社員のリモートアクセスと保守で宛先を分けたいときは、保守用に別のサーバーを用意してください。
- 期限が来たら自動で使えなくなるアカウントは作れません。作業が終わったら、手で無効にしてください。
- MonbanVPN は RTX とその回線を通るので、**そこが故障したときの保守には使えません**。その場合の経路は、別に用意してください。

### 構成図

![切り替え前と切り替え後の構成図](images/topology.svg)

利用者の通信は、RTX を通って MonbanVPN に届きます。MonbanVPN がパスワードと確認コードを確かめてから、社内のサーバーへ通します。

IP アドレスまで入れた図と、そのまま読み替えて使えるコマンドは「[設定例](example.md)」にあります。

### 使用するプロトコル

**RTX からサーバーへ転送するのは、上の 3 つ (UDP 500、UDP 4500、ESP) です。**「ルーターのグローバル IP」を設定する構成では、ESP の転送も必ず要ります (自分でグローバル IP を持つ端末が使います)。

| 区間 | プロトコル | 用途 | RTX での転送 |
|---|---|---|---|
| 端末 → MonbanVPN | UDP 500 | IKE (暗号化の鍵の交換) | **必要** |
| 端末 → MonbanVPN | UDP 4500 | IKE と ESP (暗号化した通信の本体) を UDP で包んだもの | **必要** |
| 端末 → MonbanVPN | ESP (IP プロトコル番号 50) | 暗号化した通信の本体。端末が自分でグローバル IP を持つ場合だけ使われる | 「ルーターのグローバル IP」を設定した場合に必要 |
| IPsec の内側 | UDP 1701 | L2TP。ESP で暗号化されて運ばれる | **しない** |
| 端末 → MonbanVPN (VPN の内側) | TCP 80、UDP/TCP 53 | 確認コードの入力ページと、そのための DNS | しない |
| 管理者の端末 → MonbanVPN | TCP 8443 (HTTPS) | 管理画面。社内と、VPN で接続した端末から開く | **しない** |
| MonbanVPN → メールサーバー | TCP 587 か 465 | 確認コードと通知のメール | しない |
| MonbanVPN → DNS サーバー | UDP/TCP 53 | 名前解決 | しない |
| MonbanVPN → DHCP サーバー | UDP 67 | LAN の DHCP から端末のアドレスを取る場合だけ | しない |
| MonbanVPN → syslog サーバー | TCP 6514 など | ログを転送する場合だけ | しない |

**ESP は必ず使います。** 通信の中身を暗号化するのが ESP です。ただし、自宅やモバイル回線の端末はルーター (NAT) の内側にいるので、ESP はそのままではなく UDP 4500 に包まれて届きます。

## 2. 用意するもの

| 項目 | 内容 |
|---|---|
| サーバー | Rocky Linux / AlmaLinux / RHEL などの **10 系**か、**Ubuntu Server 24.04 / 26.04 LTS**。物理でも仮想でもかまいません。SELinux と firewalld (Ubuntu では AppArmor と ufw) は有効のままにしてください。root で動く部分を守る方針も一緒に入ります |
| 性能の目安 | 同時 100 接続で、CPU 2 コア、メモリー 2 GB (Web プロキシを使わない場合)。詳しくは「[同時接続数](#同時接続数)」 |
| 権限 | `sudo` を使えるアカウント |
| 社内の IP アドレス | サーバーに固定で割り当てるもの 1 つ |
| 接続先 | 固定のグローバル IP アドレスか、それを指すホスト名 (例: `vpn.example.jp`)。RTX から切り替えるなら、今と同じもの |
| メール | 確認コードを送るための SMTP サーバー (TLS か STARTTLS に対応したもの) |
| VPN 用のアドレス帯 | 社内や利用者の自宅と重ならないもの。初期値は `10.99.0.0/24` |

## 3. インストール

Ubuntu の場合は、[Ubuntu での手順](#ubuntu-での手順)へ進んでください。ここからは Rocky Linux / AlmaLinux / RHEL の手順です。

作業は 4 段階です。**先に手順 1〜3 で必要なソフトを入れ、最後に MonbanVPN を入れます。** コマンドは全てサーバーで実行します。

### 手順 1. OS を最新にして再起動する

VPN に必要なカーネルの部品は、動いているカーネルと同じ版でなければ使えません。そのため、最初に更新します。

```bash
sudo dnf upgrade
sudo reboot
```

### 手順 2. EPEL を有効にする

EPEL は、標準のリポジトリにないソフトを配布する追加のリポジトリです。strongSwan などがここにあります。

Rocky Linux / AlmaLinux:

```bash
sudo dnf install epel-release
```

RHEL:

```bash
sudo dnf install https://dl.fedoraproject.org/pub/epel/epel-release-latest-10.noarch.rpm
```

### 手順 3. 必要なソフトを入れる

```bash
sudo dnf install strongswan xl2tpd ppp squid nftables iproute openssl logrotate kmod \
    kernel-modules-extra-$(uname -r) \
    python3-flask python3-gunicorn python3-argon2-cffi python3-cryptography
```

| ソフト | 役割 | 配布元 |
|---|---|---|
| strongswan | IPsec (共通フレーズの確認と暗号化) | EPEL |
| xl2tpd | L2TP の接続を受ける | EPEL |
| python3-flask、python3-gunicorn、python3-argon2-cffi | 管理画面と認証ページ | EPEL |
| ppp | ユーザー名とパスワードの認証、IP アドレスの割り当て | OS 標準 |
| kernel-modules-extra | カーネルの L2TP 機能。通信を高速に処理する | OS 標準 |
| nftables | 認証が済むまで社内への通信を遮断する | OS 標準 |
| squid | Web 通信の記録 (使わなければ起動しません) | OS 標準 |
| python3-cryptography、openssl | パスワードの暗号化と証明書 | OS 標準 |
| iproute、logrotate、kmod | ネットワークの設定、ログの整理、カーネル部品の読み込み | OS 標準 |

続けて、今後のカーネル更新のときに `kernel-modules-extra` も同じ版で入るようにします。これがないと、更新後の再起動で VPN が使えなくなることがあります。

```bash
sudo dnf install kernel kernel-modules-extra-matched
```

古いカーネルが残っていてこのコマンドが失敗する場合は、`sudo dnf remove --oldinstallonly` で古いものを消してから、もう一度実行します。

入ったことを確認します。`インストールされていません` (`is not installed`) の行がなければ、次へ進みます。

```bash
rpm -q strongswan xl2tpd ppp squid nftables iproute openssl logrotate kmod \
    kernel-modules-extra-$(uname -r) \
    python3-flask python3-gunicorn python3-argon2-cffi python3-cryptography
```

### 手順 4. MonbanVPN を入れる

MonbanVPN の本体は、`monban_vpn` という名前のパッケージです。ファイル名は `monban_vpn-latest.el10.noarch.rpm` です。**GitHub のリリースページ**で配布しています。OS のリポジトリや EPEL にはありません。

- **最新版を直接ダウンロード**: <https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm>
- 最新版の説明と変更点: <https://github.com/masarusanuki/MonbanVPN/releases/latest>
- 以前の版: <https://github.com/masarusanuki/MonbanVPN/releases>

`latest` の付いたリンクとファイル名は、いつも最新版を指します。入れたあとの版は `rpm -q monban_vpn` で確かめられます。

サーバーで、ダウンロードして入れます。

```bash
curl -fLO https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm
curl -fLO https://raw.githubusercontent.com/masarusanuki/MonbanVPN/main/packaging/RPM-GPG-KEY-MonbanVPN
sha256sum RPM-GPG-KEY-MonbanVPN
```

RPM には署名があります (1.0.0 から)。表示された値が、次と同じか確かめます。

```
a4d6a11452ae80b21b6c2db9718b6669259b082966494333f17ef6ccc7eb881b
```

`gpg` が入っているサーバーでは、鍵の指紋でも確かめられます (`gpg --show-keys --with-fingerprint RPM-GPG-KEY-MonbanVPN`)。Rocky Linux の最小構成には `gpg` が入っていないため、上の `sha256sum` を使ってください。

```
5C76 CEDF 65AD D8C5 1DE7  1B06 CF75 49F9 AD80 B1FF
```

同じなら、公開鍵を登録して入れます。登録は、サーバーごとに最初の 1 回だけです。

```bash
sudo rpm --import RPM-GPG-KEY-MonbanVPN
sudo dnf install --setopt=localpkg_gpgcheck=1 ./monban_vpn-latest.el10.noarch.rpm
```

**`--setopt=localpkg_gpgcheck=1` を必ず付けてください。** 付けないと、`dnf` は、ファイルを直接指定したときに署名の有無を確かめません。付けると、署名がないもの、書き換えられたもの、別の鍵で署名されたものは入りません。`GPG check FAILED` や `is not signed` と出たら、入れずにダウンロードし直してください。

サーバーがインターネットに出られない場合は、手元のパソコンのブラウザーで上の 2 つのリンクから保存し、サーバーへコピーしてから、指紋の確認から先を実行します。

```bash
scp monban_vpn-latest.el10.noarch.rpm RPM-GPG-KEY-MonbanVPN ユーザー名@サーバーの IP:
```

手順 3 が済んでいれば、入るのは MonbanVPN の 1 つだけです。インターネットに出られないサーバーでも、手順 3 まで済んでいれば手順 4 は実行できます。

### Ubuntu での手順

Ubuntu Server 24.04 LTS と 26.04 LTS で使えます。必要なソフトは全て Ubuntu の標準のリポジトリにあり、追加のリポジトリは要りません。初期設定から先は、どの OS でも同じです。

1. OS を最新にして再起動します。

   ```bash
   sudo apt update && sudo apt upgrade
   sudo reboot
   ```

2. カーネルの L2TP の部品があるか確かめます。何も表示されなければ次へ進みます。

   ```bash
   sudo modprobe l2tp_ppp
   ```

   `Module l2tp_ppp not found` と出たら、クラウド用などの小さなカーネルが動いています。標準のカーネルを入れて再起動し、`uname -r` の最後が `-generic` になったことを確かめてください。

   ```bash
   sudo apt install linux-image-generic
   sudo reboot
   ```

3. 必要なソフトを入れます。

   ```bash
   sudo apt install charon-systemd strongswan-swanctl libstrongswan-standard-plugins xl2tpd ppp \
       squid-openssl nftables conntrack iproute2 openssl logrotate kmod procps \
       python3-flask gunicorn python3-argon2 python3-cryptography
   ```

   Ubuntu では、xl2tpd と squid が入れただけで動き出します。MonbanVPN は自分の設定で別に起動するので、標準のものは `monban_vpn_setup` が止めます。`/etc/squid/` の設定を変えて使っている squid は止めず、注意を表示します。

4. MonbanVPN を入れます。ファイル名は `monban-vpn-latest_all.deb` です (deb の名前には下線を使えないため、`monban-vpn` としています)。

   - **最新版を直接ダウンロード**: <https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb>

   ```bash
   cd "$(mktemp -d)" && chmod 755 .
   curl -fLO https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb
   sudo apt install ./monban-vpn-latest_all.deb
   ```

   サーバーがインターネットに出られない場合のコピーのしかたは、[手順 4](#手順-4-monbanvpn-を入れる) と同じです。deb には署名がないので、`sha256sum` の値がリリースページの SHA-256 と同じか確かめてください。入れたあとの版は `dpkg -l monban-vpn` で確かめられます。

IPsec を別の方法 (`strongswan-starter` パッケージの `ipsec.conf`) で使っているサーバーには入れられません。同じポートを取り合うためです。

ufw を使っている場合は、必要なポートを `monban_vpn_setup` が開けます。ufw をオフにしている場合は、何も変えません。あとで ufw をオンにしたときは、`monban_vpn_setup` をもう一度実行してください。

## 4. 初期設定

```bash
sudo monban_vpn_setup --admin 管理者名 --email 管理者のメールアドレス
```

管理者パスワード (12 文字以上) を決めて入力します。鍵、共通フレーズ、管理画面の証明書が自動で作られ、ファイアウォールの設定とサービスの起動まで行われます。

必要に応じて、次のオプションを付けます。

| オプション | 使う場面 |
|---|---|
| `--wan IF名` | ネットワークの口が複数あり、自動検出が違うとき |
| `--admin-networks 192.168.10.0/24` | 管理画面を開けるネットワークを指定するとき。省略すると、サーバーと同じ LAN だけになります |
| `--no-firewall` | firewalld や ufw を自分で管理するとき |

グローバル IP アドレスを直接持つサーバーで `--admin-networks` を省略すると、管理画面は外部から開けない設定になります。管理に使う端末のネットワークを必ず指定してください。

もう一度実行しても、鍵と共通フレーズは変わりません。指定した管理者のパスワードは設定し直されます。

## 5. 管理画面へのログイン

1. 許可したネットワークの端末で、表示された URL (`https://サーバーの IP:8443/`) を開きます。証明書はサーバーが自分で作ったものなので、最初は警告が出ます。
2. 管理者名とパスワードを入力します。
3. 確認コードの画面で、サーバーで次のコマンドを実行して出たコードを入力します。10 分間、1 回だけ使えます。

```bash
sudo monban_vpn_ctl admin-code 管理者名
```

次の「メール」の設定が終わると、コードはメールで届くようになります。

## 6. 最初に行う設定

上から順に設定します。設定を保存するときは、管理者パスワードをもう一度入力します。

### 6.1 アドレス

![アドレス画面](images/network.png)

| 項目 | 設定する内容 |
|---|---|
| サーバーアドレス | 利用者が接続する先。ホスト名かグローバル IP アドレス |
| アドレスの割り当て方法 | 迷ったら「このサーバーが発行する」。端末を LAN と同じアドレス帯にしたいときは「LAN の DHCP サーバーから取得する」を選び、LAN 側インターフェースも指定します |
| VPN アドレス帯、割り当て開始・終了 | 初期値のままで 241 台分あります。社内と重なる場合だけ変えます |
| DNS サーバー 1、2 | 社内の DNS サーバー。**初期値は空なので、必ず入力します** |
| ルーターのグローバル IP | RTX などの内側に置く場合に、そのルーターのグローバル IP を入れます。Windows は標準の設定では NAT の内側にあるサーバーへ接続しませんが、入れておくと端末の設定を変えずに接続できます。設定後は、MonbanVPN サーバー自身からその IP へは通信できません。同じ IP で公開しているメールサーバーなどは、社内の IP で指定します |
| 接続を許可する宛先 | 初期値の `0.0.0.0/0` は、インターネットを含む全てです。社内だけに限るなら `192.168.10.0/24` のように指定します |
| 接続を拒否する宛先 | 許可した範囲のうち、届かせたくないサーバー |

「利用者の通信先を記録する」は、初期状態でオンです。

#### 確認コードを入力する前の通信

確認コードを使う利用者は、接続してからコードを入力するまで、**社内には届かず、インターネットだけを使えます**。確認コードのメールを同じ端末で読めるようにするためです。

- **社内でグローバル IP を使っている場合 (大学など) は、その範囲を「社内として扱う宛先」に必ず入れます。** 入れないと、コードを入力する前でも、インターネットと同じように届きます。コマンドの例: `sudo monban_vpn_ctl set network 'intranet_networks=198.51.100.0/24'`
- 次の宛先は、書かなくても社内として扱います。プライベート IP、サーバーが経路を持つネットワーク、「ルーターのグローバル IP」、「接続を許可する宛先」に範囲を絞って書いた宛先。
- インターネットを通す設定のときだけ、設定した DNS サーバーへの UDP の問い合わせを、コードの前でも通します。その通信も記録に残ります。「何も通さない」設定と、Web 通信を記録する設定では、DNS も通しません。
- コードを入力しない接続が 1 時間に 3 回あると、その利用者は、コードを入力するまでインターネットも使えません。パスワードを知られたときに、接続を繰り返して使い続けられるのを防ぐためです。本人がこの状態になったら、メールを別の端末で読んでコードを入力すると、すぐ元に戻ります。入力しなくても、1 時間ほど接続しなければ元に戻ります。
- コードを待つ時間は、「設定」の「コード入力を待つ時間」で変えられます (初期値は 10 分)。短くするほど、入力前に使われる時間も短くなります。2 分にする例: `sudo monban_vpn_ctl set settings pending_timeout_min=2 code_ttl_min=2`
- インターネットへの通信は、社内の回線から出ます。3 回までは、パスワードを知られただけでも使われるおそれがあります。避けたい場合は「確認コードを入力する前の通信」を「何も通さない」にします。メールは別の端末で読みます。
- Web 通信を記録する設定 (プロキシ) のときは、記録できない通信を作らないため、どちらの設定でも何も通しません。

### 6.2 メール

送信サーバー、ポート、暗号化、ユーザー、パスワード、差出人のメールアドレスを入力して保存します。続けて、同じ画面の「テスト送信」でメールが届くことを確認します。

「警告の通知先」を入れておくと、認証失敗によるロックや設定の変更が管理者へ届きます。

### 6.3 設定

「VPN の名前」は、認証ページ、メール、端末の接続名に使われます。利用者に配る前に決めてください。

同じ画面の「共通フレーズ (事前共有キー)」で、自動生成されたフレーズを確認できます。フレーズは全員で共通です。変更はできますが、ユーザーごとに変えることは、この方式ではできません。

### 6.4 アクセス制限 (必要な場合)

接続元の IP アドレスで、2 つを別々に制限できます。

- **VPN の接続元**: 空欄なら、どこからでも接続できます。拒否は許可より優先します。
- **管理画面の接続元**: 空欄なら、初期設定で決めたネットワークから開けます。
- **VPN で接続したまま開ける利用者**: 初期値は `*` で、VPN に接続した全員が `https://10.99.0.1:8443/` を開けます (`10.99.0.1` は「アドレス」のゲートウェイ IP です)。確認コードを使う人は、入力した後に開けます。管理者としてのログインは、社内からと同じように必要です。

  **管理しない人が多いときや、保守会社に VPN を使わせるときは、管理する人だけに絞ることを勧めます。** VPN のユーザー名を指定します。空欄にすると、VPN からは誰も開けません。

  ```bash
  sudo monban_vpn_ctl set access admin_vpn=taro      # taro だけ
  sudo monban_vpn_ctl set access admin_vpn=          # 誰も開けない
  ```

### ブラウザーを使わずに設定する

ブラウザーを開けない環境では、サーバーのコンソールや SSH から、管理画面と同じ設定をコマンドで行えます。最少の手順は次の 2 つです。

```bash
sudo monban_vpn_ctl set network server_address=vpn.example.jp dns1=192.168.10.1
sudo monban_vpn_ctl user-add taro taro@example.jp --mfa off
```

`server_address` は利用者の端末が接続する先で、ルーターのグローバル IP か、それを指すホスト名です。サーバー自身の社内の IP ではありません。**RTX などのルーターの内側に置く場合は、`public_ip=203.0.113.1` のように、ルーターのグローバル IP も一緒に指定します。** 指定しないと、Windows は標準の設定のままでは接続できません。

2 つ目のコマンドは、本人に渡すサーバーアドレス、共通フレーズ、ユーザー名、パスワードをまとめて表示します。これを端末に設定すれば、VPN を使えます。

`--mfa off` を付けた利用者は、メールの確認コードなしで、パスワードだけで通信できます。確認コードを使うには、先にメールを設定し、`--mfa off` を付けずに追加します。

```bash
sudo monban_vpn_ctl set settings smtp_host=mail.example.jp smtp_port=587 smtp_user=vpn smtp_from=vpn@example.jp smtp_password
sudo monban_vpn_ctl mail-test admin@example.jp
sudo monban_vpn_ctl user-set taro --mfa on      # 作成済みの利用者を切り替える
```

`smtp_password` は値を付けずに書きます。続けて入力を求められます。

| コマンド | できること |
|---|---|
| `user-list`、`user-add`、`user-set`、`user-password`、`user-unlock`、`user-delete` | 利用者の一覧、追加、変更、パスワード変更、ロック解除、削除 |
| `session-list`、`session-drop` | 接続中の端末の一覧と切断 |
| `psk-show`、`psk-set` | 共通フレーズの表示と変更 |
| `show`、`set` | 設定の表示と変更。`network` (アドレス)、`settings` (メール、ログ、時間)、`access` (接続元の制限)、`proxy` (Web 通信の記録) |
| `client-file` | Windows に渡す設定パッケージ (ZIP) と、macOS 用のファイルを作る |
| `history`、`log` | 接続履歴と監査ログ |

- **説明**: `monban_vpn_ctl help` で一覧、`monban_vpn_ctl help user-add` のように書くとそのコマンドの説明と例を表示します。`monban_vpn_ctl help set` では、設定項目の意味を確かめられます。全てを続けて読むには `monban_vpn_ctl man` です。
- 一覧は `--json` を付けると、スクリプトで扱える形になります。
- パスワードは引数では指定できません。サーバーのほかの利用者から見えるためです。自分で決めるときは `--password` を付けて入力するか、標準入力から渡します。
- root なら管理者パスワードは求められません。操作は、`root` が行ったものとして監査ログに残ります。

## 7. 利用者の追加

「ユーザー」画面の「ユーザーを追加」で登録します。追加、変更、削除のときは、あなたの管理者パスワードも入力します。

![ユーザー画面](images/user.png)

- 作成すると、本人に渡すサーバーアドレス、共通フレーズ、ユーザー名、パスワードがまとめて表示されます。
- ユーザー名は 64 文字までの英小文字、数字、`.` `_` `-` `@` です。メールアドレスをそのまま使えます。
- パスワードを空欄にすると、強いパスワードが自動で作られます。表示されるのは 1 回だけです。共通フレーズは「設定」か `sudo monban_vpn_ctl psk-show` で、いつでも確認できます。
- 「接続時にメールの確認コードを求める」は、初期状態でオンです。外すと、パスワードだけで通信できるようになります。あとからいつでも切り替えられます。
- **同じユーザー名とパスワードで、複数の端末を同時に接続できます。** 「同時に使える端末の数」の初期値は 5 台で、1〜10 台から選べます。上限を超えると、新しい接続が認証を終えた時点で、一番古い接続が切れます。確認コードは端末ごとに必要です。
- 「固定 IP」を決めたユーザーが複数の端末を使う場合、最初の 1 台がその IP を使い、残りは自動で割り当てます。
- **「固定 IP」で「同時に使える端末の数」が 1 台の利用者は、前の接続が片付くまで (最大 1〜2 分) つなぎ直せません。** パスワードだけを知る人に、本人の接続を横取りさせないためです。ログには「接続を拒否」と理由が残ります。
- 「本人への通知メール」で、作成と同時に接続情報をメールで送るかどうかを選べます。

| 本人への通知メール | 送る内容 |
|---|---|
| 通知しない (初期値) | 何も送りません。管理者が自分で伝えます |
| 接続先とユーザー名を送る | サーバーアドレス、ユーザー名、接続の手順 |
| パスワードも含めて送る | 上記とパスワード |

共通フレーズは、どの場合もメールに書きません。別の方法で伝えてください。確認コードも同じメールアドレスに届くので、パスワードまで送ると、メールを読める人は VPN に入るための情報の大半を得ます。「接続先とユーザー名を送る」を勧めます。

利用者には、次のものを安全な方法で渡します。共通フレーズとパスワードは、別々の手段で伝えてください。

1. サーバーアドレス
2. 共通フレーズ
3. ユーザー名とパスワード
4. 「端末の設定」画面から保存した、Windows 用の設定パッケージ (`vpn-windows-setup.zip`) か macOS 用のファイル。Windows の利用者は、展開して `setup.cmd` をダブルクリックするだけで済みます
5. 接続の手引き ([connect.md](connect.md))

## 8. RTX からの切り替え

すでに RTX の L2TP/IPsec を使っている場合の手順です。利用者の端末は触りません。

今の共通フレーズとユーザーは、RTX の `show config` で確認できます。共通フレーズは `ipsec ike pre-shared-key`、ユーザー名とパスワードは `pp auth username` の行です。暗号化して保存する設定なら読めないので、控えを使います。取り出した設定はパスワードを含むため、作業後に消すか、厳重に保管してください。

### 事前の準備 (サーバー管理者)

1. 「アドレス」の「サーバーアドレス」に、利用者が今使っている接続先をそのまま入れます。
2. 「アドレス」の「ルーターのグローバル IP」に、RTX のグローバル IP を入れます。
3. 「設定」の「共通フレーズ」で、今の共通フレーズを入力し、「既存の VPN と同じフレーズを引き継ぐ」にチェックを付けて「フレーズを変更」を押します。
4. 「ユーザー」で、全員を**今と同じユーザー名とパスワード**で登録します。12 文字より短いパスワードは、「既存の VPN と同じパスワードを引き継ぐ」にチェックを付けると登録できます。
5. 切り替えを知らせない場合は、全員の「接続時にメールの確認コードを求める」を外しておきます。

### 切り替え (ネットワーク管理者)

変更するのは **RTX の設定だけ**です。RTX が自分で受けていた VPN を止め、同じ通信を MonbanVPN サーバーへ転送します。

> コマンドは [Yamaha のコマンドリファレンス](http://www.rtpro.yamaha.co.jp/RT/manual/rt-common/) と公式の設定例に沿っていますが、**実機では確認していません**。お使いの機種とファームウェアの資料で確かめてから入力してください。

**始める前の注意**

- **社内の LAN から作業します。** RTX の VPN を通して作業すると、途中で自分の接続が切れます。
- 接続中の VPN 利用者は切れます。利用の少ない時間に行います。
- 確認が終わるまで `save` を実行しません。保存していなければ、RTX の再起動で元の設定に戻ります。
- **拠点間 VPN を同じ RTX で使っている場合は、この手順を実行しないでください。** 拠点間の IPsec も UDP 500 と ESP を使うため、接続が切れます。MonbanVPN に別のグローバル IP を割り当てるなど、先に受け口を分ける必要があります。

#### 例で使う値

自分の環境の値に読み替えてください。今の値は、次の手順 1 の `show config` で分かります。

| 項目 | 例 | 今の設定での見つけ方 |
|---|---|---|
| RTX の LAN 側 IP | `192.168.10.1` | `ip lan1 address` の行 |
| MonbanVPN サーバーの IP | `192.168.10.5` | サーバーに固定で割り当てた IP |
| インターネット側 | `pp 1` (PPPoE) | `pp select 1` の下に `pppoe use` がある。PPPoE でなければ `lan2` など |
| NAT ディスクリプター番号 | `1` | `ip pp nat descriptor 1` か `ip lan2 nat descriptor 1` の行 |
| 静的 IP マスカレードの番号 | `1`〜`3` | `nat descriptor masquerade static 1 <番号> …` の行 |
| リモート接続用のトンネル | `1`〜`20` | `pp select anonymous` の下の `pp bind tunnel1-tunnel20` |
| フィルター番号 | `200080`〜`200083` | `ip pp secure filter in …` に並ぶ番号のうち、`esp` と `udp * 500` などを通しているもの |

MonbanVPN サーバーのデフォルトゲートウェイは、RTX の LAN 側 IP にしておきます。

#### 手順 1. 今の設定を控える

管理者モードに入り、表示された内容を全てファイルに保存します。

```
administrator
show config
```

RTX で L2TP/IPsec を使っている場合、次のような行があります。**切り替えで変わるのは、おもにこの部分です。**

```
pp select anonymous
 pp bind tunnel1-tunnel20
 pp enable anonymous
nat descriptor masquerade static 1 1 192.168.10.1 esp
nat descriptor masquerade static 1 2 192.168.10.1 udp 500
nat descriptor masquerade static 1 3 192.168.10.1 udp 4500
ip filter 200080 pass * 192.168.10.1 esp * *
ip filter 200081 pass * 192.168.10.1 udp * 500
ip filter 200082 pass * 192.168.10.1 udp * 1701
ip filter 200083 pass * 192.168.10.1 udp * 4500
l2tp service on
```

`tunnel select` の設定のうち、`pp bind` の範囲に**入っていない** IPsec のトンネルがあれば、拠点間 VPN の可能性があります。上の注意のとおり、ここで中止してください。

#### 手順 2. RTX 自身の L2TP/IPsec を止める

```
pp disable anonymous
tunnel disable 1-20
l2tp service off
ipsec sa delete all
ipsec use off
```

| コマンド | 働き |
|---|---|
| `pp disable anonymous` | リモート接続の受け付けを止める。PPTP も同じ設定で受けていれば、それも止まる |
| `tunnel disable 1-20` | リモート接続用のトンネルを止める。範囲は `pp bind` に合わせる |
| `l2tp service off` | UDP 1701 を閉じ、L2TP の接続を全て切る |
| `ipsec sa delete all` | 残っている暗号化の鍵を消す |
| `ipsec use off` | RTX の IPsec 機能そのものを止める |

設定は消さずに止めるだけなので、すぐに戻せます。

#### 手順 3. 転送先を MonbanVPN サーバーに変える

RTX 自身を指していた 3 行を消し、サーバーの IP で入れ直します。

```
no nat descriptor masquerade static 1 1
no nat descriptor masquerade static 1 2
no nat descriptor masquerade static 1 3
nat descriptor masquerade static 1 1 192.168.10.5 esp
nat descriptor masquerade static 1 2 192.168.10.5 udp 500
nat descriptor masquerade static 1 3 192.168.10.5 udp 4500
```

- 書式は `nat descriptor masquerade static <NAT ディスクリプター番号> <番号> <転送先の IP> <プロトコル> [<ポート>]` です。ESP にはポートがないので、何も付けません。
- `<番号>` は、ほかの用途で使っているものと重ならないようにします。**Web サーバーの公開など、VPN と関係のない行は消さないでください。**
- **UDP 1701 と TCP 8443 は転送しません。** 1701 は暗号化された通信の中で運ばれます。8443 は管理画面なので、インターネットに公開しません。

#### 手順 4. インターネット側のフィルターで通す

`ip pp secure filter in` (PPPoE でなければ `ip lan2 secure filter in` など) の行がなければ、この手順は不要です。

**すでに VPN 用のフィルターがある場合**は、同じ番号のまま、宛先だけをサーバーの IP に変えます。`secure filter in` の並びは変えずに済みます。入力後に `show config` で、同じ番号の行の宛先が変わったことを確かめてください。

```
ip filter 200080 pass * 192.168.10.5 esp * *
ip filter 200081 pass * 192.168.10.5 udp * 500
ip filter 200083 pass * 192.168.10.5 udp * 4500
```

宛先はグローバル IP ではなく、**転送先であるサーバーの社内 IP** です。公式の設定例も、この形で書かれています。UDP 1701 用の `200082` は、もう使わないのでそのままでかまいません。

**VPN 用のフィルターがない場合**は、上の 3 行を空いている番号で作り、今の並びに加えます。`secure filter in` は、**入力した内容で並び全体が置き換わります**。`show config` の行を写し、番号を足して入力してください。先に一致したものが使われるので、拒否のフィルターより前に置きます。

```
pp select 1
ip pp secure filter in 200003 200020 200080 200081 200083 200030 200032
pp select none
```

(`200003 200020 200030 200032` は、元からあった番号の例です。)

`ip pp secure filter out` で社内から外への通信も絞っている場合は、サーバーから出る ESP、UDP 500、UDP 4500 が通ることも確かめます。

#### 手順 5. 確認して保存する

RTX で、設定とその働きを確かめます。

```
show config
show nat descriptor address 1
show status l2tp
show ipsec sa
```

- `show config` で、3 つの転送先と、VPN 用フィルターの宛先が `192.168.10.5` になっていること。
- `show status l2tp` と `show ipsec sa` に、RTX 自身の接続が残っていないこと。

次に、**社外の回線** (スマートフォンのテザリングなど) から接続し、管理画面の「接続状況」に表示されることを確かめます。問題がなければ、RTX で保存します。

```
save
```

#### つながらないとき

サーバーで次を実行したまま、社外から接続してみます (`tcpdump` がなければ `sudo dnf install tcpdump` か `sudo apt install tcpdump`)。

```bash
sudo tcpdump -ni any 'udp port 500 or udp port 4500 or ip proto 50'
```

| 結果 | 確認すること |
|---|---|
| 何も表示されない | RTX から届いていません。手順 3 の転送先と NAT ディスクリプター番号、手順 4 のフィルター。RTX の `show log` に拒否の記録がないか |
| 端末からの通信だけ表示される | サーバーが返事をしていません。「[うまく動かないとき](#12-うまく動かないとき)」 |
| 両方向とも表示されるが、つながらない | サーバーのデフォルトゲートウェイが RTX か。「ルーターのグローバル IP」と共通フレーズが正しいか |
| 切り替え前に接続していた端末だけ、つながらない | RTX に古い変換が残っている可能性があります。`clear nat descriptor dynamic 1` で消せますが、社内のほかの通信も一瞬途切れることがあります |

#### 元に戻す

**`save` の前なら**、`restart` で RTX を再起動すると元の設定に戻ります (再起動中はインターネットも切れます)。

**`save` のあと、または再起動したくないとき**は、逆の操作をします。

```
no nat descriptor masquerade static 1 1
no nat descriptor masquerade static 1 2
no nat descriptor masquerade static 1 3
nat descriptor masquerade static 1 1 192.168.10.1 esp
nat descriptor masquerade static 1 2 192.168.10.1 udp 500
nat descriptor masquerade static 1 3 192.168.10.1 udp 4500
ip filter 200080 pass * 192.168.10.1 esp * *
ip filter 200081 pass * 192.168.10.1 udp * 500
ip filter 200083 pass * 192.168.10.1 udp * 4500
ipsec use on
l2tp service on
tunnel enable 1-20
pp enable anonymous
```

控えた設定と見比べ、同じになったことを確かめてから `save` します。利用者の端末は、どちらの場合も触りません。

#### RTX で VPN を使っていなかった場合

手順 2 は不要です。手順 3 は `no` の 3 行を省き、空いている番号で 3 行を加えます。手順 4 は「VPN 用のフィルターがない場合」に従います。グローバル IP を他の契約者と共有する回線 (v6プラスなどの MAP-E、DS-Lite) では、UDP 500 と 4500 を受けられないため使えません。

#### 参考にした公式資料

- [L2TP/IPsec](http://www.rtpro.yamaha.co.jp/RT/docs/l2tp_ipsec/) (RTX 自身が VPN を受ける設定例)
- [IPsec パススルー](https://network.yamaha.com/setting/router_firewall/vpn/connect/ipsec_pass_through-rtx_gui) (社内の機器へ IPsec を転送する設定例)
- [静的 IP マスカレード](http://www.rtpro.yamaha.co.jp/RT/manual/rt-common/nat/nat_descriptor_masquerade_static.html)、[IP フィルター](http://www.rtpro.yamaha.co.jp/RT/manual/rt-common/ip/ip_filter.html)、[フィルターの適用](http://www.rtpro.yamaha.co.jp/RT/manual/rt-common/ip/ip_interface_secure_filter.html)

### 切り替えたあと

1. 「[動作確認](#9-動作確認)」を行います。接続中だった利用者は一度切れるので、つなぎ直してもらいます。
2. 「ユーザー」で、準備のできた人から「接続時にメールの確認コードを求める」をオンにします。次の接続から、確認コードが必要になります。
3. 落ち着いたら、共通フレーズと短いパスワードを、長いものへ変えることを勧めます。

戻す手順は「[元に戻す](#元に戻す)」にあります。

## 9. 動作確認

1. 社外の回線 (スマートフォンのテザリングなど) から、[connect.md](connect.md) の手順で接続します。
2. 確認コードを入力し、社内のサーバーが開けることを確かめます。
3. 管理画面の「接続状況」に利用者が表示されることを確かめます。
4. 「通信記録」に宛先の IP アドレスとプロトコルが、「通信量」に利用者ごとの量が残ることを確かめます。

![通信記録画面](images/traffic.png)

「接続状況」では今の速度を、「通信量」では利用者ごと・日ごとの合計を確認できます。

![接続状況画面](images/status.png)

![通信量画面](images/usage.png)

サーバーと同じ LAN の中からグローバル IP アドレスへ接続する試験は、ルーターによっては失敗します。必ず社外の回線で試してください。

## 10. 必要に応じて行う設定

### Web 通信の記録 (プロキシ)

オンとオフを選べる機能で、**初期状態はオフ**です。「Web 記録」画面の「プロキシの設定」にある「モード」で切り替えます。

| モード | 記録するもの | 端末の準備 |
|---|---|---|
| **使わない (オフ、初期値)** | なし。プロキシは起動せず、DHCP と端末の設定ファイルでの自動設定も配りません | 不要 |
| 接続先を記録する | サイト名、日時、通信量 | 不要 |
| HTTPS も復号する | 上記と、開いたページの URL | 証明書の登録が必要。未登録の端末では HTTPS のページが開けません |

利用者には接続時に説明を表示し、同意を取ります。導入する前に、就業規則や利用規程で周知してください。

有効にすると、端末へプロキシの自動設定も渡します。

- **DHCP**: 端末がアドレスの割り当て後に送る問い合わせに、プロキシの自動設定の場所 (オプション 252) を返します。macOS の VPN は、この項目を使いません。
- **端末の設定ファイル**: Windows 用の設定パッケージと macOS 用のファイルに、同じ設定が入ります。

自動設定を受け取らない端末の Web 通信も、必ずプロキシを通ります。

記録には限界があります。プロキシを通るのは TCP 80 番と 443 番だけで、ほかのポートの Web サイトは、通信記録に宛先の IP アドレスとポートだけが残ります。復号しない接続のサイト名は端末の自己申告なので、偽ることができます。実際の宛先は、通信記録の IP アドレスで確かめてください。


### 管理画面の証明書

警告を出さないようにするには、正式な証明書に差し替えます。

```bash
sudo install -m 644 サーバー証明書.pem /etc/monban_vpn/tls/admin.crt
sudo install -m 640 -o root -g monban_vpn_admin 秘密鍵.pem /etc/monban_vpn/tls/admin.key
sudo systemctl restart monban_vpn_admin
```

### 同時接続数

初期設定のアドレス帯では、同時に 241 台まで割り当てられます。1 人が複数の端末を使う場合は、人数ではなく端末の数で数えます。

100 台が一斉に接続する試験を行い、次の結果を得ています。サーバーのサービスは CPU 2 個に制限しました。

| 項目 | 結果 |
|---|---|
| 接続の成否 | 100 台全てが接続。半数は 1 つの NAT の内側から、半数は多要素認証あり |
| 全員がつながるまでの時間 | 最後の 1 台まで 70 秒 |
| 一度に切って全員がつなぎ直したとき | 最後の 1 台まで 72 秒 |
| サービスのメモリー | 合計約 280 MB (OS と Web プロキシは含まない) |
| 通信がないときの CPU | 中核のサービスで 1 コアの約 4% |

この試験は、CPU をソフトウェアで模擬した仮想マシンで行いました。実際のサーバーより大幅に遅い環境なので、接続にかかる時間は短くなる見込みです。一方、**100 人が同時に大きなデータを流したときの速度は測っていません**。速度は、回線と、CPU の AES 命令の有無でほぼ決まります。

- まれに (100 人が接続中で、新しい 1 接続あたり約 0.15%)、2 台の内部番号が重なり、その 2 台の通信が止まります。L2TP を受け持つ xl2tpd の制約です。つなぎ直すと直ります。
- 100 人が毎朝同じ時刻に接続するなら、送信数の制限が緩いメールサーバーを使ってください。制限に達すると、MonbanVPN は間隔をあけて送り直すので、コードの到着が遅れます。
- **HTTPS の復号**を 100 人で使うのは、2 コアのサーバーでは勧めません。4 コア、メモリー 4 GB 以上を用意し、実際の通信で確かめてください。
- 100 人が 1 日 100 万件の宛先へ通信すると、通信記録は 1 日に約 140 MB 増えます。保存期間は「設定」で変えられます (初期値 90 日)。

### 設定ファイル

手で編集するのは `/etc/monban_vpn/config.toml` だけです。インターネット側のインターフェース、管理画面のポート、管理画面を開けるネットワーク、VPN 以外の転送 (`route_others`)、認証ページとして案内するアドレス (`portal_url`) を変えられます。変更後に反映します。

```bash
sudo systemctl restart monban_vpn_core monban_vpn_admin monban_vpn_portal
```

インターフェースかポートを変える場合は、ファイアウォールの設定も必要です。上の再起動の代わりに、`monban_vpn_setup` をもう一度実行します。`--wan` を省略すると、インターフェースは自動検出の結果に戻ります。

```bash
sudo monban_vpn_setup --admin 管理者名 --email 管理者のメールアドレス --wan IF名
```

## 11. 日常の運用

| 場面 | 操作 |
|---|---|
| 退職者が出た | 「ユーザー」でその人を無効にするか削除し、「設定」で共通フレーズを変更します。全員の端末で共通フレーズの入れ直しが必要です |
| 利用者がロックされた | 15 分で自動的に解除されます。急ぐ場合は、ユーザーの画面で「ロックを解除」を押します。過去 30 日に使えていた場所からは、よそでの失敗が原因なら制限されません |
| 確認メールが届かない | 「ログ」で「確認コードの送信失敗」を確認し、「メール」画面でテスト送信をします |
| 管理者がパスワードを忘れた | `sudo monban_vpn_ctl admin-set 管理者名 メールアドレス` |
| メールが使えず、管理画面に入れない | `sudo monban_vpn_ctl admin-code 管理者名` |
| アクセス制限で管理画面が開けない | `sudo monban_vpn_ctl access-reset` (接続元の制限に加え、**「VPN から管理画面を開ける利用者」も初期値の「全員」に戻ります**。絞っていた場合は `set access admin_vpn=...` で設定し直します) |

### バックアップ

設定、利用者、ログ、鍵、共通フレーズを、1 つのファイルに暗号化して保存します。VPN は止まりません。

- **管理画面から**: 「設定」の「バックアップ」で、管理者パスワードと、バックアップ用のパスフレーズ (12 文字以上) を入力します。
- **コマンドで**:

```bash
sudo monban_vpn_ctl backup /root/monban_vpn_$(date +%Y%m%d).backup
```

パスフレーズを忘れると復元できません。ファイルとは別の場所に控えてください。ファイルは、このサーバー以外の場所に置いてください。

通信記録と Web 記録は大きくなるため、含みません。残したい場合は、それぞれの画面から CSV に保存します。

定期的に作るには、パスフレーズを root だけが読めるファイルに置き、標準入力から渡します。

```bash
sudo install -d -m 700 /root/monban_vpn_backup
sudo install -m 600 /dev/null /root/monban_vpn_backup/phrase
sudoedit /root/monban_vpn_backup/phrase       # パスフレーズを 1 行で書く
echo '30 3 * * * root /usr/sbin/monban_vpn_ctl backup /root/monban_vpn_backup/$(date +\%Y\%m\%d).backup < /root/monban_vpn_backup/phrase' | sudo tee /etc/cron.d/monban_vpn_backup
```

古いファイルは自動では消えません。

#### 復元

```bash
sudo monban_vpn_ctl restore /root/monban_vpn_20261227.backup
```

サービスを止めて書き戻し、もう一度起動します。接続中の利用者は切断されます。復元する前の状態は `/var/lib/monban_vpn/before-restore-日時` に残ります。鍵を含むので、不要になったら消してください。

**別のサーバーへ移す場合**は、先に MonbanVPN の導入と `monban_vpn_setup` まで済ませてから、復元します。`config.toml` はインターフェース名がサーバーごとに違うため上書きせず、バックアップのものを `config.toml.backup` として横に置きます。管理者と共通フレーズは、バックアップのときのものに戻ります。RHEL 系と Ubuntu の間でも移せます。

### 更新

```bash
sudo dnf install --setopt=localpkg_gpgcheck=1 ./monban_vpn-latest.el10.noarch.rpm     # Ubuntu: sudo apt install ./monban-vpn-latest_all.deb
```

最新版は[手順 4](#手順-4-monbanvpn-を入れる) と同じリンクからダウンロードします。RHEL 系で、公開鍵をまだ登録していないサーバーでは、先に手順 4 のとおり登録します。設定、利用者、ログは引き継がれます。先に[変更履歴](../CHANGELOG.md)を読み、バックアップを取ってください。今の版は、管理画面の一番下に表示されます。

更新では、接続中の利用者を切らないよう、L2TP と strongSwan を再起動しません。変更履歴に再起動が必要と書いてある版では、都合のよいときに `sudo systemctl restart strongswan monban_vpn_l2tp` を実行するか、サーバーを再起動してください。

0.5.0 以前 (`secure_gate`、`vpngate_secure`、`vpngate`) からも、同じ手順で更新できます。前のパッケージは自動で入れ替わり、設定やデータは新しい名前の場所へ移ります。このときは、接続中の利用者が切れます。

### 端末ごとの記録

接続履歴、通信記録、Web 記録、通信量には、端末名も残ります。どの画面でも端末名で絞り込め、CSV にも入ります。「ユーザー」›「ログを見る」には、その人が使った端末の一覧が出ます。

![使った端末の一覧](images/devices.png)

- 端末名は、接続時に端末が知らせるコンピューター名です。知らせない端末は、「Windows (192.168.0.5)」のように OS の種類と端末側の IP アドレスで見分けます。
- 確認コードのメールには、英数字、ハイフン、下線だけの端末名を載せます。ほかの文字を含む名前は「不明」と書きます。偽の案内に使われるのを防ぐためです。
- 端末名は利用者が自由に変えられます。端末を見分ける目安であり、**本人や会社の端末であることの証明にはなりません**。
- 同じ名前の端末が 2 台あると、記録は 1 台分にまとまります。端末名が重ならないようにしてください。接続履歴では、接続ごとに分かれています。

### 削除

```bash
sudo dnf remove monban_vpn
```

遮断ルール、IP 転送の設定、firewalld の `monban_vpn` ゾーンは一緒に消えます。IP 転送は、次に再起動したときに元に戻ります。設定、利用者、ログ、鍵は残ります。もう使わない場合は、次のものも片付けてください (Ubuntu はその下)。

```bash
sudo firewall-cmd --permanent --remove-port={500/udp,4500/udp,1701/udp,8443/tcp} --remove-protocol=esp
sudo firewall-cmd --reload
sudo systemctl disable --now strongswan     # ほかで使っていない場合
sudo rm -r /etc/monban_vpn /var/lib/monban_vpn /var/log/monban_vpn /etc/strongswan/swanctl/conf.d/monban_vpn_secrets.conf
```

Ubuntu:

```bash
sudo apt remove monban-vpn
for r in 500/udp 4500/udp 1701/udp 8443/tcp "proto esp from any to any"; do sudo ufw delete allow $r; done
sudo systemctl disable --now strongswan     # ほかで使っていない場合
sudo rm -r /etc/monban_vpn /var/lib/monban_vpn /var/log/monban_vpn /etc/swanctl/conf.d/monban_vpn_secrets.conf
```

1 行目で、遮断ルール、IP 転送の設定、VPN の端末を通す ufw の許可は消えます。`apt purge` でも、監査ログを誤って失わないよう、設定、利用者、ログ、鍵は残します。

最後の行を実行すると、利用者とログは元に戻せません。

## 12. うまく動かないとき

まず、サービスの状態と直近のログを確認します。

```bash
systemctl status strongswan monban_vpn_core monban_vpn_l2tp monban_vpn_portal monban_vpn_admin
sudo journalctl -u 'monban_vpn_*' -u strongswan --since '-10min'
sudo journalctl -k -g monban_vpn_ --since '-10min'      # 遮断した通信
```

| 症状 | 確認すること |
|---|---|
| 「接続状況」に「カーネルモジュールが読み込まれていない」と出る、`monban_vpn_setup` が `l2tp_ppp を読み込めません` で止まる | 表示された `dnf install` か `apt install` のコマンドを実行するか、更新後のカーネルで再起動します |
| 管理画面が開かない | 端末が、許可したネットワークにいるか。VPN の端末からは `https://10.99.0.1:8443/` で開く。[利用者を絞っている](#64-アクセス制限-必要な場合)と開けない。`https://` で始まり、ポート 8443 を付けているか |
| どの端末も接続できず、管理画面の「ログ」にも何も出ない | ルーターが UDP 500 と 4500 を転送しているか。端末の共通フレーズが合っているか。「アクセス制限」で拒否していないか |
| 「ログ」に「パスワード認証 失敗」が出る | ユーザー名とパスワード。無効にしたユーザーでないか |
| 「ログ」に「接続を拒否」が出る | 詳細欄の理由。割り当てられるアドレスがない、DHCP サーバーが応答しない、など |
| Windows だけ接続できない | ルーターの内側に置いているなら、「アドレス」の「ルーターのグローバル IP」を入れたか |
| 接続できるが、社内のサーバーに届かない | 確認コードを入力したか。「アドレス」画面の DNS サーバーと、許可・拒否の宛先 |
| 1 人か 2 人だけ、接続直後に通信できない | つなぎ直してもらいます ([同時接続数](#同時接続数)の、番号の重なりの可能性があります) |
| 通信が途中で止まる、遅い | 「アドレス」画面の MTU を 1280 に下げます |
