# MonbanVPN

[English](README_en.md)

Windows と macOS の**標準機能だけで接続できる**リモートアクセス VPN です (Yamaha RTX の L2TP/IPsec の置き換え用)。
共通フレーズ・ユーザー名・パスワードで接続し、メールで届くコードを入力すると通信できるようになります。設定は Web の管理画面で行います。

RTX の標準機能だけでは手間のかかる多要素認証を、**RTX の下に置いた標準的な Linux サーバー**に受け持たせます。切り替えは RTX の NAT 設定を変えるだけで、利用者の端末の設定は変わりません。多要素認証は、アカウントごとにオンとオフを選べます。

ルーターのファームウェアは、更新するとネットワーク全体が一度止まるため、後回しになりがちです。インターネットから届く VPN の受け口をサーバーへ移すと、**社内のネットワークを止めずに、`dnf` や `apt` で VPN だけを更新できます**。RTX はルーターとして残るので、RTX 自身の更新は引き続き必要です。

![構成図](docs/images/topology.svg)

- 方式: L2TP/IPsec (IKEv1、事前共有キー、MS-CHAPv2)
- 対応 OS: Rocky Linux / AlmaLinux / RHEL などの 10 系 (EPEL が必要) と、Ubuntu Server 24.04 / 26.04 LTS。CPU の種類は問いません。SELinux や AppArmor は有効のまま使え、root で動く部分を専用の方針で制限します。Fedora は xl2tpd が配布されていないため対象外です
- 使っている部品: strongSwan、xl2tpd、pppd、nftables、Squid

使いみちは、社員のリモートアクセスのほか、機器の[保守用の回線](docs/install.md#保守用の回線として使う)も想定しています。

## 手引き

- [導入と設定の手引き](docs/install.md) (管理者向け)
- [設定例](docs/example.md) (ネットワークの図と、IP アドレスを入れたコマンド)
- [VPN の接続方法](docs/connect.md) (利用者向け)
- [安全性の確認](docs/security.md) (想定する攻撃と、それを確かめる試験の一覧)
- [変更履歴](CHANGELOG.md) (日本語・英語)

前の名前は `secure_gate`、`vpngate_secure` です。「門番」から名付けました。筑波大学の「VPN Gate」とは関係ありません。コマンドとサービスの名前は `monban_vpn_` で始まります。

## インストール

RPM は [最新版のダウンロード](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm) で配布しています。**先に入れておくソフトの一覧と、1 つずつの手順は [導入と設定の手引き](docs/install.md#3-インストール) にあります。** 要点だけを示すと、次のとおりです。

Rocky Linux / AlmaLinux:

```bash
sudo dnf upgrade && sudo reboot                 # カーネルと L2TP の部品の版をそろえる
sudo dnf install epel-release                   # strongSwan、xl2tpd などの配布元
curl -fLO https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban_vpn-latest.el10.noarch.rpm
sudo rpm --import https://raw.githubusercontent.com/masarusanuki/MonbanVPN/main/packaging/RPM-GPG-KEY-MonbanVPN   # 署名を確かめるための公開鍵
sudo dnf install --setopt=localpkg_gpgcheck=1 ./monban_vpn-latest.el10.noarch.rpm
sudo monban_vpn_setup --admin 管理者名 --email 管理者のメールアドレス
```

Ubuntu ([最新版の deb](https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb)):

```bash
sudo apt update && sudo apt upgrade && sudo reboot
curl -fLO https://github.com/masarusanuki/MonbanVPN/releases/latest/download/monban-vpn-latest_all.deb
sudo apt install ./monban-vpn-latest_all.deb
sudo monban_vpn_setup --admin 管理者名 --email 管理者のメールアドレス
```

1. 表示された URL (`https://サーバー:8443/`) を開きます。証明書はサーバーが作ったものなので、最初は警告が出ます。
2. メール設定が済むまでは、`sudo monban_vpn_ctl admin-code 管理者名` で出るコードを使ってログインします。
3. 「アドレス」でサーバーアドレスと DNS、「メール」で送信サーバーを設定し、「ユーザー」で利用者を追加します。
   ブラウザーが使えないサーバーでは、同じ設定を [コマンドだけ](docs/install.md#ブラウザーを使わずに設定する)で行えます。
4. 「端末の設定」から、Windows 用の設定パッケージ (展開して `setup.cmd` をダブルクリックするだけ) と macOS 用プロファイルを配布します。共通フレーズは、利用者を追加した画面と「設定」で確認できます。

ルーターの内側に置く場合は、**UDP 500、UDP 4500、ESP (IP プロトコル 50)** をこのサーバーへ転送します。UDP 1701 は転送しないでください。使用するプロトコルの一覧は [手引き](docs/install.md#使用するプロトコル) にあります。

カーネルの L2TP の部品が必要です。RHEL 系では `kernel-modules-extra` を動作中のカーネルと同じ版で入れ、Ubuntu では標準のカーネル (`linux-image-generic`) を使います。`monban_vpn_setup` が確認します。

## 接続の流れ

1. OS の VPN 画面から接続します (共通フレーズ、ユーザー名、パスワード)。
2. この時点では、社内には通信できません。インターネットには通信できるので、確認コードのメールを同じ端末で読めます (何も通さない設定にもできます)。
3. 認証ページが開くので、メールで届いた 8 文字のコードを入力します。
4. 通信できるようになります。メール認証を不要にしたユーザーは 1 だけで済みます。

認証ページは、次の 2 つの方法で自動的に開きます。

- 配布した設定パッケージやスクリプトを使った端末では、接続した時点でブラウザーが開きます。
- 入れていない端末では、社内の `http://` のページを開いたときに認証ページへ移ります。メールに書かれた `http://10.99.0.1/` を開いても同じです。

## 管理画面でできること

| 画面 | 内容 |
|---|---|
| 接続状況 | 接続中の利用者、接続元、今の速度と通信量、強制切断 |
| ユーザー | 本人への通知メール、所属、メール認証の要否、有効・無効、固定 IP、同時に使える端末の数、最終ログイン、ユーザー別・端末別のログ |
| アドレス | IP の割り当て方法 (このサーバーが発行 / LAN の DHCP から取得)、DNS、接続できる宛先、MTU |
| アクセス制限 | VPN 接続と管理画面の接続元を IP アドレスで制限 |
| 接続履歴 | いつ・誰が・どこから・どれだけ通信したか (CSV 出力) |
| 通信量 | 利用者ごと・端末ごと・日ごとの上りと下り (CSV 出力) |
| 通信記録 | VPN 接続後に、誰が・いつ・どの IP アドレスへ・どのプロトコル (ポート) で通信したか (CSV 出力) |
| Web 記録 | プロキシで記録した接続先 (CSV 出力) |
| ログ | 認証と管理操作の監査ログ、改ざんの検査 (CSV 出力) |
| メール | 送信サーバー、差出人、警告の通知先、管理者の追加とアドレス変更、テスト送信 |
| 設定 | VPN の名前、時間制限、syslog 転送、共通フレーズの変更、バックアップ |

### IP アドレスによるアクセス制限

「アクセス制限」画面で、次の 2 つの接続元を制限できます。

- **VPN 接続**: 許可と拒否を指定します。拒否が優先で、共通フレーズの確認より前に遮断します。
- **管理画面**: 許可を指定します。空欄なら `config.toml` の `admin_networks` に従います。
- **VPN で接続したまま管理画面を開ける利用者**: 初期値は `*` で、全員です。ユーザー名を書くとその人だけ、空欄にすると誰も開けません。

自分の今の接続元を含まない管理画面の制限は保存できません。IP アドレスが変わって開けなくなったときは、サーバーで `sudo monban_vpn_ctl access-reset` を実行すると、VPN と管理画面の接続元の制限を解除できます。

VPN 接続の制限には、利用者側のグローバル IP を指定します。IPv6 アドレスは指定できません。

### DHCP から取得する場合

端末は LAN の一員と同じアドレスになり、サーバーが代わりに ARP へ応答します。特定の IP を割り当てたいときは、ユーザー画面に出る MAC アドレスで DHCP サーバー側に予約します。同じサーバー上で動く DHCP サーバーからは取得できません。

### 通信記録

VPN を通って許可された通信を、宛先の IP アドレス、プロトコル、ポートごとに記録します。初期状態で有効です。通信の開始時だけ記録するので、速度には影響しません。保存期間は「設定」で決めます (初期値 90 日)。

本文は記録しません。遮断した通信はここには入らず、サーバーの動作ログに残ります。`monban_vpn_core` が止まっている数秒間に始まった通信は、記録されません。利用者には、認証ページで記録していることを表示します。

### Web プロキシ

オンとオフを選べる機能で、**初期状態はオフ**です。オフの間はプロキシを起動せず、自動設定も配りません。オンにすると、利用者は TCP 80/443 の通信をプロキシなしでは行えません。

- **接続先を記録**: サイト名、日時、通信量を記録します。HTTPS は復号しません。
- **HTTPS も復号**: URL まで記録します。端末に専用の証明書を登録する必要があり、未登録の端末では HTTPS のページが開けなくなります。

有効にすると、端末へプロキシの自動設定を DHCP と端末用ファイルで渡します。自動設定に従わない端末の通信も、必ずプロキシを通ります。

どちらでも、本文、入力内容、パスワード、Cookie、URL の `?` 以降は記録しません。利用者には接続時に説明を表示し、同意を記録してから通信を許可します。管理者が記録を見たことも監査ログに残ります。導入前に、就業規則や利用規程での周知を済ませてください。

## セキュリティ

- 3DES と DH グループ 2 は受け付けません。Aggressive Mode も使いません。
- IPsec を通らない L2TP は遮断します。送信元 IP の詐称と、利用者どうしの通信も遮断します。
- パスワードの失敗は、接続元ごとに 5 回で 15 分間ロックします。コードの失敗も同じ枠で数えます。
- コードは 5 分間・1 回限りで、その接続でしか使えません。
- VPN パスワードは NT ハッシュを AES-256-GCM で暗号化して保存します。鍵は `/etc/monban_vpn/master.key` です。
- 管理画面は、許可したネットワークと、認証を終えた VPN の端末からだけ開け (VPN からは、人を絞るか閉じることもできます)、パスワードとメールのコードが必要です。利用者や設定の変更では、パスワードをもう一度確かめます。
- 特権を持つのは中核プロセスだけです。Web 画面は権限のない別ユーザーで動きます。
- 監査ログは各行が前の行とつながっていて、書き換えや削除を検出できます。root を奪われた場合に備え、syslog 転送の併用を勧めます。

### 方式上の限界

共通フレーズは、ユーザーごとに変えられません。Windows と macOS の標準機能では、サーバーがフレーズを選ぶ時点でユーザー名がまだ届かないためです。個人は、ユーザーごとのパスワードと確認コードで見分けます。

共通フレーズは全員で共有するため、知っている人は偽サーバーを立てられます。その場合、MS-CHAPv2 のパスワードは総当たりで解読され得ます。長いパスワードを使い、退職者が出たら共通フレーズを変更してください。より強い方式は IKEv2 と証明書ですが、共通フレーズでの接続はできなくなります。

root で動く部分 (core、xl2tpd、pppd) は、SELinux か AppArmor の専用の方針で、使うファイルとプログラムだけに制限しています。奪われても、サーバーのほかの部分へは広がりにくくなっていますが、利用者の情報とファイアウォールは core が扱うため、VPN の中身までは守れません。このサーバーは VPN 専用にし、管理者以外のアカウントを作らないことを勧めます。SELinux や AppArmor を無効にすると、この制限はなくなります。

IPv6 は VPN を通りません。端末側に IPv6 があると、その通信は VPN の外へ直接出ます。

## 運用

```bash
sudo monban_vpn_ctl admin-set 名前 アドレス     # 管理者の追加・パスワード再設定
sudo monban_vpn_ctl admin-code 名前             # メール不通時のログインコード
sudo monban_vpn_ctl access-reset                # 接続元の IP 制限を解除
sudo monban_vpn_ctl user-add 名前 アドレス      # 利用者の追加。共通フレーズなど、本人に渡すものを表示
sudo monban_vpn_ctl psk-show                    # 共通フレーズの表示
sudo monban_vpn_ctl --help                      # 全てのコマンド
sudo journalctl -u 'monban_vpn_*' -u strongswan # 動作ログ
sudo journalctl -k -g monban_vpn_               # 遮断した通信
```

### バックアップ

設定、利用者、ログ、鍵を、パスフレーズで暗号化した 1 つのファイルに保存できます。管理画面の「設定」か、次のコマンドで作ります。別のサーバーへの引っ越しにも使えます。

```bash
sudo monban_vpn_ctl backup /root/monban_vpn.backup     # 保存
sudo monban_vpn_ctl restore /root/monban_vpn.backup    # 復元 (接続中の利用者は切断されます)
```

パスフレーズを忘れると復元できません。通信記録と Web 記録は含みません。詳しくは[手引き](docs/install.md#バックアップ)にあります。

## 版の管理

版の番号は `主.副.修正` (セマンティックバージョニング) です。1.0.0 より前は、互換性のない変更か機能の追加で「副」を、不具合の修正だけなら「修正」を上げます。公開した版のパッケージは差し替えません。直すときは、必ず新しい番号で出します。

1. 変更と一緒に、`CHANGELOG.md` へ書きます。1 つの項目の中に、日本語、英語の順で続けます。
2. `packaging/monban_vpn.spec` の `Version` と `%changelog`、`monban_vpn/__init__.py` の `__version__` を新しい番号にします。食い違うと単体テストが失敗します。
3. 単体テストと結合テストを通し、`main` に反映します。
4. `v0.2.0` のようなタグを付け、`packaging/release.sh` でパッケージを作り、`packaging/sign-rpm.sh` で RPM に署名します。GitHub Releases に RPM、deb と変更履歴を載せます。同じものを `monban_vpn-latest.el10.noarch.rpm` と `monban-vpn-latest_all.deb` という名前でも載せます (最新版への固定リンクのため)。

## 開発

```bash
packaging/build-rpm.sh                  # RPM を dist/ に作る (podman があればどこでも可)
packaging/build-deb.sh                  # Ubuntu 用の deb を dist/ に作る (同じ)
python3 -m unittest discover -s tests   # 単体テスト (root と nft、squid があれば設定の検証も行う)
pip install -r tests/requirements-check.txt && mypy && ruff check   # 型検査と静的検査
```

`monban_vpn/` の関数には必ず型を書きます。書き忘れや食い違いがあると CI が失敗します。

`tests/e2e/load.py` は、100 台が一斉に接続する負荷試験です。

`tests/e2e/` は、使い捨ての VM の中で実際に IPsec 接続を行う結合テストです。ネットワークとファイアウォールを書き換えるので、**手元で直に実行しないでください**。次のコマンドが、使い捨ての VM を作って中で動かします (必要なのは podman だけ)。

```bash
packaging/build-rpm.sh && packaging/build-deb.sh    # 試験するパッケージを作る
tests/vm/vm.sh test                                 # 3 つの OS で、結合テストと更新テスト
tests/vm/vm.sh test rocky10                         # OS を選ぶ場合
```

GitHub への変更のたびに、同じものが自動で動きます。どの試験が何を守っているかは [docs/security.md](docs/security.md) に、仕組みは [docs/architecture.md](docs/architecture.md) にあります。

## ライセンス

[MIT ライセンス](LICENSE)です。著作権表示 (© 2026 Masaru Sanuki, University of Tsukuba) を残せば、自由に使い、改変し、配布できます。無保証です。
