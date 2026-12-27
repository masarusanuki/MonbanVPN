Name:           monban_vpn
Version:        1.0.0
Release:        1%{?dist}
Summary:        L2TP/IPsec remote access VPN with e-mail MFA and a web console
License:        MIT
URL:            https://github.com/masarusanuki/MonbanVPN
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
BuildRequires:  systemd-rpm-macros
Requires:       python3 >= 3.11
Requires:       python3-flask python3-gunicorn python3-argon2-cffi python3-cryptography
Requires:       strongswan xl2tpd ppp nftables iproute openssl logrotate kmod squid
Requires:       (kernel-modules-extra if kernel-core)
# カーネルの更新のたびに、同じ版の kernel-modules-extra も入るようにする。古いカーネルの分が
# リポジトリから消えていると満たせないので、必須にはしない
Recommends:     (kernel-modules-extra-matched if kernel-core)
# 前の名前。設定とデータは %%pre で引っ越し、前のパッケージは入れ替わりに消える
Obsoletes:      secure_gate < 0.6.0
Obsoletes:      vpngate_secure < 0.5.0
Obsoletes:      vpngate < 0.2.0
Requires(pre):  systemd shadow-utils
Requires(post): policycoreutils
Requires(postun): policycoreutils
%{?systemd_requires}

%description
Windows / macOS の標準 VPN 機能 (事前共有キーを使う L2TP/IPsec) で接続できる
リモートアクセス VPN。ユーザーごとのメール多要素認証、IP アドレスの自動割り当て、
改ざん検知つき監査ログを Web 画面で管理する。

%prep
%autosetup

%build

%install
bash packaging/install.sh %{buildroot} rhel

%pre
@RENAME_PRE@
# ファイルを置く前にユーザーが要る。sysusers.d のファイルが読まれるのは、置いた後になる
getent passwd monban_vpn_proxy >/dev/null || systemd-sysusers --inline 'u monban_vpn_proxy - "MonbanVPN web proxy" - -'

%post
# core の囲い。再起動より先に入れて、ファイルのラベルを付け直す
. %{_sysconfdir}/selinux/config 2>/dev/null || :
if [ "$SELINUXTYPE" = targeted ]; then
    if semodule -n -X 200 -s targeted -i %{_datadir}/selinux/packages/monban_vpn.cil; then
        if selinuxenabled; then
            load_policy
            restorecon -RF %{_libexecdir}/monban_vpn %{_sysconfdir}/monban_vpn %{_sharedstatedir}/monban_vpn %{_localstatedir}/log/monban_vpn /run/monban_vpn /run/monban_vpn_ops.sock 2>/dev/null || :
        fi
    else
        echo "SELinux の方針を入れられませんでした。MonbanVPN は専用の囲いなしで動きます" >&2
    fi
fi
# 手で変えた設定が残っていても、認証サーバーの新しいポートに合わせる
sed -i 's/127\.0\.0\.1:1812$/127.0.0.1:572/; s/127\.0\.0\.1:1813$/127.0.0.1:573/' %{_sysconfdir}/monban_vpn/radius/radiusclient.conf
[ ! -e %{_sysconfdir}/monban_vpn/proxy/ca.pem ] || chown -h root:monban_vpn_proxy %{_sysconfdir}/monban_vpn/proxy/ca.pem    # 0.3.0 までは squid
%systemd_post monban_vpn_core.service monban_vpn_l2tp.service monban_vpn_portal.service monban_vpn_admin.service
# %%systemd_post は、名前の変わったサービスを新規とみなして無効にする。必ずその後に有効にする
@RENAME_POST@
[ $1 -gt 1 ] || [ -n "$RENAMED" ] || echo "続けて monban_vpn_setup --admin 名前 --email アドレス を実行してください"

%preun
%systemd_preun monban_vpn_proxy.service monban_vpn_l2tp.service monban_vpn_admin.service monban_vpn_portal.service monban_vpn_core.service monban_vpn_ops.socket

%postun
%systemd_postun_with_restart monban_vpn_core.service monban_vpn_portal.service monban_vpn_admin.service monban_vpn_proxy.service
# 遮断ルールは、L2TP が確実に止まる完全削除のときだけ消す
[ $1 -gt 0 ] || nft delete table inet monban_vpn 2>/dev/null || :
# 転送を許したまま、全て通す ppp+ のゾーンを残さない
if [ $1 -eq 0 ]; then
    rm -f %{_sysconfdir}/sysctl.d/90-monban_vpn.conf
    if firewall-cmd -q --state 2>/dev/null && firewall-cmd -q --permanent --delete-zone=monban_vpn 2>/dev/null; then
        firewall-cmd -q --reload || :
    fi
fi
# 残したデータのラベルを、標準のものへ戻す
if [ $1 -eq 0 ] && semodule -l 2>/dev/null | grep -qx monban_vpn; then
    semodule -n -X 200 -s targeted -r monban_vpn || :
    if selinuxenabled; then
        load_policy
        restorecon -RF %{_sysconfdir}/monban_vpn %{_sharedstatedir}/monban_vpn %{_localstatedir}/log/monban_vpn /run/monban_vpn /run/monban_vpn_ops.sock 2>/dev/null || :
    fi
fi
# 実行時に Python が作ったキャッシュを残さない
[ $1 -gt 0 ] || rm -rf %{_datadir}/monban_vpn

%files
%license LICENSE
%doc README.md README_ja.md README_en.md CHANGELOG.md docs
%dir %{_sysconfdir}/monban_vpn
%dir %{_sysconfdir}/monban_vpn/tls
%dir %attr(750,root,monban_vpn_proxy) %{_sysconfdir}/monban_vpn/proxy
%dir %attr(700,root,root) %{_sysconfdir}/monban_vpn/radius
%config(noreplace) %{_sysconfdir}/monban_vpn/config.toml
%config(noreplace) %{_sysconfdir}/monban_vpn/radius/*
%config(noreplace) %{_sysconfdir}/strongswan/swanctl/conf.d/monban_vpn.conf
%config(noreplace) %{_sysconfdir}/strongswan/strongswan.d/monban_vpn.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/monban_vpn
%{_libexecdir}/monban_vpn
%{_sbindir}/monban_vpn_ctl
%{_sbindir}/monban_vpn_setup
%{_mandir}/man8/monban_vpn_ctl.8*
%{_datadir}/monban_vpn
%{_sysusersdir}/monban_vpn.conf
%{_unitdir}/monban_vpn_*.service
%{_unitdir}/monban_vpn_ops.socket
%{_datadir}/selinux/packages/monban_vpn.cil

%changelog
* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 1.0.0-1
- 最初の正式版。Windows 用の設定パッケージ、RPM の署名、点検で見つかった問題の修正
- First stable release: Windows setup package, signed RPM, fixes found in a review

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.9.2-1
- コードを入力しない接続を繰り返す利用者には、入力前のインターネットも止める / Block the internet before the code too for users who keep connecting without entering it

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.9.1-1
- 確認コードの入力前に Windows が切断する問題を修正。入力前もインターネットだけは使えるようにした / Fix Windows disconnecting before the code is entered; allow only the internet until then

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.9.0-1
- VPN で接続した端末から管理画面を開けるようにした。初期値は全員 / The console can be opened over the VPN, by everyone by default

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.8.0-1
- root で動く部分を SELinux の専用の方針で制限 / Confine the parts that run as root with a dedicated SELinux policy

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.7.0-1
- コマンドだけで利用者の追加と設定ができるようにし、利用者の作成時に共通フレーズも表示 / Manage users and settings from the command line, and show the shared phrase when a user is created

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.6.0-1
- 名前を secure_gate から MonbanVPN (monban_vpn) に変更 / Renamed from secure_gate to MonbanVPN (monban_vpn)

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.5.0-1
- 名前を vpngate_secure から secure_gate に変更。ライセンスを MIT に / Renamed from vpngate_secure to secure_gate; MIT license

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.4.0-1
- コマンド、サービス、設定の場所の名前を vpngate_secure に揃えた / Commands, services and paths are now all named vpngate_secure

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.3.1-1
- セキュリティの修正。詳しくは CHANGELOG.md / Security fixes. See CHANGELOG.md

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.3.0-1
- Ubuntu 用の deb と、設置の手順を共通にした / Share the file layout with the new Ubuntu package

* Sun Dec 27 2026 MonbanVPN developers <noreply@github.com> - 0.2.0-1
- パッケージ名を vpngate_secure に変更。複数端末の同時接続、端末ごとの記録、バックアップに対応。セキュリティの修正
- 詳しくは CHANGELOG.md / Renamed; several devices per account; per-device records; backups; security fixes

* Sat Dec 26 2026 MonbanVPN developers <noreply@github.com> - 0.1.0-1
- 最初のリリース
