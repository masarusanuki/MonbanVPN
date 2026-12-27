Name:           vpngate_secure
Version:        0.4.0
Release:        1%{?dist}
Summary:        L2TP/IPsec remote access VPN with e-mail MFA and a web console
License:        MIT
URL:            https://github.com/masarusanuki/vpngate_secure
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
# 0.1.0 までの名前。同じ場所にファイルを置き、削除時の処理が新しい版を壊すので、先に手で削除してもらう
Conflicts:      vpngate_secure
Requires(pre):  systemd shadow-utils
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
getent passwd vpngate_secure_proxy >/dev/null || systemd-sysusers --inline 'u vpngate_secure_proxy - "vpngate_secure web proxy" - -'

%post
# 手で変えた設定が残っていても、認証サーバーの新しいポートに合わせる
sed -i 's/127\.0\.0\.1:1812$/127.0.0.1:572/; s/127\.0\.0\.1:1813$/127.0.0.1:573/' %{_sysconfdir}/vpngate_secure/radius/radiusclient.conf
[ ! -e %{_sysconfdir}/vpngate_secure/proxy/ca.pem ] || chown -h root:vpngate_secure_proxy %{_sysconfdir}/vpngate_secure/proxy/ca.pem    # 0.3.0 までは squid
@RENAME_POST@
%systemd_post vpngate_secure_core.service vpngate_secure_l2tp.service vpngate_secure_portal.service vpngate_secure_admin.service
[ $1 -gt 1 ] || echo "続けて vpngate_secure_setup --admin 名前 --email アドレス を実行してください"

%preun
%systemd_preun vpngate_secure_proxy.service vpngate_secure_l2tp.service vpngate_secure_admin.service vpngate_secure_portal.service vpngate_secure_core.service

%postun
%systemd_postun_with_restart vpngate_secure_core.service vpngate_secure_portal.service vpngate_secure_admin.service vpngate_secure_proxy.service
# 遮断ルールは、L2TP が確実に止まる完全削除のときだけ消す
[ $1 -gt 0 ] || nft delete table inet vpngate_secure 2>/dev/null || :
# 転送を許したまま、全て通す ppp+ のゾーンを残さない
if [ $1 -eq 0 ]; then
    rm -f %{_sysconfdir}/sysctl.d/90-vpngate_secure.conf
    if firewall-cmd -q --state 2>/dev/null && firewall-cmd -q --permanent --delete-zone=vpngate_secure 2>/dev/null; then
        firewall-cmd -q --reload || :
    fi
fi
# 実行時に Python が作ったキャッシュを残さない
[ $1 -gt 0 ] || rm -rf %{_datadir}/vpngate_secure

%files
%license LICENSE
%doc README.md README_ja.md README_en.md CHANGELOG.md docs
%dir %{_sysconfdir}/vpngate_secure
%dir %{_sysconfdir}/vpngate_secure/tls
%dir %attr(750,root,vpngate_secure_proxy) %{_sysconfdir}/vpngate_secure/proxy
%dir %attr(700,root,root) %{_sysconfdir}/vpngate_secure/radius
%config(noreplace) %{_sysconfdir}/vpngate_secure/config.toml
%config(noreplace) %{_sysconfdir}/vpngate_secure/radius/*
%config(noreplace) %{_sysconfdir}/strongswan/swanctl/conf.d/vpngate_secure.conf
%config(noreplace) %{_sysconfdir}/strongswan/strongswan.d/vpngate_secure.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/vpngate_secure
%{_libexecdir}/vpngate_secure
%{_sbindir}/vpngate_secure_ctl
%{_sbindir}/vpngate_secure_setup
%{_datadir}/vpngate_secure
%{_sysusersdir}/vpngate_secure.conf
%{_unitdir}/vpngate_secure_*.service

%changelog
* Sun Dec 27 2026 vpngate_secure developers <noreply@github.com> - 0.4.0-1
- コマンド、サービス、設定の場所の名前を vpngate_secure に揃えた / Commands, services and paths are now all named vpngate_secure

* Sun Dec 27 2026 vpngate_secure developers <noreply@github.com> - 0.3.1-1
- セキュリティの修正。詳しくは CHANGELOG.md / Security fixes. See CHANGELOG.md

* Sun Dec 27 2026 vpngate_secure developers <noreply@github.com> - 0.3.0-1
- Ubuntu 用の deb と、設置の手順を共通にした / Share the file layout with the new Ubuntu package

* Sun Dec 27 2026 vpngate_secure developers <noreply@github.com> - 0.2.0-1
- パッケージ名を vpngate_secure に変更。複数端末の同時接続、端末ごとの記録、バックアップに対応。セキュリティの修正
- 詳しくは CHANGELOG.md / Renamed; several devices per account; per-device records; backups; security fixes

* Sat Dec 26 2026 vpngate_secure developers <noreply@github.com> - 0.1.0-1
- 最初のリリース
