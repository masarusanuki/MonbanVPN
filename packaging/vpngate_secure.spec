Name:           vpngate_secure
Version:        0.2.0
Release:        1%{?dist}
Summary:        L2TP/IPsec remote access VPN with e-mail MFA and a web console
License:        Proprietary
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
Conflicts:      vpngate
%{?systemd_requires}

%description
Windows / macOS の標準 VPN 機能 (事前共有キーを使う L2TP/IPsec) で接続できる
リモートアクセス VPN。ユーザーごとのメール多要素認証、IP アドレスの自動割り当て、
改ざん検知つき監査ログを Web 画面で管理する。

%prep
%autosetup

%build

%install
# Python のバージョンが違うディストリビューションでも同じ RPM を使えるよう、共通の場所に置く
install -d %{buildroot}%{_datadir}/vpngate/python
cp -r vpngate %{buildroot}%{_datadir}/vpngate/python/
cd packaging/files
install -Dpm644 config.toml %{buildroot}%{_sysconfdir}/vpngate/config.toml
install -d -m755 %{buildroot}%{_sysconfdir}/vpngate/tls
install -d -m700 %{buildroot}%{_sysconfdir}/vpngate/radius
install -pm600 radiusclient.conf %{buildroot}%{_sysconfdir}/vpngate/radius/radiusclient.conf
install -pm600 radius-dictionary %{buildroot}%{_sysconfdir}/vpngate/radius/dictionary
install -m600 /dev/null %{buildroot}%{_sysconfdir}/vpngate/radius/port-id-map
install -Dpm600 strongswan-vpngate.conf %{buildroot}%{_sysconfdir}/strongswan/swanctl/conf.d/vpngate.conf
install -Dpm644 charon-vpngate.conf %{buildroot}%{_sysconfdir}/strongswan/strongswan.d/vpngate.conf
install -Dpm755 ip-up %{buildroot}%{_libexecdir}/vpngate/ip-up
install -Dpm755 ip-down %{buildroot}%{_libexecdir}/vpngate/ip-down
install -Dpm755 core %{buildroot}%{_libexecdir}/vpngate/core
install -Dpm755 vpngate-ctl %{buildroot}%{_sbindir}/vpngate-ctl
install -Dpm755 vpngate-setup %{buildroot}%{_sbindir}/vpngate-setup
install -Dpm644 gunicorn-admin.py %{buildroot}%{_datadir}/vpngate/gunicorn-admin.py
install -Dpm644 vpngate.sysusers %{buildroot}%{_sysusersdir}/vpngate.conf
install -Dpm644 vpngate.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/vpngate
install -d -m750 %{buildroot}%{_sysconfdir}/vpngate/proxy
for u in core l2tp portal admin proxy; do
  install -Dpm644 vpngate-$u.service %{buildroot}%{_unitdir}/vpngate-$u.service
done

%post
%systemd_post vpngate-core.service vpngate-l2tp.service vpngate-portal.service vpngate-admin.service
[ $1 -gt 1 ] || echo "続けて vpngate-setup --admin 名前 --email アドレス を実行してください"

%preun
%systemd_preun vpngate-proxy.service vpngate-l2tp.service vpngate-admin.service vpngate-portal.service vpngate-core.service

%postun
%systemd_postun_with_restart vpngate-core.service vpngate-portal.service vpngate-admin.service
# 遮断ルールは、L2TP が確実に止まる完全削除のときだけ消す
[ $1 -gt 0 ] || nft delete table inet vpngate 2>/dev/null || :
# 転送を許したまま、全て通す ppp+ のゾーンを残さない
if [ $1 -eq 0 ]; then
    rm -f %{_sysconfdir}/sysctl.d/90-vpngate.conf
    if firewall-cmd -q --state 2>/dev/null && firewall-cmd -q --permanent --delete-zone=vpngate 2>/dev/null; then
        firewall-cmd -q --reload || :
    fi
fi
# 実行時に Python が作ったキャッシュを残さない
[ $1 -gt 0 ] || rm -rf %{_datadir}/vpngate

%files
%doc README.md README_ja.md README_en.md CHANGELOG.md docs
%dir %{_sysconfdir}/vpngate
%dir %{_sysconfdir}/vpngate/tls
%dir %attr(750,root,squid) %{_sysconfdir}/vpngate/proxy
%dir %attr(700,root,root) %{_sysconfdir}/vpngate/radius
%config(noreplace) %{_sysconfdir}/vpngate/config.toml
%config(noreplace) %{_sysconfdir}/vpngate/radius/*
%config(noreplace) %{_sysconfdir}/strongswan/swanctl/conf.d/vpngate.conf
%config(noreplace) %{_sysconfdir}/strongswan/strongswan.d/vpngate.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/vpngate
%{_libexecdir}/vpngate
%{_sbindir}/vpngate-ctl
%{_sbindir}/vpngate-setup
%{_datadir}/vpngate
%{_sysusersdir}/vpngate.conf
%{_unitdir}/vpngate-*.service

%changelog
* Sun Dec 27 2026 vpngate developers <noreply@github.com> - 0.2.0-1
- パッケージ名を vpngate_secure に変更。複数端末の同時接続、端末ごとの記録、バックアップに対応。セキュリティの修正
- 詳しくは CHANGELOG.md / Renamed; several devices per account; per-device records; backups; security fixes

* Sat Dec 26 2026 vpngate developers <noreply@github.com> - 0.1.0-1
- 最初のリリース
