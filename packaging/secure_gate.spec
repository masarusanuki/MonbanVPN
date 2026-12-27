Name:           secure_gate
Version:        0.5.0
Release:        1%{?dist}
Summary:        L2TP/IPsec remote access VPN with e-mail MFA and a web console
License:        MIT
URL:            https://github.com/masarusanuki/secure_gate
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
Obsoletes:      vpngate_secure < 0.5.0
Obsoletes:      vpngate < 0.2.0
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
getent passwd secure_gate_proxy >/dev/null || systemd-sysusers --inline 'u secure_gate_proxy - "secure_gate web proxy" - -'

%post
# 手で変えた設定が残っていても、認証サーバーの新しいポートに合わせる
sed -i 's/127\.0\.0\.1:1812$/127.0.0.1:572/; s/127\.0\.0\.1:1813$/127.0.0.1:573/' %{_sysconfdir}/secure_gate/radius/radiusclient.conf
[ ! -e %{_sysconfdir}/secure_gate/proxy/ca.pem ] || chown -h root:secure_gate_proxy %{_sysconfdir}/secure_gate/proxy/ca.pem    # 0.3.0 までは squid
%systemd_post secure_gate_core.service secure_gate_l2tp.service secure_gate_portal.service secure_gate_admin.service
# %%systemd_post は、名前の変わったサービスを新規とみなして無効にする。必ずその後に有効にする
@RENAME_POST@
[ $1 -gt 1 ] || [ -n "$RENAMED" ] || echo "続けて secure_gate_setup --admin 名前 --email アドレス を実行してください"

%preun
%systemd_preun secure_gate_proxy.service secure_gate_l2tp.service secure_gate_admin.service secure_gate_portal.service secure_gate_core.service

%postun
%systemd_postun_with_restart secure_gate_core.service secure_gate_portal.service secure_gate_admin.service secure_gate_proxy.service
# 遮断ルールは、L2TP が確実に止まる完全削除のときだけ消す
[ $1 -gt 0 ] || nft delete table inet secure_gate 2>/dev/null || :
# 転送を許したまま、全て通す ppp+ のゾーンを残さない
if [ $1 -eq 0 ]; then
    rm -f %{_sysconfdir}/sysctl.d/90-secure_gate.conf
    if firewall-cmd -q --state 2>/dev/null && firewall-cmd -q --permanent --delete-zone=secure_gate 2>/dev/null; then
        firewall-cmd -q --reload || :
    fi
fi
# 実行時に Python が作ったキャッシュを残さない
[ $1 -gt 0 ] || rm -rf %{_datadir}/secure_gate

%files
%license LICENSE
%doc README.md README_ja.md README_en.md CHANGELOG.md docs
%dir %{_sysconfdir}/secure_gate
%dir %{_sysconfdir}/secure_gate/tls
%dir %attr(750,root,secure_gate_proxy) %{_sysconfdir}/secure_gate/proxy
%dir %attr(700,root,root) %{_sysconfdir}/secure_gate/radius
%config(noreplace) %{_sysconfdir}/secure_gate/config.toml
%config(noreplace) %{_sysconfdir}/secure_gate/radius/*
%config(noreplace) %{_sysconfdir}/strongswan/swanctl/conf.d/secure_gate.conf
%config(noreplace) %{_sysconfdir}/strongswan/strongswan.d/secure_gate.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/secure_gate
%{_libexecdir}/secure_gate
%{_sbindir}/secure_gate_ctl
%{_sbindir}/secure_gate_setup
%{_datadir}/secure_gate
%{_sysusersdir}/secure_gate.conf
%{_unitdir}/secure_gate_*.service

%changelog
* Sun Dec 27 2026 secure_gate developers <noreply@github.com> - 0.5.0-1
- 名前を vpngate_secure から secure_gate に変更。ライセンスを MIT に / Renamed from vpngate_secure to secure_gate; MIT license

* Sun Dec 27 2026 secure_gate developers <noreply@github.com> - 0.4.0-1
- コマンド、サービス、設定の場所の名前を vpngate_secure に揃えた / Commands, services and paths are now all named vpngate_secure

* Sun Dec 27 2026 secure_gate developers <noreply@github.com> - 0.3.1-1
- セキュリティの修正。詳しくは CHANGELOG.md / Security fixes. See CHANGELOG.md

* Sun Dec 27 2026 secure_gate developers <noreply@github.com> - 0.3.0-1
- Ubuntu 用の deb と、設置の手順を共通にした / Share the file layout with the new Ubuntu package

* Sun Dec 27 2026 secure_gate developers <noreply@github.com> - 0.2.0-1
- パッケージ名を vpngate_secure に変更。複数端末の同時接続、端末ごとの記録、バックアップに対応。セキュリティの修正
- 詳しくは CHANGELOG.md / Renamed; several devices per account; per-device records; backups; security fixes

* Sat Dec 26 2026 secure_gate developers <noreply@github.com> - 0.1.0-1
- 最初のリリース
