#!/bin/bash
# パッケージに入れるファイルを並べる。RPM と deb の両方がこれを使う。
# 使い方: install.sh 出力先 rhel|debian
set -euo pipefail
D=$1 OS=$2
cd "$(dirname "$0")/.."
case $OS in
    rhel)   SWAN=/etc/strongswan/swanctl SWAND=/etc/strongswan/strongswan.d SQLIB=/usr/lib64/squid;;
    debian) SWAN=/etc/swanctl SWAND=/etc/strongswan.d SQLIB=/usr/lib/squid;;
    *) echo "OS の種類が不正です: $OS"; exit 1;;
esac

# Python のバージョンが違っても同じパッケージを使えるよう、共通の場所に置く
S=$D/usr/share/monban_vpn
install -d "$S/python"
cp -r monban_vpn "$S/python/"
find "$S" -name __pycache__ -prune -exec rm -r {} +
cd packaging/files
install -d -m755 "$D/etc/monban_vpn/tls"
install -d -m700 "$D/etc/monban_vpn/radius"
install -d -m750 "$D/etc/monban_vpn/proxy"
install -pm644 config.toml "$D/etc/monban_vpn/config.toml"
install -pm600 radiusclient.conf "$D/etc/monban_vpn/radius/radiusclient.conf"
install -pm600 radius-dictionary "$D/etc/monban_vpn/radius/dictionary"
install -m600 /dev/null "$D/etc/monban_vpn/radius/port-id-map"
install -Dpm600 strongswan-monban_vpn.conf "$D$SWAN/conf.d/monban_vpn.conf"
install -Dpm644 charon-monban_vpn.conf "$D$SWAND/monban_vpn.conf"
for f in ip-up ip-down core ops kernel-settings; do install -Dpm755 $f "$D/usr/libexec/monban_vpn/$f"; done
for f in monban_vpn_ctl monban_vpn_setup; do install -Dpm755 $f "$D/usr/sbin/$f"; done
install -Dpm644 monban_vpn_ctl.8 "$D/usr/share/man/man8/monban_vpn_ctl.8"
for f in gunicorn-admin.py gunicorn-portal.py; do install -Dpm644 $f "$S/$f"; done
install -Dpm644 monban_vpn.sysusers "$D/usr/lib/sysusers.d/monban_vpn.conf"
install -Dpm644 monban_vpn.logrotate "$D/etc/logrotate.d/monban_vpn"
install -d "$D/usr/lib/systemd/system"
for u in core l2tp portal admin proxy ops@; do
    sed -e "s,@SWANCTL@,$SWAN,g; s,@SQUID_LIB@,$SQLIB,g" monban_vpn_$u.service \
        > "$D/usr/lib/systemd/system/monban_vpn_$u.service"
    chmod 644 "$D/usr/lib/systemd/system/monban_vpn_$u.service"
done
install -pm644 monban_vpn_ops.socket "$D/usr/lib/systemd/system/"
case $OS in         # core の囲い
    rhel)   install -Dpm644 monban_vpn.cil "$D/usr/share/selinux/packages/monban_vpn.cil";;
    debian) install -Dpm644 apparmor "$D/etc/apparmor.d/monban_vpn";;
esac
