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
S=$D/usr/share/vpngate_secure
install -d "$S/python"
cp -r vpngate_secure "$S/python/"
find "$S" -name __pycache__ -prune -exec rm -r {} +
cd packaging/files
install -d -m755 "$D/etc/vpngate_secure/tls"
install -d -m700 "$D/etc/vpngate_secure/radius"
install -d -m750 "$D/etc/vpngate_secure/proxy"
install -pm644 config.toml "$D/etc/vpngate_secure/config.toml"
install -pm600 radiusclient.conf "$D/etc/vpngate_secure/radius/radiusclient.conf"
install -pm600 radius-dictionary "$D/etc/vpngate_secure/radius/dictionary"
install -m600 /dev/null "$D/etc/vpngate_secure/radius/port-id-map"
install -Dpm600 strongswan-vpngate_secure.conf "$D$SWAN/conf.d/vpngate_secure.conf"
install -Dpm644 charon-vpngate_secure.conf "$D$SWAND/vpngate_secure.conf"
for f in ip-up ip-down core; do install -Dpm755 $f "$D/usr/libexec/vpngate_secure/$f"; done
for f in vpngate_secure_ctl vpngate_secure_setup; do install -Dpm755 $f "$D/usr/sbin/$f"; done
for f in gunicorn-admin.py gunicorn-portal.py; do install -Dpm644 $f "$S/$f"; done
install -Dpm644 vpngate_secure.sysusers "$D/usr/lib/sysusers.d/vpngate_secure.conf"
install -Dpm644 vpngate_secure.logrotate "$D/etc/logrotate.d/vpngate_secure"
install -d "$D/usr/lib/systemd/system"
for u in core l2tp portal admin proxy; do
    sed -e "s,@SWANCTL@,$SWAN,g; s,@SQUID_LIB@,$SQLIB,g" vpngate_secure_$u.service \
        > "$D/usr/lib/systemd/system/vpngate_secure_$u.service"
    chmod 644 "$D/usr/lib/systemd/system/vpngate_secure_$u.service"
done
