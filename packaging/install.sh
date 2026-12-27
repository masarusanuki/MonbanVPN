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
S=$D/usr/share/secure_gate
install -d "$S/python"
cp -r secure_gate "$S/python/"
find "$S" -name __pycache__ -prune -exec rm -r {} +
cd packaging/files
install -d -m755 "$D/etc/secure_gate/tls"
install -d -m700 "$D/etc/secure_gate/radius"
install -d -m750 "$D/etc/secure_gate/proxy"
install -pm644 config.toml "$D/etc/secure_gate/config.toml"
install -pm600 radiusclient.conf "$D/etc/secure_gate/radius/radiusclient.conf"
install -pm600 radius-dictionary "$D/etc/secure_gate/radius/dictionary"
install -m600 /dev/null "$D/etc/secure_gate/radius/port-id-map"
install -Dpm600 strongswan-secure_gate.conf "$D$SWAN/conf.d/secure_gate.conf"
install -Dpm644 charon-secure_gate.conf "$D$SWAND/secure_gate.conf"
for f in ip-up ip-down core kernel-settings; do install -Dpm755 $f "$D/usr/libexec/secure_gate/$f"; done
for f in secure_gate_ctl secure_gate_setup; do install -Dpm755 $f "$D/usr/sbin/$f"; done
for f in gunicorn-admin.py gunicorn-portal.py; do install -Dpm644 $f "$S/$f"; done
install -Dpm644 secure_gate.sysusers "$D/usr/lib/sysusers.d/secure_gate.conf"
install -Dpm644 secure_gate.logrotate "$D/etc/logrotate.d/secure_gate"
install -d "$D/usr/lib/systemd/system"
for u in core l2tp portal admin proxy; do
    sed -e "s,@SWANCTL@,$SWAN,g; s,@SQUID_LIB@,$SQLIB,g" secure_gate_$u.service \
        > "$D/usr/lib/systemd/system/secure_gate_$u.service"
    chmod 644 "$D/usr/lib/systemd/system/secure_gate_$u.service"
done
