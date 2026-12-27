#!/bin/bash
# パッケージの導入 → vpngate_secure_setup。引数: RPM か deb のパス
set -e; cd /root/e2e
bash net.sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=192.168.50.10 -addext subjectAltName=IP:192.168.50.10,DNS:web.example,DNS:bank.go.jp,DNS:bad.example -keyout smtp.key -out smtp.crt 2>/dev/null
rm -f /etc/resolv.conf; echo "nameserver 192.168.50.10" > /etc/resolv.conf
if [ -e /etc/debian_version ]; then
    cp smtp.crt /usr/local/share/ca-certificates/; update-ca-certificates >/dev/null 2>&1
    ufw allow from 10.0.2.0/24 >/dev/null; ufw --force enable >/dev/null       # 10.0.2.0/24 は試験の操作用
    FW=ufw
else
    cp smtp.crt /etc/pki/ca-trust/source/anchors/; update-ca-trust
    FW=firewalld
fi
systemd-run -q --unit lanhost -p NetworkNamespacePath=/run/netns/lan python3 /root/e2e/lanhost.py /root/e2e/smtp.crt /root/e2e/smtp.key
systemctl is-active -q $FW
case $1 in *.deb) dpkg -i "$1";; *) rpm -U "$1";; esac
echo 'Admin-Battery-77' | vpngate_secure_setup --admin boss --email boss@example.jp --wan wan0 --admin-networks 192.168.50.0/24
systemctl --failed --no-legend
systemctl is-active strongswan vpngate_secure_core vpngate_secure_l2tp vpngate_secure_portal vpngate_secure_admin $FW | xargs
