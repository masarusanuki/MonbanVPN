#!/bin/bash
# RPM 導入 → vpngate-setup。引数: RPM のパス
set -e; cd /root/e2e
bash net.sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=192.168.50.10 -addext subjectAltName=IP:192.168.50.10,DNS:web.example,DNS:bank.go.jp,DNS:bad.example -keyout smtp.key -out smtp.crt 2>/dev/null
echo "nameserver 192.168.50.10" > /etc/resolv.conf
cp smtp.crt /etc/pki/ca-trust/source/anchors/; update-ca-trust
systemd-run -q --unit lanhost -p NetworkNamespacePath=/run/netns/lan python3 /root/e2e/lanhost.py /root/e2e/smtp.crt /root/e2e/smtp.key
systemctl is-active -q firewalld
rpm -U "$1"
echo 'Admin-Battery-77' | vpngate-setup --admin boss --email boss@example.jp --wan wan0 --admin-networks 192.168.50.0/24
systemctl --failed --no-legend
systemctl is-active strongswan vpngate-core vpngate-l2tp vpngate-portal vpngate-admin firewalld | xargs
