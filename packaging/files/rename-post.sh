# 引っ越しの続き。新しいファイルを置いた後に動く
if [ -e /etc/vpngate_secure/.renamed ]; then
    systemd-sysusers /usr/lib/sysusers.d/vpngate_secure.conf
    [ ! -e /etc/vpngate_secure/tls/admin.key ] || chown root:vpngate_secure_admin /etc/vpngate_secure/tls/admin.key
    chown root:vpngate_secure_proxy /etc/vpngate_secure/proxy
    [ ! -e /etc/vpngate_secure/proxy/ca.pem ] || chown -h root:vpngate_secure_proxy /etc/vpngate_secure/proxy/ca.pem
    if firewall-cmd -q --state 2>/dev/null && firewall-cmd --permanent --get-zones | grep -qw vpngate; then
        firewall-cmd -q --permanent --delete-zone=vpngate
        firewall-cmd -q --permanent --new-zone=vpngate_secure
        firewall-cmd -q --permanent --zone=vpngate_secure --set-target=ACCEPT
        firewall-cmd -q --permanent --zone=vpngate_secure --add-interface=ppp+
        firewall-cmd -q --reload
    fi
    if [ -d /run/systemd/system ] && [ -s /etc/vpngate_secure/.renamed ]; then
        U=$(cat /etc/vpngate_secure/.renamed)
        systemctl daemon-reload
        systemctl enable -q $U
        systemctl restart strongswan || :
        systemctl start $U || echo "起動できないサービスがあります: systemctl status $U" >&2
    fi
    rm -f /etc/vpngate_secure/.renamed
    echo "名前が変わりました: vpngate-ctl は vpngate_secure_ctl に、vpngate-setup は vpngate_secure_setup に、/etc/vpngate は /etc/vpngate_secure に"
fi
