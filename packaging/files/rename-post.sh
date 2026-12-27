# 引っ越しの続き。新しいファイルを置いた後に動く
if [ -e /etc/monban_vpn/.renamed ]; then
    systemd-sysusers /usr/lib/sysusers.d/monban_vpn.conf
    [ ! -e /etc/monban_vpn/tls/admin.key ] || chown root:monban_vpn_admin /etc/monban_vpn/tls/admin.key
    chown root:monban_vpn_proxy /etc/monban_vpn/proxy
    [ ! -e /etc/monban_vpn/proxy/ca.pem ] || chown -h root:monban_vpn_proxy /etc/monban_vpn/proxy/ca.pem
    for z in vpngate vpngate_secure secure_gate; do
        firewall-cmd -q --state 2>/dev/null && firewall-cmd --permanent --get-zones | grep -qw $z || continue
        firewall-cmd -q --permanent --delete-zone=$z
        firewall-cmd --permanent --get-zones | grep -qw monban_vpn || firewall-cmd -q --permanent --new-zone=monban_vpn
        firewall-cmd -q --permanent --zone=monban_vpn --set-target=ACCEPT
        firewall-cmd -q --permanent --zone=monban_vpn --add-interface=ppp+
        firewall-cmd -q --reload
    done
    # 前の deb の削除は、IP 転送の設定と、VPN 側を通す ufw の許可も消す。初期設定が済んでいたら戻す。
    # 4500/udp の許可は削除では消えないので、初期設定が ufw を設定したことの目印になる
    if [ -s /etc/monban_vpn/.renamed ]; then
        [ -e /etc/sysctl.d/90-monban_vpn.conf ] || /usr/libexec/monban_vpn/kernel-settings || echo "IP 転送などを設定できませんでした: /usr/libexec/monban_vpn/kernel-settings" >&2
        if command -v ufw >/dev/null && ufw show added 2>/dev/null | grep -q '4500/udp'; then
            ufw allow in on ppp+ >/dev/null
            ufw route allow in on ppp+ >/dev/null
        fi
    fi
    if [ -d /run/systemd/system ] && [ -s /etc/monban_vpn/.renamed ]; then
        U=$(cat /etc/monban_vpn/.renamed)
        systemctl daemon-reload
        systemctl enable -q $U
        systemctl restart strongswan || :
        systemctl start $U || echo "起動できないサービスがあります: systemctl status $U" >&2
    fi
    rm -f /etc/monban_vpn/.renamed
    RENAMED=yes
    echo "名前が MonbanVPN に変わりました。コマンドは monban_vpn_ctl と monban_vpn_setup、サービスは monban_vpn_○○、設定は /etc/monban_vpn です"
fi
