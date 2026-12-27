# 引っ越しの続き。新しいファイルを置いた後に動く
if [ -e /etc/secure_gate/.renamed ]; then
    systemd-sysusers /usr/lib/sysusers.d/secure_gate.conf
    [ ! -e /etc/secure_gate/tls/admin.key ] || chown root:secure_gate_admin /etc/secure_gate/tls/admin.key
    chown root:secure_gate_proxy /etc/secure_gate/proxy
    [ ! -e /etc/secure_gate/proxy/ca.pem ] || chown -h root:secure_gate_proxy /etc/secure_gate/proxy/ca.pem
    for z in vpngate vpngate_secure; do
        firewall-cmd -q --state 2>/dev/null && firewall-cmd --permanent --get-zones | grep -qw $z || continue
        firewall-cmd -q --permanent --delete-zone=$z
        firewall-cmd --permanent --get-zones | grep -qw secure_gate || firewall-cmd -q --permanent --new-zone=secure_gate
        firewall-cmd -q --permanent --zone=secure_gate --set-target=ACCEPT
        firewall-cmd -q --permanent --zone=secure_gate --add-interface=ppp+
        firewall-cmd -q --reload
    done
    # 前の deb の削除は、IP 転送の設定と、VPN 側を通す ufw の許可も消す。初期設定が済んでいたら戻す。
    # 4500/udp の許可は削除では消えないので、初期設定が ufw を設定したことの目印になる
    if [ -s /etc/secure_gate/.renamed ]; then
        [ -e /etc/sysctl.d/90-secure_gate.conf ] || /usr/libexec/secure_gate/kernel-settings || echo "IP 転送などを設定できませんでした: /usr/libexec/secure_gate/kernel-settings" >&2
        if command -v ufw >/dev/null && ufw show added 2>/dev/null | grep -q '4500/udp'; then
            ufw allow in on ppp+ >/dev/null
            ufw route allow in on ppp+ >/dev/null
        fi
    fi
    if [ -d /run/systemd/system ] && [ -s /etc/secure_gate/.renamed ]; then
        U=$(cat /etc/secure_gate/.renamed)
        systemctl daemon-reload
        systemctl enable -q $U
        systemctl restart strongswan || :
        systemctl start $U || echo "起動できないサービスがあります: systemctl status $U" >&2
    fi
    rm -f /etc/secure_gate/.renamed
    RENAMED=yes
    echo "名前が変わりました。コマンドは secure_gate_ctl と secure_gate_setup、サービスは secure_gate_○○、設定は /etc/secure_gate です"
fi
