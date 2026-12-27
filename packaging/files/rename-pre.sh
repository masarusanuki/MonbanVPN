# 前の名前から monban_vpn へ引っ越す。新しいファイルを置く前に動く。RPM と deb で共通
# 0.3.1 までは vpngate と vpngate-○○、0.4.0 は vpngate_secure と vpngate_secure_○○、0.5.0 は secure_gate と secure_gate_○○
O=""
if [ ! -e /etc/monban_vpn ]; then
    if [ -d /etc/secure_gate ]; then O=secure_gate P=secure_gate_
    elif [ -d /etc/vpngate_secure ]; then O=vpngate_secure P=vpngate_secure_
    elif [ -d /etc/vpngate ]; then O=vpngate P=vpngate-; fi
fi
if [ -n "$O" ]; then
    for d in /etc/$O /var/lib/$O /var/log/$O /var/lib/vpngate-proxy; do
        if grep -q " $d " /proc/self/mountinfo; then
            echo "$d は別のディスクなので、自動では引っ越せません。マウント先を monban_vpn の付いた名前に変えてから更新してください" >&2
            [ ! -e /etc/debian_version ] || echo "それまで元の版を使うには: systemctl enable --now ${P}core ${P}l2tp ${P}portal ${P}admin" >&2
            exit 1
        fi
    done
    echo "$O の設定とデータを MonbanVPN の名前へ移します。接続中の利用者は切断されます"
    set -e
    [ -e /etc/$O/.renamed ] || : > /etc/$O/.renamed      # 途中で失敗しても、やり直せば続きから進む
    if [ -d /run/systemd/system ]; then
        for u in core l2tp portal admin; do
            # deb では、ここより先に前のパッケージがサービスを無効にしている。初期設定が済んでいれば、使っていたとみなす
            if systemctl -q is-enabled $P$u 2>/dev/null || { [ -e /etc/debian_version ] && [ -e /etc/$O/master.key ]; }; then
                echo monban_vpn_$u >> /etc/$O/.renamed
            fi
        done
        for u in proxy l2tp admin portal core; do systemctl disable -q --now $P$u 2>/dev/null || :; done
        systemctl reset-failed "$P*" 2>/dev/null || :
    fi
    # L2TP が止まった後に消す。残すと、古い遮断ルールが新しい接続まで止める
    nft delete table inet $O 2>/dev/null || :
    ip -4 -o addr show dev lo label lo:vpngate 2>/dev/null | while read -r _ _ _ a _; do ip addr del "$a" dev lo; done || :
    for u in ${P}admin ${P}portal ${P}proxy vpngate_secure_proxy; do
        n=monban_vpn_${u##*[-_]}
        getent passwd $u >/dev/null || continue
        if getent passwd $n >/dev/null; then
            userdel $u || :         # 新しい名前のユーザーがすでにある。持ち主は後で付け直す
        else
            usermod -l $n -c "MonbanVPN ${n##*_}" $u && groupmod -n $n $u || :
        fi
    done
    # パッケージが置いていた設定は新しいものに替わる。手で変えていた場合に見比べられるよう、1 か所に残す
    mkdir -p -m 700 /etc/$O/old
    for f in /etc/$O/radius/radiusclient.conf /etc/$O/radius/dictionary /etc/$O/radius/port-id-map \
             /etc/logrotate.d/$O /etc/swanctl/conf.d/$O.conf /etc/strongswan/swanctl/conf.d/$O.conf; do
        [ ! -e $f ] || mv --backup=numbered $f /etc/$O/old/
    done
    for f in /etc/strongswan.d/$O.conf /etc/strongswan/strongswan.d/$O.conf; do
        [ ! -e $f ] || mv --backup=numbered $f /etc/$O/old/charon-$O.conf
    done
    for d in /etc/swanctl/conf.d /etc/strongswan/swanctl/conf.d; do
        [ -e $d/${P}secrets.conf ] || continue
        sed -i "s/^# $O が/# monban_vpn が/;s/^  ike-$O {/  ike-monban_vpn {/" $d/${P}secrets.conf
        mv $d/${P}secrets.conf $d/monban_vpn_secrets.conf
    done
    [ ! -e /etc/sysctl.d/90-$O.conf ] || mv /etc/sysctl.d/90-$O.conf /etc/sysctl.d/90-monban_vpn.conf
    for f in /etc/$O/config.toml /etc/$O/config.toml.rpmsave; do
        [ ! -e $f ] || sed -i -e "/^#/{s/$P/monban_vpn_/g;s/$O の/monban_vpn の/}" \
            -e "/^[^#]/{s,\(/etc\|/var/lib\|/var/log\|/run\)/$O\([\"/]\),\1/monban_vpn\2,g;s,/${P}secrets\.conf,/monban_vpn_secrets.conf,}" $f
    done
    # 手引きのとおりに作った定期バックアップ
    if [ -f /etc/cron.d/${P}backup ]; then
        sed -i "s,\(/usr/sbin/\)*${P}ctl,/usr/sbin/monban_vpn_ctl," /etc/cron.d/${P}backup
        mv /etc/cron.d/${P}backup /etc/cron.d/monban_vpn_backup
    fi
    rm -rf /var/lib/vpngate-proxy      # 作り直せる証明書だけが入っている
    [ ! -e /var/log/$O ] || mv /var/log/$O /var/log/monban_vpn
    # DB は、書き込み途中の記録 (-wal) と必ず一緒に改名する
    for s in "" -wal -shm; do
        [ ! -e /var/lib/$O/$O.db$s ] || mv /var/lib/$O/$O.db$s /var/lib/$O/monban_vpn.db$s
    done
    [ ! -e /var/lib/$O ] || mv /var/lib/$O /var/lib/monban_vpn
    find /usr/share/$O -name __pycache__ -prune -exec rm -r {} + 2>/dev/null || :
    rm -rf /run/$O /run/${P}proxy
    mv /etc/$O /etc/monban_vpn
fi
