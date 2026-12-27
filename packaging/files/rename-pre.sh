# 0.3.1 までの名前 (vpngate) から vpngate_secure へ引っ越す。新しいファイルを置く前に動く。RPM と deb で共通
if [ -d /etc/vpngate ] && [ ! -e /etc/vpngate_secure ]; then
    for d in /etc/vpngate /var/lib/vpngate /var/log/vpngate /var/lib/vpngate-proxy; do
        if grep -q " $d " /proc/self/mountinfo; then
            echo "$d は別のディスクなので、自動では引っ越せません。マウント先を vpngate_secure の付いた名前に変えてから更新してください" >&2
            exit 1
        fi
    done
    echo "vpngate の設定とデータを vpngate_secure の名前へ移します。接続中の利用者は切断されます"
    set -e
    [ -e /etc/vpngate/.renamed ] || : > /etc/vpngate/.renamed      # 途中で失敗しても、やり直せば続きから進む
    if [ -d /run/systemd/system ]; then
        for u in core l2tp portal admin; do
            ! systemctl -q is-enabled vpngate-$u 2>/dev/null || echo vpngate_secure_$u >> /etc/vpngate/.renamed
        done
        systemctl disable -q --now vpngate-proxy vpngate-l2tp vpngate-admin vpngate-portal vpngate-core 2>/dev/null || :
        systemctl reset-failed "vpngate-*" 2>/dev/null || :
    fi
    # L2TP が止まった後に消す。残すと、古い遮断ルールが新しい接続まで止める
    nft delete table inet vpngate 2>/dev/null || :
    ip -4 -o addr show dev lo label lo:vpngate 2>/dev/null | while read -r _ _ _ a _; do ip addr del "$a" dev lo; done || :
    for u in admin portal; do
        if getent passwd vpngate-$u >/dev/null && ! getent passwd vpngate_secure_$u >/dev/null; then
            usermod -l vpngate_secure_$u -c "vpngate_secure $u" vpngate-$u && groupmod -n vpngate_secure_$u vpngate-$u || :
        elif getent passwd vpngate-$u >/dev/null; then
            userdel vpngate-$u || :         # 新しい名前のユーザーがすでにある。持ち主は後で付け直す
        fi
    done
    # パッケージが置いていた設定は新しいものに替わる。手で変えていた場合に見比べられるよう、1 か所に残す
    mkdir -p -m 700 /etc/vpngate/old
    for f in /etc/vpngate/radius/radiusclient.conf /etc/vpngate/radius/dictionary /etc/vpngate/radius/port-id-map \
             /etc/logrotate.d/vpngate /etc/swanctl/conf.d/vpngate.conf /etc/strongswan/swanctl/conf.d/vpngate.conf; do
        [ ! -e $f ] || mv $f /etc/vpngate/old/
    done
    for f in /etc/strongswan.d/vpngate.conf /etc/strongswan/strongswan.d/vpngate.conf; do
        [ ! -e $f ] || mv $f /etc/vpngate/old/charon-vpngate.conf
    done
    for d in /etc/swanctl/conf.d /etc/strongswan/swanctl/conf.d; do
        [ -e $d/vpngate-secrets.conf ] || continue
        sed -i 's/^# vpngate が/# vpngate_secure が/;s/^  ike-vpngate {/  ike-vpngate_secure {/' $d/vpngate-secrets.conf
        mv $d/vpngate-secrets.conf $d/vpngate_secure_secrets.conf
    done
    [ ! -e /etc/sysctl.d/90-vpngate.conf ] || mv /etc/sysctl.d/90-vpngate.conf /etc/sysctl.d/90-vpngate_secure.conf
    for f in /etc/vpngate/config.toml /etc/vpngate/config.toml.rpmsave; do
        [ ! -e $f ] || sed -i -e '/^#/{s/vpngate-/vpngate_secure_/g;s/vpngate の/vpngate_secure の/}' \
            -e '/^[^#]/{s,\(/etc\|/var/lib\|/var/log\|/run\)/vpngate\(["/]\),\1/vpngate_secure\2,g;s,/vpngate-secrets\.conf,/vpngate_secure_secrets.conf,}' $f
    done
    # 手引きのとおりに作った定期バックアップ
    if [ -f /etc/cron.d/vpngate-backup ]; then
        sed -i 's,\(/usr/sbin/\)*vpngate-ctl,/usr/sbin/vpngate_secure_ctl,' /etc/cron.d/vpngate-backup
        mv /etc/cron.d/vpngate-backup /etc/cron.d/vpngate_secure_backup
    fi
    rm -rf /var/lib/vpngate-proxy      # 作り直せる証明書だけが入っている
    [ ! -e /var/log/vpngate ] || mv /var/log/vpngate /var/log/vpngate_secure
    # DB は、書き込み途中の記録 (-wal) と必ず一緒に改名する
    for s in "" -wal -shm; do
        [ ! -e /var/lib/vpngate/vpngate.db$s ] || mv /var/lib/vpngate/vpngate.db$s /var/lib/vpngate/vpngate_secure.db$s
    done
    [ ! -e /var/lib/vpngate ] || mv /var/lib/vpngate /var/lib/vpngate_secure
    find /usr/share/vpngate -name __pycache__ -prune -exec rm -r {} + 2>/dev/null || :
    rm -rf /run/vpngate /run/vpngate-proxy
    mv /etc/vpngate /etc/vpngate_secure
fi
