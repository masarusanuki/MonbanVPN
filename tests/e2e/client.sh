#!/bin/bash
# client.sh up|down 名前 ユーザー パスワード PSK [IKE 提案] [ESP 提案]
# Windows/macOS と同じ L2TP/IPsec を strongSwan + xl2tpd + pppd で再現する
S=/etc/strongswan/strongswan.d; [ -d $S ] || S=/etc/strongswan.d
# Ubuntu では、pppd に付属の処理 (サーバーの resolv.conf の書き換えなど) を端末役が動かさないようにし、
# AppArmor がサーバー用の場所しか許さないので、端末役は写しを使う
if [ -e /etc/debian_version ]; then chmod -x /etc/ppp/ip-up.d/0000usepeerdns /etc/ppp/ip-down.d/0000usepeerdns 2>/dev/null; [ -x /root/e2e/swanctl ] || { cp /usr/sbin/swanctl /root/e2e/swanctl.$$ && mv -f /root/e2e/swanctl.$$ /root/e2e/swanctl; }; swanctl() { /root/e2e/swanctl "$@"; }; fi
N=$2; D=/run/cl-$N; E="ip netns exec $N"
down() { [ -d $D ] || return 0; for p in xl2tpd charon; do [ -s $D/$p.pid ] && kill $(cat $D/$p.pid) 2>/dev/null; done
  # 古い ppp が残っていると、次の接続で経路をそちらへ向けてしまう
  for i in $(seq 40); do $E ip -o link | grep -q ppp || break; sleep .3; done; sleep 1; rm -rf $D; }
down; [ "$1" = down ] && exit 0
mkdir -p $D/swanctl
cat > $D/strongswan.conf <<C
charon-systemd { load_modular = yes
 plugins { include $S/charon/*.conf
  vici { socket = unix://$D/vici } }
 filelog { l { path = $D/charon.log
 flush_line = yes
 default = 1 } } }
swanctl { load = pem pkcs1 openssl random }
C
cat > $D/swanctl/swanctl.conf <<C
connections { v { version = 1
 remote_addrs = ${LNS:-203.0.113.1}
 proposals = ${6:-aes256-sha1-ecp384}
 local { auth = psk }
 remote { auth = psk
 id = %any }
 children { l { mode = transport
 local_ts = dynamic[udp/1701]
 remote_ts = dynamic[udp/1701]
 esp_proposals = ${7:-aes256-sha1} } } } }
secrets { ike-1 { secret = "$5" } }
C
STRONGSWAN_CONF=$D/strongswan.conf $E /usr/sbin/charon-systemd >/dev/null 2>&1 & echo $! > $D/charon.pid
for i in $(seq 30); do [ -S $D/vici ] && break; sleep .3; done
export STRONGSWAN_CONF=$D/strongswan.conf SWANCTL_DIR=$D/swanctl
swanctl --load-all --noprompt --uri unix://$D/vici >/dev/null 2>&1
# 一斉接続の試験では、全員の準備ができるまで待つ
if [ -n "$GATE" ]; then touch $D/ready; while [ ! -e "$GATE" ]; do sleep .3; done; fi
swanctl --initiate --child l --timeout ${PATIENCE:-15} --uri unix://$D/vici > $D/init.log 2>&1 || { echo "ipsec-failed: $(grep -oE 'NO_PROPOSAL_CHOSEN|AUTHENTICATION_FAILED|establishing.*failed|timeout.*' $D/init.log | head -1)"; exit 2; }
printf '[global]\nport=1701\naccess control=no\n[lac v]\nlns=%s\npppoptfile=%s\nautodial=yes\nlength bit=yes\nhostname=%s\n' "${LNS:-203.0.113.1}" $D/opt "${HOST:-$N}" > $D/x.conf
printf 'user %s\npassword %s\nnoauth\nnodefaultroute\nusepeerdns\nnoccp\nnoipv6\nrefuse-eap\nmtu 1280\nmru 1280\nipcp-accept-local\nipcp-accept-remote\nlogfile %s\ndebug\nunit %s\n' "$3" "$4" $D/ppp.log 5 > $D/opt
$E /usr/sbin/xl2tpd -D -c $D/x.conf -p $D/xl.pid2 -C $D/ctl > $D/xl.log 2>&1 & echo $! > $D/xl2tpd.pid
for i in $(seq ${POLLS:-60}); do
  IP=$($E ip -4 -o addr show 2>/dev/null | awk '/ppp/{print $4; exit}')
  [ -n "$IP" ] && { P=$($E ip -o link | grep -o 'ppp[0-9]*' | head -1); $E ip route replace default dev $P; echo $IP; exit 0; }
  grep -q 'authentication failed' $D/ppp.log 2>/dev/null && { echo auth-failed; exit 3; }
  sleep .4
done; echo timeout; exit 4
