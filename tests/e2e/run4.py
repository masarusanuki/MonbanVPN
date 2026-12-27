"""結合テスト 4: DHCP と強制プロキシの組み合わせ、既存ルーター (RTX 役) の内側への設置と移行。"""
import re
import time

from lib import A, ADMIN, PSK, curl, down, finish, login, ok, post, retry, sh, ui, up

login()
base = {"before_code": "internet", "server_address": "203.0.113.1", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1", "range_start": "10.99.0.10",
        "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0", "mtu": "1350", "masquerade": "on",
        "log_connections": "on", "password": ADMIN}
r = post("/users/new", {"name": "old", "email": "old@example.jp", "password": "short1", "enabled": "on", "max_sessions": "2"})
ok("短いパスワードは、そのままでは登録できない", "HTTP=400" in r)
r = post("/users/new", {"name": "old", "email": "old@example.jp", "password": "short1", "enabled": "on", "max_sessions": "2", "legacy": "on"})
ok("既存のパスワードを引き継いで登録", "HTTP=200" in r, r[-300:])
post("/network", base | {"address_mode": "local"})
r = post("/mail", {"smtp_host": "192.168.50.10", "smtp_port": "465", "smtp_security": "tls", "smtp_from": "vpn@example.jp", "password": ADMIN})
r = post("/users/new", {"name": "newbie", "email": "newbie@example.jp", "enabled": "on", "max_sessions": "1", "notify": "password"})
made = re.search(r'class="secret">([^<]+)', r); text = sh("cat /tmp/mail/newbie")
ok("新規ユーザーへ接続情報を通知", made and "接続情報を送りました" in r and made[1] in text and "203.0.113.1" in text and PSK not in text, r[-300:] + text)


def lan(n, url="http://192.168.50.10/", extra="", tries=6):
    out = ""
    for _ in range(tries):
        out = curl(n, url, extra)
        if "LAN-OK" in out:
            break
        time.sleep(1)
    return out


# --- DHCP でアドレスを取るときに、プロキシの設定も受け取る ---
sh("systemctl is-active -q dhcpd || systemd-run -q --unit dhcpd -p NetworkNamespacePath=/run/netns/lan dnsmasq -k --port=0 --conf-file=/dev/null "
   "--interface=eth0 --bind-interfaces --dhcp-range=192.168.50.100,192.168.50.150,2m --dhcp-leasefile=/tmp/leases --user=root; sleep 1")
r = post("/network", base | {"address_mode": "dhcp", "lan_iface": "lan0"}); ok("DHCP に切り替え", "HTTP=303" in r, r[-300:])
P = {"proxy_notice": "この VPN の Web 通信は管理者が記録します。", "proxy_retention_days": "90", "password": ADMIN}
r = post("/web/settings", P | {"proxy_mode": "log"}); ok("プロキシを有効化", "HTTP=303" in r, r[-300:]); time.sleep(5)
ip = up("c3", "old", "short1"); ok("LAN の DHCP から IP を取得", ip.startswith("192.168.50.1"), ip)
open("/tmp/inform.py", "w").write('''
import socket, struct, sys, time
ip = sys.argv[1]; dev = sys.argv[2].encode() + b"\\0"          # charon が 68 番を使っているので raw で送受信する
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 17)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.setsockopt(socket.SOL_SOCKET, 25, dev); s.settimeout(3)
m = struct.pack("!4BI2H", 1, 8, 6, 0, 99, 0, 0) + socket.inet_aton(ip) + bytes(12) + bytes(16) + bytes(192) + b"\\x63\\x82\\x53\\x63" + bytes([53, 1, 8, 55, 2, 6, 252, 255])
m = m.ljust(300, b"\\0"); s.sendto(struct.pack("!4H", 68, 67, 8 + len(m), 0) + m, ("255.255.255.255", 0))
while True:
    d, a = s.recvfrom(2000); d = d[(d[0] & 15) * 4:]
    if struct.unpack("!2H", d[:4]) == (67, 68): break
d = d[8:]; i = d.index(b"\\xfc", 240); print(a[0], d[i + 2:i + 2 + d[i + 1]].decode())
''')
inform = lambda n, a: sh(f"P=$(ip -n {n} -o link | grep -o 'ppp[0-9]*' | head -1); ip netns exec {n} python3 - {a.split('/')[0]} $P < /tmp/inform.py")
for _ in range(3):              # 実際の端末と同じく、応答がなければ送り直す
    out = inform("c3", ip)
    if "wpad" in out:
        break
ok("DHCP の応答にプロキシの自動設定が入る", out.endswith("10.99.0.1 http://10.99.0.1/wpad.dat"), out)
pac = curl("c3", "http://10.99.0.1/wpad.dat"); ok("自動設定ファイルを取得", "PROXY 10.99.0.1:578; DIRECT" in pac, pac)
X = "-x http://10.99.0.1:578 -w ' code=%{http_code}'"
ok("同意前はプロキシを使えない", "code=000" in curl("c3", "http://192.168.50.10/", X), curl("c3", "http://192.168.50.10/", X))
curl("c3", "http://10.99.0.1/verify", "-H 'Origin: http://10.99.0.1' -o /dev/null -d consent=on")
ok("設定した端末はプロキシで通信", "LAN-OK" in lan("c3", "http://web.example/viapac", X), lan("c3", "http://web.example/viapac", X))
ok("HTTPS も通る", "LAN-OK" in curl("c3", "https://web.example/", X + " --cacert /root/e2e/smtp.crt"), curl("c3", "https://web.example/", X + " -v --cacert /root/e2e/smtp.crt"))
ok("設定を無視した端末もプロキシを通る", "LAN-OK 192.168.50.1" in curl("c3", "http://web.example/direct"))
ok("プロキシで許可外のポートへは出られない", "code=403" in curl("c3", "http://192.168.50.10:8000/", X), curl("c3", "http://192.168.50.10:8000/", X))
time.sleep(1); page = ui("/web?user=old"); ok("どちらも Web 記録に残る", "/viapac" in page and "/direct" in page)
page = ui("/traffic?user=old"); ok("プロキシ経由の宛先 IP も通信記録に残る", re.search(r"192\.168\.50\.10<td>TCP<td[^>]*>443", page) and re.search(r"192\.168\.50\.10<td>TCP<td[^>]*>80 ", page), page[-900:])
ok("端末用ファイルに自動設定が入る", "wpad.dat" in ui("/clients/windows") and "ProxyAutoConfigURLString" in ui("/clients/mac-profile"))
r = sh("ip netns exec lan curl -sk -b /tmp/jar -o /tmp/w4.zip -w '%{http_code} %{content_type}' " + A + "/clients/windows-zip; "
       "python3 -c \"import zipfile; z=zipfile.ZipFile('/tmp/w4.zip'); print(sorted(z.namelist())); print(len(z.read('vpn-windows.ps1')))\"")
ok("画面から Windows の設定パッケージを保存できる", "200" in r and "setup.cmd" in r and "はじめにお読みください.txt" in r, r[-300:])
post("/web/settings", P | {"proxy_mode": "off"}); down("c3")

# --- 既存ルーターの内側へ置く: 203.0.113.9 がルーターのグローバル IP、172.16.9.1 がこのサーバー ---
r = post("/settings/psk/rotate", {"psk": "rtx-psk", "password": ADMIN}); ok("短い共通フレーズは、そのままでは使えない", "rtx-psk" not in r)
r = post("/settings/psk/rotate", {"psk": "rtx-psk", "password": ADMIN, "legacy": "on"}); ok("既存の共通フレーズを引き継ぐ", "rtx-psk" in r, r[-300:])
sh("""ip netns add rtx; ip link add vrtx type veth peer name eth0 netns rtx; ip link set vrtx master wan0 up
ip link add srv0 type veth peer name eth1 netns rtx; ip addr add 172.16.9.1/24 dev srv0; ip link set srv0 up
ip -n rtx addr add 203.0.113.9/24 dev eth0; ip -n rtx addr add 172.16.9.254/24 dev eth1; ip -n rtx link set eth0 up; ip -n rtx link set eth1 up
ip netns exec rtx sysctl -qw net.ipv4.ip_forward=1
ip netns exec rtx nft 'table ip n { chain i { type nat hook prerouting priority -100; iifname "eth0" udp dport { 500, 4500 } dnat to 172.16.9.1; iifname "eth0" meta l4proto esp dnat to 172.16.9.1; }; chain p { type nat hook postrouting priority 100; oifname "eth0" masquerade; }; }'
ip addr del 203.0.113.1/24 dev wan0; ip route replace default via 172.16.9.254; ip netns exec c1 ip route replace 203.0.113.9 via 10.0.0.1""")


def connect(n):
    return retry(n, lambda: sh(f"LNS=203.0.113.9 bash /root/e2e/client.sh up {n} old short1 rtx-psk").splitlines()[-1])


def nat_seen(n):
    return "remote host is behind NAT" in sh(f"cat /run/cl-{n}/charon.log")


local = base | {"address_mode": "local", "server_address": "203.0.113.9"}
post("/network", local); time.sleep(3)
ip = connect("c1"); ok("ルーターの内側でも接続", ip.startswith("10.99."), ip)
ok("対策前: 端末からサーバー側の NAT が見える (Windows は標準設定で拒否する状態)", nat_seen("c1")); down("c1")
ok("ルーターのグローバル IP を設定", "HTTP=303" in post("/network", local | {"public_ip": "203.0.113.9"})); time.sleep(4)
ip = connect("c1"); ok("設定後も接続", ip.startswith("10.99."), ip)
ok("対策後: 端末からサーバー側の NAT が見えない", ip.startswith("10.99.") and not nat_seen("c1"), sh("grep -i nat /run/cl-c1/charon.log"))
ok("多要素認証オフなら、そのまま社内へ届く", "LAN-OK" in lan("c1"))
ip = connect("c3"); ok("NAT なしの端末 (ESP) も同時に接続", ip.startswith("10.99.") and "LAN-OK" in lan("c3") and "LAN-OK" in lan("c1"), ip)
sh("systemctl restart monban_vpn_core"); time.sleep(4); ok("core 再起動後も通信継続", "LAN-OK" in lan("c1"))
login(); page = ui("/"); ok("接続元 IP を正しく記録", "203.0.113.2" in page and "203.0.113.3" in page); down("c1", "c3")
post("/users/old", {"email": "old@example.jp", "enabled": "on", "max_sessions": "2", "mfa": "on"})
got = connect("c1"); time.sleep(2); page = curl("c1", "http://10.99.0.1/")
ok("アカウントごとに多要素認証をオンにできる", "確認コード" in page and "LAN-OK" not in lan("c1", tries=1), (got, page[-200:])); down("c1")

# --- 後始末 ---
post("/network", base | {"address_mode": "local"}); sh("monban_vpn_ctl admin-code boss")
ok("設定を消すとグローバル IP も外れる", "203.0.113.9" not in sh("ip -4 addr show dev lo"))
sh("ip addr add 203.0.113.1/24 dev wan0; ip route replace 198.51.100.10 via 203.0.113.2 table 99; ip route replace default via 10.0.2.2; ip link del vrtx; ip link del srv0; ip netns del rtx")
post("/settings/psk/rotate", {"psk": PSK, "password": ADMIN})
finish()
