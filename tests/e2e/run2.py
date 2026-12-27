"""結合テスト 2: DHCP からのアドレス取得と、強制 Web プロキシ。"""
import re
import time

from lib import ADMIN, PW, curl, down, finish, login, mail, ok, post, sh, ui, up, verify

login()
base = {"server_address": "203.0.113.1", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1", "range_start": "10.99.0.10",
        "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0", "before_code": "internet", "denied_networks": "192.168.50.66/32",
        "mtu": "1350", "masquerade": "on", "log_connections": "on", "password": ADMIN}
dh = base | {"address_mode": "dhcp", "lan_iface": "lan0"}
post("/mail", {"smtp_host": "192.168.50.10", "smtp_port": "465", "smtp_security": "tls", "smtp_from": "vpn@example.jp", "password": ADMIN})
for n, extra in (("dave", {"mfa": "on"}), ("erin", {})):
    post("/users/new", {"name": n, "email": n + "@example.jp", "password": PW, "enabled": "on", "max_sessions": "1"} | extra)

ok("DHCP サーバーがなければ保存させない", "HTTP=400" in post("/network", dh))
sh("systemd-run -q --unit dhcpd -p NetworkNamespacePath=/run/netns/lan dnsmasq -k --port=0 --conf-file=/dev/null --interface=eth0 --bind-interfaces "
   "--dhcp-range=192.168.50.100,192.168.50.150,2m --dhcp-leasefile=/tmp/leases --log-dhcp --user=root; sleep 1")
r = post("/network", dh)
ok("DHCP に切り替え", "HTTP=303" in r, re.sub("<[^>]+>", "", r)[-500:])
ip = up("c3", "erin")
ok("LAN の DHCP から IP を取得", ip.startswith("192.168.50.1"), ip + sh("journalctl -u monban_vpn_core -n 5 --no-pager"))
v = ip.split("/")[0]
ok("DHCP サーバー側に貸出記録", v in sh("cat /tmp/leases"))
ok("LAN から見える送信元は端末の IP", any(f"LAN-OK {v}" in curl("c3", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)))
ok("LAN からは勝手に端末へ入れない", sh(f"ip netns exec lan ping -c1 -W1 {v} | grep '1 received'") == "")
time.sleep(72)
ok("貸出期限の更新", int(sh(f"journalctl -u dhcpd --no-pager | grep -c 'DHCPACK.*{v}'")) >= 2 and "LAN-OK" in curl("c3", "http://192.168.50.10/"),
   sh("journalctl -u dhcpd --no-pager | tail"))
down("c3"); time.sleep(4)
ok("切断時に返却", v not in sh("cat /tmp/leases") and "DHCPRELEASE" in sh("journalctl -u dhcpd --no-pager"))

# --- DHCP モードでも、確認コードの前は社内に届かない (端末のアドレスが社内と同じ帯にある、いちばん難しい場合) ---
sh("mkdir -p /root/e2e/inet; echo NET-OK > /root/e2e/inet/index.html; systemctl reset-failed inethost 2>/dev/null; "
   "systemctl is-active -q inethost || systemd-run -q --unit inethost -p NetworkNamespacePath=/run/netns/nat python3 -m http.server 80 -d /root/e2e/inet; sleep 2")
t = time.time(); ip2 = up("c1", "dave")
ok("DHCP モードで接続 (確認コードあり)", ip2.startswith("192.168.50.1"), ip2)
ok("DHCP モード・コード入力前: 社内に届かない", "LAN-OK" not in curl("c1", "http://192.168.50.10/"))
ok("DHCP モード・コード入力前: インターネットには届く", "NET-OK" in curl("c1", "http://198.51.100.10/"), curl("c1", "http://198.51.100.10/"))
code = mail("dave", t)
ok("DHCP モード・コードを入れると社内に届く",
   verify("c1", code) == "303" and any("LAN-OK" in curl("c1", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)), code)
down("c1"); time.sleep(3)

ok("発行モードへ戻す", "HTTP=303" in post("/network", base | {"address_mode": "local"}))

# --- 強制プロキシ: 接続先の記録 ---
P = {"proxy_notice": "この VPN の Web 通信は管理者が記録します。", "proxy_no_decrypt": ".go.jp", "proxy_block": "bad.example",
     "proxy_retention_days": "90", "password": ADMIN}
CA = "--cacert /root/e2e/smtp.crt"
r = post("/web/settings", P | {"proxy_mode": "log"}); ok("プロキシを有効化", "HTTP=303" in r, re.sub("<[^>]+>", "", r)[-500:])
time.sleep(4); ok("プロキシ起動", sh("systemctl is-active monban_vpn_proxy") == "active", sh("journalctl -u monban_vpn_proxy --no-pager -n 20"))
t = time.time(); up("c3", "erin"); up("c1", "dave")
ok("同意前は通信できない (コード不要の利用者も)", "LAN-OK" not in curl("c3", "http://web.example/"))
ok("説明を表示", "管理者が記録" in curl("c3", "http://10.99.0.1/"))
O = "-H 'Origin: http://10.99.0.1' -o /dev/null -w '%{http_code}'"
ok("同意なしでは進めない", curl("c3", "http://10.99.0.1/verify", O + " -d x=1") == "400")
ok("同意して解放", curl("c3", "http://10.99.0.1/verify", O + " -d consent=on") == "303")
ok("コードと同意で解放", curl("c1", "http://10.99.0.1/verify", O + f" -d consent=on -d code={mail('dave', t)}") == "303")
ok("HTTP はプロキシ経由", "LAN-OK 192.168.50.1" in curl("c3", "http://web.example/page?secret=abc"), curl("c3", "http://web.example/", "-v"))
ok("HTTPS は復号せず通る (本物の証明書)", "LAN-OK" in curl("c1", "https://web.example/privatepath", CA), curl("c1", "https://web.example/", CA + " -v"))
ok("禁止サイトを遮断", "LAN-OK" not in curl("c3", "http://bad.example/") + curl("c3", "https://bad.example/", "-k"))
ok("拒否した宛先はプロキシ経由でも遮断", "LAN-OK" in curl("lan", "http://192.168.50.66/") and "served-by 192.168.50.66" not in
   curl("c3", "http://192.168.50.66/") + curl("c3", "http://192.168.50.10/", "-H 'Host: 192.168.50.66'"))
X = "-x http://10.99.0.1:578 -w ' code=%{http_code}'"
r = curl("c3", "https://192.168.50.1:8443/login", "-k " + X)
ok("プロキシからサーバー自身へは届かない", "<title>VPN" not in r and "code=200" not in r, r[-200:])
udp = lambda port: sh("ip netns exec c3 python3 -c \"import socket;s=socket.socket(2,2);s.settimeout(2)\ns.sendto(b'x',('192.168.50.10',%d))\nprint(s.recv(9))\" 2>&1" % port)
ok("UDP の受け手は生きている (遮断の比較用)", "UDP-OK" in udp(444), udp(444)[-120:])
ok("HTTP/3 (UDP 443) は遮断", "UDP-OK" not in udp(443), udp(443)[-120:])
time.sleep(1); page = ui("/web")
ok("誰がどこへ接続したかを記録", re.search(r"erin.*?http://web\.example/page", page, re.S) and re.search(r"dave.*?https://web\.example", page, re.S), re.sub("<[^>]+>", " ", page)[-900:])
ok("? 以降と HTTPS のパスは記録しない", "secret=abc" not in page and "privatepath" not in page)
page = ui("/traffic?user=erin&port=80"); ok("プロキシ経由でも元の宛先 IP を記録", re.search(r"<td[^>]*>192\.168\.50\.10<td>TCP<td[^>]*>80", page), page[-600:])

# --- HTTPS の復号 ---
ok("復号モードへ", "HTTP=303" in post("/web/settings", P | {"proxy_mode": "inspect"})); time.sleep(5)
ok("モード変更で改めて同意を求める", "LAN-OK" not in curl("c3", "http://web.example/")); down("c3", "c1")
up("c3", "erin"); curl("c3", "http://10.99.0.1/verify", O + " -d consent=on")
ca = curl("c3", "http://10.99.0.1/ca.crt"); open("/tmp/ca.crt", "w").write(ca)
ok("証明書だけを配布 (秘密鍵なし)", "BEGIN CERTIFICATE" in ca and "PRIVATE" not in ca)
ok("証明書未登録の端末では警告になる", "LAN-OK" not in curl("c3", "https://web.example/", CA))
ok("HTTPS を復号して通す", "LAN-OK" in curl("c3", "https://web.example/visible?token=abc", "--cacert /tmp/ca.crt"), curl("c3", "https://web.example/", "--cacert /tmp/ca.crt -v") + sh("journalctl -u monban_vpn_proxy --no-pager -n 15"))
ok("除外サイトは復号しない", "LAN-OK" in curl("c3", "https://bank.go.jp/account", CA), curl("c3", "https://bank.go.jp/", CA + " -v"))
time.sleep(1); page = ui("/web?user=erin")
ok("復号した URL を記録", "https://web.example/visible" in page and "token=abc" not in page, re.sub("<[^>]+>", " ", page)[-900:])
ok("除外サイトはサイト名だけ", "bank.go.jp" in page and "/account" not in page)
ok("閲覧したこと自体を監査", "閲覧記録を参照" in ui("/logs"))
sh("systemctl stop monban_vpn_proxy"); ok("プロキシ停止時は素通しにならない", "LAN-OK" not in curl("c3", "http://web.example/"))
ok("プロキシを無効化", "HTTP=303" in post("/web/settings", P | {"proxy_mode": "off"})); time.sleep(1)
ok("無効化後は直接通信", "LAN-OK" in curl("c3", "https://web.example/", CA))
down("c3"); post("/logs/verify", {}); ok("ログの改ざん検査", "改ざんは見つかりませんでした" in ui("/logs"))
finish()
