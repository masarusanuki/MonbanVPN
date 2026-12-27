"""結合テスト 7: 0.3.0 の監査で見つかった穴。サービスの囲い、VPN 以外の転送、DHCP のアドレスの重なり。"""
import time

from lib import ADMIN, DEBIAN, PW, curl, down, finish, login, ok, post, sh, ui, up

login()
base = {"before_code": "internet", "server_address": "203.0.113.1", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1", "range_start": "10.99.0.10",
        "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0", "mtu": "1350", "masquerade": "on",
        "log_connections": "on", "password": ADMIN}
post("/network", base | {"address_mode": "local"})
r = post("/users/new", {"name": "aud", "email": "aud@example.jp", "password": PW, "enabled": "on", "max_sessions": "2"})
ok("ユーザー作成", "HTTP=200" in r, r[-300:])

# --- L2TP サービスの囲い: 中の root から、外の root に命令できない ---
ip = up("c3", "aud"); ok("囲いの中の pppd で接続", ip.startswith("10.99."), ip)
IN = "nsenter -m -t $(systemctl show -P MainPID monban_vpn_l2tp) "
ok("systemd と D-Bus の口が見えない", sh(IN + "ls /run/systemd /run") == sh("printf '/run:\\nsystemd\\nmonban_vpn\\n\\n/run/systemd:\\njournal'")
   or "private" not in sh(IN + "ls /run/systemd /run"), sh(IN + "ls /run/systemd /run"))
r = sh(IN + "systemd-run --wait touch /run/escaped"); ok("systemd に頼んで外で実行できない", "ailed to connect" in r and not sh("ls /run/escaped 2>/dev/null"), r)
ok("管理者を作れる口は見えない", "l2tp" in sh(IN + "ls /run/monban_vpn") and "root.sock" not in sh(IN + "ls /run/monban_vpn"), sh(IN + "ls /run/monban_vpn"))
ok("カーネルの設定を書き換えられない", "ead-only" in sh(IN + "sh -c 'echo x > /proc/sys/kernel/core_pattern'"))
r = sh("systemctl show -P DevicePolicy monban_vpn_l2tp"); ok("ディスクなどのデバイスを開けない", r == "closed", r)
sh("systemctl restart monban_vpn_core"); time.sleep(4); login()
down("c3"); time.sleep(2); ok("core の再起動後も切断が伝わる", "aud" not in ui("/").split("<tbody")[-1] or "接続中の利用者はいません" in ui("/"), ui("/")[-600:])
ip = up("c3", "aud"); ok("core の再起動後も接続できる", ip.startswith("10.99."), ip); down("c3")

sh("systemctl stop monban_vpn_l2tp")
r = sh("""runuser -u nobody -- python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 1701))
try: s.sendto(b"\\xc8\\x02" + bytes(10), ("127.0.0.1", 9)); print("sent")
except PermissionError: print("refused")'"""); ok("一般ユーザーは L2TP のサーバーになりすませない", r == "refused", r)
sh("systemctl start monban_vpn_l2tp"); time.sleep(3)

# --- VPN 以外の転送 ---
sh("ip -n c3 route replace 192.168.50.0/24 via 203.0.113.1; ip -n lan route replace 203.0.113.0/24 via 192.168.50.1")
ok("WAN 側の隣の機器から LAN へ抜けられない", "LAN-OK" not in curl("c3", "http://192.168.50.10/"))
sh("systemd-run -q --unit wanweb -p NetworkNamespacePath=/run/netns/c3 python3 -m http.server 8000 -d /var/empty 2>/dev/null; mkdir -p /var/empty; sleep 1")
if sh("nft list chain inet monban_vpn forward | grep -c 'ct status dnat accept'") != "1":
    ok("公開ポートの例外がある", False, sh("nft list chain inet monban_vpn forward"))
sh("nft 'table ip pub { chain d { type nat hook prerouting priority -100; iifname \"wan0\" tcp dport 8088 dnat to 192.168.50.10:80; }; }'")
sh("ufw route allow in on wan0 to 192.168.50.10 port 80 proto tcp" if DEBIAN else "true")
r = curl("c3", "http://203.0.113.1:8088/"); ok("宛先を変換した公開ポートは通る", "LAN-OK" in r, r)
sh("nft delete table ip pub; systemctl stop wanweb; ip -n c3 route del 192.168.50.0/24; ip -n lan route del 203.0.113.0/24")
sh("ufw route delete allow in on wan0 to 192.168.50.10 port 80 proto tcp" if DEBIAN else "true")

# すでにルーターとして使われているサーバー向けの設定。VPN 以外の転送も通すようになる
sh("ip -n c3 route replace 192.168.50.0/24 via 203.0.113.1; ip -n lan route replace 203.0.113.0/24 via 192.168.50.1")
# OS 側のファイアウォールでも転送を許す (MonbanVPN の設定だけでは通らない)
sh("ufw route allow in on wan0 to 192.168.50.10 port 80 proto tcp" if DEBIAN else
   "firewall-cmd -q --direct --add-rule ipv4 filter FORWARD 0 -i wan0 -o lan0 -j ACCEPT")
sh("sed -i 's/^route_others = false/route_others = true/' /etc/monban_vpn/config.toml; systemctl restart monban_vpn_core"); time.sleep(4)
r = curl("c3", "http://192.168.50.10/")
ok("route_others を true にすると、VPN 以外の転送も通る", "LAN-OK" in r, (r, sh("grep ^route_others /etc/monban_vpn/config.toml")))
sh("sed -i 's/^route_others = true/route_others = false/' /etc/monban_vpn/config.toml; systemctl restart monban_vpn_core"); time.sleep(4)
ok("false に戻すと、また遮断される", "LAN-OK" not in curl("c3", "http://192.168.50.10/"))
ok("戻した後は、公開ポートの例外もまた入る", sh("nft list chain inet monban_vpn forward | grep -c 'ct status dnat accept'") == "1")
login()                                         # core を再起動したので、管理画面に入り直す
sh("ufw route delete allow in on wan0 to 192.168.50.10 port 80 proto tcp" if DEBIAN else
   "firewall-cmd -q --direct --remove-rule ipv4 filter FORWARD 0 -i wan0 -o lan0 -j ACCEPT")
sh("ip -n c3 route del 192.168.50.0/24; ip -n lan route del 203.0.113.0/24")

# --- プロキシ専用のユーザー ---
P = {"proxy_notice": "この VPN の Web 通信は管理者が記録します。", "proxy_retention_days": "90", "password": ADMIN}
post("/web/settings", P | {"proxy_mode": "inspect"}); time.sleep(6)
r = sh("ps -o user:32= -C squid | sort -u"); ok("プロキシは専用のユーザーで動く", r == "monban_vpn_proxy", r)
r = sh(f"runuser -u {'proxy' if DEBIAN else 'squid'} -- cat /etc/monban_vpn/proxy/ca.pem"); ok("標準の squid のユーザーは復号用の鍵を読めない", "PRIVATE" not in r and r, r[:80])
ip = up("c3", "aud"); curl("c3", "http://10.99.0.1/verify", "-H 'Origin: http://10.99.0.1' -o /dev/null -d consent=on")
for _ in range(8):                              # 名前を引けるようになるまで少し待つ
    r = curl("c3", "https://web.example/", "-kv")
    if "LAN-OK" in r and "VPN Web Inspection CA" in r:
        break
    time.sleep(1)
ok("HTTPS の復号が動く", "LAN-OK" in r and "VPN Web Inspection CA" in r, r[-300:]); down("c3")
post("/web/settings", P | {"proxy_mode": "off"})

# --- DHCP: LAN の機器が使っているアドレスを、端末に使わせない ---
open("/tmp/arp.py", "w").write('''
import socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0); s.bind(("eth0", 0x0806)); mac = b"\\x02\\0\\0\\0\\0\\x09"
while True:
    f = s.recv(2048); ip = socket.inet_ntoa(f[38:42])
    if f[20:22] == b"\\0\\1" and (ip in sys.argv[1:] or "all" in sys.argv[1:] and int(ip.split(".")[3]) >= 100):
        s.send(f[6:12] + mac + b"\\x08\\x06" + struct.pack("!2H2BH", 1, 0x0800, 6, 4, 2) + mac + f[38:42] + f[22:32])
''')
sh("systemctl stop dhcpd; rm -f /tmp/leases; systemctl reset-failed dhcpd; systemd-run -q --unit dhcpd -p NetworkNamespacePath=/run/netns/lan dnsmasq -k --port=0 --conf-file=/dev/null "
   "--interface=eth0 --bind-interfaces --no-ping --dhcp-range=192.168.50.100,192.168.50.150,2m --dhcp-leasefile=/tmp/leases --log-dhcp --user=root; sleep 1")
r = post("/network", base | {"address_mode": "dhcp", "lan_iface": "lan0"}); ok("DHCP に切り替え", "HTTP=303" in r, r[-300:]); time.sleep(3)
first = up("c3", "aud"); ok("DHCP で接続", first.startswith("192.168.50.1"), first); down("c3"); time.sleep(2)
arp = lambda what: sh(f"systemctl stop arpd; systemctl reset-failed arpd; systemd-run -q --unit arpd -p NetworkNamespacePath=/run/netns/lan python3 /tmp/arp.py {what}; sleep 1")
arp(first); ip = up("c3", "aud"); ok("使用中のアドレスは避け、別のアドレスで接続", ip.startswith("192.168.50.1") and ip != first, (first, ip)); down("c3"); time.sleep(2)
ok("DHCP サーバーに知らせる", "DHCPDECLINE" in sh("journalctl -u dhcpd --no-pager"))
arp("all"); ip = up("c3", "aud"); ok("どれも使用中なら接続を断る", not ip.startswith("192.168.50."), ip); down("c3")
ok("理由を記録する", "別の機器が使っている" in ui("/logs?user=aud") or "別の機器が使っている" in ui("/logs"))
sh("systemctl stop arpd dhcpd"); post("/network", base | {"address_mode": "local"})
finish()
