"""結合テスト 6: バックアップと復元、点検で見つかった問題の再現 (0.2.0)。"""
import re
import time

from lib import ADMIN, FLOWS, PW, curl, down, finish, login, mail, ok, post, sh, ui, up, verify

login()
base = {"before_code": "internet", "server_address": "203.0.113.1", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1", "range_start": "10.99.0.10",
        "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0", "mtu": "1350", "masquerade": "on",
        "log_connections": "on", "password": ADMIN, "address_mode": "local"}
post("/network", base)
post("/mail", {"smtp_host": "192.168.50.10", "smtp_port": "465", "smtp_security": "tls", "smtp_from": "vpn@example.jp", "password": ADMIN})
for n, extra in (("evil", {}), ("victim", {}), ("held", {"mfa": "on"})):
    post("/users/new", {"name": n, "email": n + "@example.jp", "password": PW, "enabled": "on", "max_sessions": "2"} | extra)
ok("管理者パスワードなしでは、利用者を変えられない", "HTTP=303" not in post("/users/victim", {"email": "x@example.jp", "admin_password": "bad"}))


def py(ns, code, t=60):
    with open("/tmp/py6.py", "w") as f:
        f.write(code)
    return sh(f"ip netns exec {ns} python3 /tmp/py6.py", t)


# --- 他の利用者の IPsec を横取りできない ---
ip = up("c1", "evil").split("/")[0]
ok("攻撃役が接続", ip.startswith("10.99."), ip)
# 許可が反映される前に送ると、ただ遮断されて検査にならない
ok("攻撃役が通信できる", any("LAN-OK" in curl("c1", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)))
print(py("c1", f"""
import socket, struct
for proto, ports in ((17, (500, 4500)), (50, (0,))):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto); s.bind(("{ip}", 0))
    for p in ports:
        for _ in range(3): s.sendto(struct.pack("!4H", p, p, 12, 0) + b"evil", ("203.0.113.3", 0))
"""))
flows = sh(FLOWS + " | grep 'dst=203.0.113.3' | grep 'src=" + ip + "'")
ok("サーバーのポート 500 と 4500 は変換に使わない", "dport=4500" in flows and not re.search(r"dst=203\.0\.113\.1 sport=\d+ dport=(500|4500) ", flows), flows)
got = up("c3", "victim"); ok("横取りの準備をされた後でも、被害役は接続できる", got.startswith("10.99."), got)

# --- 他人の L2TP セッションへ、推測した番号で割り込めない (攻撃役は共通フレーズしか使わない) ---
sh("ip netns exec lan python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"\", 9999)); s.settimeout(25)\n"
   "while 1: print(s.recvfrom(99), flush=True)' > /tmp/inject.log 2>&1 & sleep 1")
sh("systemd-run -q --unit inj$$ -p NetworkNamespacePath=/run/netns/lan bash -c 'timeout 40 tcpdump -lni eth0 udp port 9999 > /tmp/inject2.log 2>&1'"); time.sleep(2)
vic = got.split("/")[0]
dev = sh(f"ip -4 -o addr show | awk '/peer {vic}\\//{{print $2; exit}}'")
m = re.search(rf"SESSION 'sess (\d+)/(\d+)'(?:(?!SESSION).)*interface {dev}\b", sh("cat /proc/net/pppol2tp"), re.S)
print("     ", dev, m and m.groups())
if m:
    sh("kill -9 $(pgrep -f '[c]l-c1/x.conf')"); time.sleep(1)
    print(py("c1", f"""
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(1, 2, 1); s.bind(("", 1701))
def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)); t = (t >> 16) + (t & 65535); return ~(t + (t >> 16)) & 65535
udp = struct.pack("!4H", 1234, 9999, 14, 0) + b"INJECT"
h = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton("{vic}"), socket.inet_aton("192.168.50.10"))
h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
for i in range(40):                 # 番号を探して外れたあと
    s.sendto(struct.pack("!3H", 2, 60000 + i, i) + b"x" * 20, ("203.0.113.1", 1701))
for flags, extra in ((0x0002, 0), (0x4002, 1)):
    body = bytes.fromhex("ff030021") + h + udp
    head = struct.pack("!H", flags) + (struct.pack("!H", 8 + len(body)) if extra else b"") + struct.pack("!2H", {m[1]}, {m[2]})
    for _ in range(3): s.sendto(head + body, ("203.0.113.1", 1701))
"""))
    sh("pkill -9 -f '[c]l-c1/opt'")         # 残すと、次の接続で経路をそちらへ向けてしまう
    time.sleep(3)
    seen = sh("cat /tmp/inject.log /tmp/inject2.log")
    ok("番号を探して他人の L2TP セッションへ割り込むことはできない", "9999:" not in seen and "INJECT" not in seen, seen)
    # 届かなかった理由が「見張りで止めた」ことであると確かめる (IPsec の有無で落ちていては、この試験の意味がない)
    guard = sh("nft list chain inet monban_vpn l2tp_guess; nft list chain inet monban_vpn l2tp_guess_long")
    ok("止めたのは番号の見張り", sum(int(n) for n in re.findall(r"counter packets (\d+)", guard)) > 0, guard)
else:
    ok("セッション番号を調べられた", False, dev + sh("cat /proc/net/pppol2tp"))
down("c1", "c3")

# --- 認証前の端末が、認証ページと DNS を占有できない ---
t = time.time(); up("c1", "held"); up("c3", "held")
for _ in range(40):
    if "接続元: 203.0.113.3" in sh("cat /tmp/mail/held"):
        break
    time.sleep(.3)
code = mail("held", t)
before = curl("c3", "http://10.99.0.1/")        # 混ませる前にも開けることを控えておく
sh("cat > /tmp/hog.py <<'X'\nimport socket, time\nh = []\nfor port in (80, 53):\n  for _ in range(60):\n    try:\n      s = socket.create_connection(('10.99.0.1', port), 2); s.sendall(b'GET / HTTP/1.1\\r\\n' if port == 80 else b'\\4'); h.append(s)\n"
   "    except OSError: pass\ntime.sleep(20)\nX\nip netns exec c1 python3 /tmp/hog.py > /dev/null 2>&1 & sleep 6")
page = curl("c3", "http://10.99.0.1/", "-w '\\n%{time_total}'")
ok("ほかの端末は認証ページを開ける", "確認コード" in page and float(page.rsplit("\n", 1)[1]) < 3,
   (page[-200:], "混む前: " + before[-120:], sh("monban_vpn_ctl session-list | tail -3")))
ok("コードを入力して使える", verify("c3", code) == "303" and any("LAN-OK" in curl("c3", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)))
hold = sh("ss -Htn state established '( sport = :570 or sport = :571 )' | wc -l"); ok("1 台が開ける接続の数", int(hold) <= 14, hold)
down("c1", "c3")

# --- プロキシの管理用の照会 ---
r = post("/web/settings", {"proxy_mode": "log", "proxy_notice": "記録します。", "proxy_retention_days": "90", "password": ADMIN}); time.sleep(4)
up("c3", "victim"); curl("c3", "http://10.99.0.1/verify", "-H 'Origin: http://10.99.0.1' -o /dev/null -d consent=on")
for host in ("monban_vpn:577", "192.168.50.10"):
    out = curl("c3", "http://192.168.50.10/squid-internal-mgr/active_requests", f"-H 'Host: {host}' -w '%{{http_code}}'")
    ok(f"他人の閲覧中の URL は見られない ({host})", "uri http" not in out and ("403" in out or "LAN-OK" in out), out[-200:])
ok("普通の閲覧はできる", any("LAN-OK" in curl("c3", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)))
post("/web/settings", {"proxy_mode": "off", "proxy_notice": "記録します。", "proxy_retention_days": "90", "password": ADMIN})
down("c3")

# --- バックアップと復元 ---
sh("rm -f /root/b6.backup /root/b6w.backup")
r = sh("echo 'long backup phrase' | monban_vpn_ctl backup /root/b6.backup"); ok("コマンドでバックアップ", "保存しました" in r and sh("stat -c %a /root/b6.backup") == "600", r)
csrf = re.search(r'name="csrf" value="([^"]+)"', ui("/settings"))[1]
sh("ip netns exec lan curl -sk -b /tmp/jar -H 'Origin: https://192.168.50.1:8443' -o /root/b6w.backup --data-urlencode 'csrf=" + csrf + "' --data-urlencode "
   f"'password={ADMIN}' --data-urlencode 'passphrase=long backup phrase' --data-urlencode 'passphrase2=long backup phrase' https://192.168.50.1:8443/settings/backup")
ok("画面からバックアップ", open("/root/b6w.backup", "rb").read(16).startswith(b"VPNGATE-BACKUP-1"))
ok("中身は読めない", "victim" not in sh("strings /root/b6w.backup"))
post("/users/victim/delete", {"confirm": "victim"}); ok("利用者を消す", "auth-failed" in up("c3", "victim"))
r = sh("echo 'wrong backup phrase' | monban_vpn_ctl restore /root/b6w.backup"); ok("パスフレーズが違えば復元しない", "復元しました" not in r and sh("systemctl is-active monban_vpn_core") == "active", r)
r = sh("echo 'long backup phrase' | monban_vpn_ctl restore /root/b6w.backup", 120); ok("復元", "復元しました" in r, r); time.sleep(5)
ok("サービスが動いている", sh("systemctl is-active strongswan monban_vpn_core monban_vpn_l2tp monban_vpn_portal monban_vpn_admin").split() == ["active"] * 5)
got = up("c3", "victim"); ok("消した利用者が、元のパスワードで接続できる", got.startswith("10.99."), got); down("c3")
login(); ok("復元後も管理画面に入れる", "victim" in ui("/users"))
post("/logs/verify", {}); ok("ログの改ざん検査", "改ざんは見つかりませんでした" in ui("/logs"))
finish()
