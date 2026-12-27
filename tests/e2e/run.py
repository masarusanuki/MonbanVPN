"""結合テスト 1: 認証・多要素・アドレス割り当て・障害時の動作。"""
import concurrent.futures as cf
import os
import re
import time

from lib import ADMIN, DEBIAN, PSK, PW, SWANCTL, curl, down, finish, mail, ok, post, sh, ui, up, verify

for unit in ("strongswan", "monban_vpn_core", "monban_vpn_l2tp", "monban_vpn_portal", "monban_vpn_admin", "ufw" if DEBIAN else "firewalld"):
    ok(f"service {unit}", sh(f"systemctl is-active {unit}") == "active")

# --- 管理画面 (LAN から HTTPS で) ---
code = sh("monban_vpn_ctl admin-code boss")
ui("/login", {"name": "boss", "password": ADMIN})
ok("管理画面: コードなしでは入れない", "HTTP=302" in ui("/users"))
ok("管理画面: ログイン", "HTTP=303" in post("/login/code", {"code": code}))
ok("管理画面: 許可外から遮断", "HTTP=000" in sh("ip netns exec c3 curl -sk -m 3 -w 'HTTP=%{http_code}' https://203.0.113.1:8443/login"))
net = {"address_mode": "local", "server_address": "203.0.113.1", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1", "range_start": "10.99.0.10",
       "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0", "before_code": "internet", "denied_networks": "192.168.50.66/32",
       "mtu": "1350", "masquerade": "on", "log_connections": "on", "password": ADMIN}
r = post("/network", net); ok("アドレス設定を保存", "HTTP=303" in r, r)
r = post("/mail", {"smtp_host": "192.168.50.10", "smtp_port": "465", "smtp_security": "tls", "smtp_from": "vpn@example.jp",
                       "syslog_host": "192.168.50.10", "syslog_port": "514", "syslog_proto": "udp", "password": ADMIN})
ok("メール設定を保存", "HTTP=303" in r, r)
t = time.time(); post("/mail/test", {}); time.sleep(1); ok("テストメール", os.path.exists("/tmp/mail/boss"))
for n, extra in (("alice", {"mfa": "on"}), ("bob", {"mfa": "on"}), ("carol", {"static_ip": "10.99.0.77"})):
    r = post("/users/new", {"name": n, "email": n + "@example.jp", "password": PW, "enabled": "on", "max_sessions": "1", "department": "総務部"} | extra)
    ok(f"ユーザー作成 {n}", "HTTP=200" in r, r)

# --- 拒否されるべき接続 ---
with cf.ThreadPoolExecutor() as ex:
    a, b, c = ex.submit(up, "c1", "alice", PW, "wrong-psk-wrong-psk-12345"), ex.submit(up, "c2", "bob", "bad-password"), ex.submit(up, "c3", "carol", PW, None, "3des-sha1-modp1024")
    ok("共通フレーズ違いは拒否", a.result().startswith("ipsec-failed"), a.result())
    ok("パスワード違いは拒否", b.result() in ("auth-failed", "timeout"), b.result())
    ok("弱い暗号 (3DES/DH2) は拒否", c.result().startswith("ipsec-failed"), c.result())
down("c1", "c2", "c3")
sh("ip netns exec c3 python3 -c \"import socket;s=socket.socket(2,2);s.sendto(bytes.fromhex('c802001400000000000000008008000000000001'),('203.0.113.1',1701))\"")
rule = sh("nft list chain inet monban_vpn input | grep 'udp dport 1701'")
ok("IPsec なしの L2TP は遮断", re.search(r"counter packets [1-9]", rule), rule)

# --- 同じ NAT の内側から 2 台同時 (Windows 風 / macOS 風) と、NAT なし 1 台 ---
t = time.time()
with cf.ThreadPoolExecutor() as ex:
    f = [ex.submit(up, "c1", "alice"), ex.submit(up, "c2", "bob", PW, None, "aes256-sha256-modp2048", "aes256-sha1"),
         ex.submit(up, "c3", "carol", PW, None, "aes256-sha256-ecp384", "aes256gcm16")]
    ip1, ip2, ip3 = (x.result() for x in f)
ok("c1 接続・IP 自動割り当て", ip1.startswith("10.99.0."), ip1)
ok("c2 同じ NAT から同時接続", ip2.startswith("10.99.0.") and ip1 != ip2, ip2)
ok("c3 固定 IP", ip3.startswith("10.99.0.77"), ip3)
if not all(x.startswith("10.99") for x in (ip1, ip2, ip3)):
    print(sh("tail -15 /run/cl-c1/ppp.log /run/cl-c1/init.log /run/cl-c2/ppp.log; journalctl -b --no-pager -u 'monban_vpn_*' -u strongswan --since -60s | cut -c1-220 | tail -60")); 
ok("MFA 不要ユーザーはそのまま使える", any("LAN-OK 192.168.50.1" in curl("c3", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)))
sh("mkdir -p /root/e2e/inet; echo NET-OK | tee /root/e2e/inet/index.html > /root/e2e/inet/connecttest.txt; systemctl reset-failed inethost 2>/dev/null; "
   "systemd-run -q --unit inethost -p NetworkNamespacePath=/run/netns/nat python3 -m http.server 80 -d /root/e2e/inet 2>&1; sleep 2")
INET, MS = "http://198.51.100.10/", "--resolve www.msftconnecttest.com:80:198.51.100.10"
r = curl("c1", INET); ok("コード入力前: インターネットには届く (同じ端末でメールを読める)", "NET-OK" in r, r)
r = curl("c1", "http://www.msftconnecttest.com/connecttest.txt", MS); ok("コード入力前: Windows の通信確認を妨げない", "NET-OK" in r, r)
ok("コード入力前: サーバーと同じ WAN 側の機器に届かない", sh("ip netns exec c1 ping -c1 -W1 203.0.113.2 | grep '1 received'") == "")
r = sh("monban_vpn_ctl set network intranet_networks=198.51.100.0/24"); ok("コード入力前: 社内と指定したグローバル IP に届かない", "NET-OK" not in curl("c1", INET), r)
r = sh("monban_vpn_ctl set network intranet_networks= before_code=none"); ok("何も通さない設定では、インターネットにも届かない", "NET-OK" not in curl("c1", INET), r)
r = curl("c1", "http://www.msftconnecttest.com/connecttest.txt", MS); ok("何も通さない設定でも、Windows に切断させない応答を返す", r == "Microsoft Connect Test", r)
ok("何も通さない設定: DNS は認証ページを返す", sh("ip netns exec c1 dig +short +time=3 @192.168.50.10 www.example.com") == "10.99.0.1")
ok("元の設定に戻す", "保存しました" in sh("monban_vpn_ctl set network before_code=internet"))
ok("コード入力前: LAN に届かない", "LAN-OK" not in curl("c1", "http://192.168.50.10/"))
ok("コード入力前: 社内への HTTP は認証ページへ", "302 http://10.99.0.1/" in curl("c1", "http://192.168.50.10/x", "-o /dev/null -w '%{http_code} %{redirect_url}'"))
ok("コード入力前: 設定した DNS サーバーは使える", sh("ip netns exec c1 dig +short +time=3 @192.168.50.10 x.example") == "192.168.50.10")
ok("コード入力前の DNS も、通信の記録に残る",
   any("53 (DNS)" in ui("/traffic?user=alice&proto=UDP") or time.sleep(2) for _ in range(8)), ui("/traffic?user=alice&proto=UDP")[-400:])
r = sh("ip netns exec c1 dig +short +time=2 +tries=1 @192.168.50.66 x.example"); ok("コード入力前: ほかの社内の DNS は使えない", "192.168" not in r.replace("192.168.50.66", ""), r)
ok("コード入力前: HTTPS/SSH/ping 遮断", sh("ip netns exec c1 bash -c 'for p in 22 443 8443 9090; do timeout 2 bash -c \"</dev/tcp/192.168.50.10/$p\" 2>/dev/null && echo open; timeout 2 bash -c \"</dev/tcp/192.168.50.1/$p\" 2>/dev/null && echo open; done; ping -c1 -W1 192.168.50.10 | grep \"1 received\"'") == "")
page = curl("c1", "http://10.99.0.1/"); ok("認証ページ表示", "確認コード" in page and "al***@example.jp" in page, page)
c1, c2 = mail("alice", t), mail("bob", t)
ok("メール到着", len(c1) == 9 and len(c2) == 9)
ok("他人のコードは使えない", verify("c1", c2) == "400")
ok("正しいコードで解放", verify("c1", c1) == "303" and verify("c2", c2) == "303")
for n in ("c1", "c2", "c1", "c3"):
    ok(f"{n} 通信できる", "LAN-OK" in curl(n, "http://192.168.50.10/"))
ok("解放後の DNS は本物", sh("ip netns exec c1 dig +short +time=3 @192.168.50.10 x.example") == "192.168.50.10")
ok("拒否した宛先は遮断", "LAN-OK" not in curl("c1", "http://192.168.50.66/"))
ok("利用者どうしは遮断", sh(f"ip netns exec c1 ping -c1 -W1 {ip2.split('/')[0]} | grep '1 received'") == "")
ok("解放後もサーバー自身の管理ポートは遮断", "HTTP=000" in curl("c1", "https://192.168.50.1:8443/", "-k -w HTTP=%{http_code}"))
ok("解放後は、VPN 側のアドレスで管理画面を開ける", "HTTP=200" in curl("c1", "https://10.99.0.1:8443/login", "-k -w HTTP=%{http_code}"))
sh("ip netns exec c1 ip addr add 10.99.0.77/32 dev lo; ip netns exec c1 curl -s -m 2 --interface 10.99.0.77 http://192.168.50.10/")
ok("送信元 IP の詐称を遮断", "monban_vpn_blocked" in sh("dmesg | grep 'SRC=10.99.0.77'"))

# --- 速度の前提: カーネル内処理・断片化なし ---
sh("ip netns exec lan bash -c 'head -c 20000000 /dev/zero > /tmp/big; cd /tmp; (python3 -m http.server 8000 >/dev/null 2>&1 & echo $! > /tmp/hs)'; sleep 1")
cpu = lambda: sum(int(open(f"/proc/{p}/stat").read().split()[i]) for p in sh("pgrep -d' ' 'xl2tpd|pppd'").split() for i in (13, 14))
frag = lambda: int(sh("nstat -az IpFragCreates | awk '/Frag/{print $2}'"))
c0, f0 = cpu(), frag()
sp = [curl(n, "http://192.168.50.10:8000/big", "-m 40 -o /dev/null -w '%{size_download} %{speed_download}'") for n in ("c1", "c3")]
print("     20MB 転送 (エミュレーション VM なので絶対値は参考外):", sp)
ok("大きな転送が完走", all(s.startswith("20000000") for s in sp), sp)
ok("データ転送で常駐プロセスを経由しない", cpu() - c0 <= 5, cpu() - c0)
ok("パケットの分割なし", frag() == f0, frag() - f0)

# --- 障害・運用 ---
sh("systemctl kill -s KILL monban_vpn_core"); time.sleep(1)
for _ in range(40):         # 遅い VM では、起動し直すのに 8 秒ほどかかる
    if sh("systemctl is-active monban_vpn_core") == "active": break
    time.sleep(.5)
ok("core 異常終了後も接続継続", sh("systemctl is-active monban_vpn_core") == "active" and all("LAN-OK" in curl(n, "http://192.168.50.10/") for n in ("c1", "c2")))
sh("nft delete table inet monban_vpn"); time.sleep(1.5)
ok("消えた遮断ルールを自動復旧", "authorized" in sh("nft list table inet monban_vpn"))
sh("ufw reload" if DEBIAN else "firewall-cmd --reload"); ok("ファイアウォールの再読み込み後も通信可", "LAN-OK" in curl("c2", "http://192.168.50.10/"))
code = sh("monban_vpn_ctl admin-code boss"); ui("/login", {"name": "boss", "password": ADMIN}); post("/login/code", {"code": code})
dash = ui("/"); sid = re.search(r"/sessions/(\w+)/disconnect", dash[dash.index("alice"):])
ok("接続元 IP を記録", "203.0.113.2" in dash and "203.0.113.3" in dash)
rows = {u: re.search(rf"<tr><td>{u}<.*?</tr>", dash, re.S)[0] for u in ("alice", "bob", "carol")}
ok("接続元の詳細を端末ごとに正しく記録", "10.0.0.11" in rows["alice"] and "10.0.0.12" in rows["bob"] and "203.0.113.3" in rows["carol"], rows)
post(f"/sessions/{sid[1]}/disconnect", {}); time.sleep(3)
ok("管理者による切断", "LAN-OK" not in curl("c1", "http://192.168.50.10/") and "LAN-OK" in curl("c2", "http://192.168.50.10/"))
new = net | {"pool": "10.50.0.0/24", "gateway_ip": "10.50.0.1", "range_start": "10.50.0.20", "range_end": "10.50.0.30"}
ok("固定 IP が外れる変更は拒否", "carol" in post("/network", new))
post("/users/carol", {"email": "carol@example.jp", "enabled": "on", "max_sessions": "1", "department": "総務部"})
down("c1", "c2", "c3")
ok("アドレス帯を変更", "HTTP=303" in post("/network", new)); time.sleep(4)
ip = up("c3", "carol"); ok("新しいアドレス帯で接続", ip.startswith("10.50.0.20"), ip)
ok("新しいアドレスで通信", any("LAN-OK" in curl("c3", "http://192.168.50.10/") or time.sleep(1) for _ in range(5)))
down("c3"); time.sleep(3)
# --- コードを入力しない接続の繰り返し ---
r = post("/users/new", {"name": "dave", "email": "dave@example.jp", "password": PW, "enabled": "on", "max_sessions": "1", "mfa": "on"}); ok("ユーザー作成 dave", "HTTP=200" in r, r)
seen = []
for _ in range(3):
    ip = up("c1", "dave"); time.sleep(1); seen.append("NET-OK" in curl("c1", INET)); down("c1"); time.sleep(2)
ok("コードを入力しない接続も、3 回まではインターネットに届く", seen == [True] * 3, seen)
t = time.time(); ip = up("c1", "dave"); time.sleep(1); r = curl("c1", INET); ok("4 回目からは、インターネットにも届かない", ip.startswith("10.50.") and "NET-OK" not in r, (ip, r))
ok("4 回目: DNS も社外へ出さない", sh("ip netns exec c1 dig +short +time=3 @192.168.50.10 www.example.com") == "10.50.0.1")
r = curl("c1", "http://www.msftconnecttest.com/connecttest.txt", MS); ok("4 回目: Windows に切断させない応答を返す", r == "Microsoft Connect Test", r)
c = mail("dave", t); ok("4 回目: コードを入力すれば使える", "インターネットも使えません" in open("/tmp/mail/dave").read() and verify("c1", c, "10.50.0.1") == "303" and "LAN-OK" in curl("c1", "http://192.168.50.10/") and "NET-OK" in curl("c1", INET), c)
down("c1"); time.sleep(2); ip = up("c1", "dave"); time.sleep(1); r = curl("c1", INET); ok("入力した後は、次の接続から元に戻る", "NET-OK" in r and "LAN-OK" not in curl("c1", "http://192.168.50.10/"), (ip, r))
down("c1"); ok("管理画面の記録に残る", "入力前の通信を停止" in ui("/logs?kind=mfa."))
page = ui("/users/carol/logs"); ok("ユーザー別ログ", all(x in page for x in ("10.99.0.77", "10.50.0.20", "203.0.113.3")))
post("/logs/verify", {}); page = ui("/logs"); ok("ログの改ざん検査", "改ざんは見つかりませんでした" in page)
page = ui("/traffic?user=carol")
ok("通信先の IP とプロトコルを記録", re.search(r"carol<td>c3<td[^>]*>10\.99\.0\.77<td[^>]*>192\.168\.50\.10<td>TCP<td[^>]*>80 \(HTTP\)", page), page[-600:])
page = ui("/traffic?user=alice&proto=UDP"); ok("DNS も利用者ごとに記録", "53 (DNS)" in page and "carol" not in page and "TCP<td" not in page, page[-600:])
ok("通信記録の取りこぼしなし", "通信記録の取りこぼし" not in ui("/logs?kind=traffic."))
ok("syslog 転送", "vpn.auth_ok" in open("/tmp/syslog", errors="replace").read())
ok("ログに秘密情報なし", not any(x in sh("cat /var/log/monban_vpn/audit.jsonl; journalctl -b --no-pager") for x in (PW, ADMIN, PSK)))
ok("初期設定の再実行で鍵が変わらない", sh(f"F='/etc/monban_vpn/master.key {SWANCTL}/conf.d/monban_vpn_secrets.conf'; a=$(cat $F|sha256sum); echo 'Admin-Battery-77' | monban_vpn_setup --admin boss --email boss@example.jp --wan wan0 >/dev/null 2>&1; echo $?; [ \"$a\" = \"$(cat $F|sha256sum)\" ] && echo same") == "0\nsame")
finish()
