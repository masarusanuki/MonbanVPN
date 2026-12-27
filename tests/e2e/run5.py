"""結合テスト 5: 1 つのアカウントで複数の端末を同時に使い、記録を端末ごとに分ける。"""
import re
import time

from lib import ADMIN, PSK, curl, down, finish, login, mail, ok, post, retry, sh, ui, verify

login()
r = post("/mail", {"smtp_host": "192.168.50.10", "smtp_port": "465", "smtp_security": "tls", "smtp_from": "vpn@example.jp", "password": ADMIN})
page = ui("/users/new"); ok("使える端末の数の初期値は 5", 'name="max_sessions" min="1" max="10" value="5"' in page)
r = post("/users/new", {"name": "multi", "email": "multi@example.jp", "password": "Correct-Horse-9", "enabled": "on", "max_sessions": "5"})
ok("ユーザーを作成", "HTTP=200" in r, r[-300:])


def connect(n, host, user="multi"):
    return retry(n, lambda: sh(f"HOST='{host}' bash /root/e2e/client.sh up {n} {user} Correct-Horse-9 '{PSK}'").splitlines()[-1])


def lan(n, path):
    for _ in range(6):
        if "LAN-OK" in curl(n, f"http://192.168.50.10{path}"):
            return True
        time.sleep(1)


# c1 と c2 は同じルーターの内側、c3 はグローバル IP を直接持つ
names = {"c1": "DESKTOP-ONE", "c2": "Masaru-MacBook", "c3": "TABLET-3"}
ips = {n: connect(n, h) for n, h in names.items()}
ok("同じアカウントで 3 台が同時に接続", len({i for i in ips.values() if i.startswith("10.99.")}) == 3, ips)
ok("3 台とも通信できる", all(lan(n, "/" + n) for n in names))
curl("c2", "http://192.168.50.10:8000/")
time.sleep(12)
page = ui("/"); ok("接続状況に端末名が出る", all(h in page for h in names.values()), page[-1500:])
rows = {h: ui(f"/traffic?user=multi&device={h}&format=csv") for h in names.values()}
ok("通信記録が端末ごとに分かれる", all(re.search(rf",multi,{h},{ips[n].split('/')[0]},192.168.50.10,TCP,80,", rows[h]) and
   not any(o in rows[h] for o in names.values() if o != h) for n, h in names.items()), rows)
ok("8000 番への通信は、行った端末だけに残る", [h for h in rows if ",TCP,8000," in rows[h]] == ["Masaru-MacBook"], rows)
page = ui("/users/multi/logs"); ok("ユーザーの画面に、使った端末の一覧が出る", "使った端末" in page and all(h in page for h in names.values()))

sh("ip netns exec c2 curl -s -m 30 -o /dev/null http://192.168.50.10/big")
time.sleep(8)
out = ui("/usage?user=multi&format=csv"); use = {m[1]: int(m[2]) for m in re.finditer(r",multi,([^,]+),\d+,(\d+)", out)}
ok("通信量が端末ごとに分かれる", set(use) == set(names.values()) and use["Masaru-MacBook"] > 5 * max(use["DESKTOP-ONE"], use["TABLET-3"]), out)

r = post("/web/settings", {"proxy_mode": "log", "proxy_notice": "この VPN の Web 通信は管理者が記録します。", "proxy_retention_days": "90", "password": ADMIN}); time.sleep(6)
ips = {n: connect(n, h) for n, h in names.items()}
curl("c1", "http://10.99.0.1/verify", "-H 'Origin: http://10.99.0.1' -o /dev/null -d consent=on")
ips = {n: connect(n, h) for n, h in names.items() if n != "c1"}
for n in names:
    lan(n, "/web-" + n)
time.sleep(7)
pages = {n: ui(f"/web?user=multi&device={h}&format=csv") for n, h in names.items()}
ok("Web 記録が端末ごとに分かれる", all([m for m in names if "/web-" + m in pages[n]] == [n] for n in names), pages)
post("/web/settings", {"proxy_mode": "off", "proxy_notice": "この VPN の Web 通信は管理者が記録します。", "proxy_retention_days": "90", "password": ADMIN})

sh("systemctl restart monban_vpn_core"); time.sleep(5); login()
ok("core 再起動後も通信でき、端末名が残る", all(lan(n, "/again") for n in names) and all(h in ui("/") for h in names.values()))
lan("c3", "/again"); time.sleep(7)
ok("再起動後の記録にも端末名が付く", "TABLET-3" in ui("/traffic?user=multi&device=TABLET-3"))
down(*names); time.sleep(2)
page = ui("/history?device=TABLET-3"); ok("接続履歴を端末名で絞り込める", "TABLET-3" in page and "DESKTOP-ONE" not in page)

# --- 多要素認証あり: 端末ごとにコードが要る ---
post("/users/multi", {"email": "multi@example.jp", "enabled": "on", "mfa": "on", "max_sessions": "5"})
codes = {}
got = {}
for n in ("c1", "c2"):
    t = time.time(); got[n] = connect(n, names[n]); codes[n] = mail("multi", t)
    ok(f"確認コードのメールに端末名が入る ({n})", f"端末: {names[n]}" in sh("cat /tmp/mail/multi"), (got[n], sh("cat /tmp/mail/multi")))
r = verify("c2", codes["c1"])
ok("1 台目のコードでは 2 台目は通らない", r != "303" and not curl("c2", "http://192.168.50.10/").count("LAN-OK"), r)
v1, v2 = verify("c1", codes["c1"]), verify("c2", codes["c2"])
ok("それぞれのコードで通る", v1 == "303" and v2 == "303" and lan("c1", "/") and lan("c2", "/"),
   (got, codes, v1, v2, sh("monban_vpn_ctl session-list"), sh("journalctl -u monban_vpn_core -n 12 --no-pager | cut -c1-160")))

# --- 台数の上限 ---
post("/users/multi", {"email": "multi@example.jp", "enabled": "on", "max_sessions": "1"}); down("c1", "c2")
connect("c1", names["c1"]); connect("c3", names["c3"]); time.sleep(3); page = ui("/")
ok("上限が 1 台なら、古い接続を切る", "TABLET-3" in page and "DESKTOP-ONE" not in page, page[-1200:])
down("c1", "c3")
finish()
