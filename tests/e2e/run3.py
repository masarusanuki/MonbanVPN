"""結合テスト 3: IP アドレスによるアクセス制限。"""
import re
import time

from lib import ADMIN, PW, curl, down, finish, login, ok, post, sh, ui, up

login()
post("/network", {"server_address": "203.0.113.1", "address_mode": "local", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1",
                  "range_start": "10.99.0.10", "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0",
                  "denied_networks": "", "mtu": "1350", "masquerade": "on", "log_connections": "on", "password": ADMIN})
U = {"password": PW, "enabled": "on", "max_sessions": "1"}


def user(name, **extra):
    r = post("/users/new", U | {"name": name, "email": name + "@example.jp"} | extra)
    ok(f"ユーザー作成 {name}", "HTTP=200" in r, r[-300:])


def reach(n, ip, url="", tries=6):
    """届けば True。接続直後は許可の登録を待つ。"""
    return any("LAN-OK" in curl(n, url or f"http://{ip}/") or time.sleep(1) for _ in range(tries))


def access(**values):
    return post("/access", {"vpn_allow": "", "vpn_deny": "", "admin_allow": "", "password": ADMIN} | values)


user("free"); user("narrow", destinations="192.168.50.66"); user("office", sources="203.0.113.3")

# --- ユーザーごとの制限 ---
ok("許可外の接続元のユーザーは拒否", up("c1", "office") in ("auth-failed", "timeout")); down("c1")
ok("接続", up("c1", "free").startswith("10.99.") and up("c3", "narrow").startswith("10.99."))
ok("制限のないユーザーは両方に届く", reach("c1", "192.168.50.10") and reach("c1", "192.168.50.66"))
ok("許可した宛先に届く", reach("c3", "192.168.50.66"))
ok("許可外の宛先は遮断", not reach("c3", "192.168.50.10", tries=1))
ok("許可外でも DNS は引ける", sh("ip netns exec c3 dig +short +time=3 @192.168.50.10 x.example") == "192.168.50.10")
sh("systemctl restart vpngate-core"); time.sleep(4)
ok("core 再起動後も制限が残る", reach("c3", "192.168.50.66") and not reach("c3", "192.168.50.10", tries=1))
login()
P = {"proxy_notice": "この VPN の Web 通信は管理者が記録します。", "proxy_retention_days": "90", "password": ADMIN}
ok("プロキシを有効化", "HTTP=303" in post("/web/settings", P | {"proxy_mode": "log"})); time.sleep(5)
down("c3"); up("c3", "narrow"); time.sleep(1)
curl("c3", "http://10.99.0.1/verify", "-H 'Origin: http://10.99.0.1' -o /dev/null -d consent=on")
ok("プロキシ経由でも許可した宛先に届く", reach("c3", "192.168.50.66"))
ok("プロキシ経由でも許可外は遮断", not reach("c3", "192.168.50.10", tries=1)
   and "served-by 192.168.50.10" not in curl("c3", "http://192.168.50.66/", "-H 'Host: 192.168.50.10'"))
post("/web/settings", P | {"proxy_mode": "off"}); down("c1", "c3")

# --- VPN の接続元 ---
ok("接続", up("c1", "free").startswith("10.99."))
r = access(vpn_allow="203.0.113.3"); ok("接続元を制限", "HTTP=303" in r, r[-300:]); time.sleep(2)
ok("許可外になった接続を切断", not reach("c1", "192.168.50.10", tries=1)); down("c1")
r = up("c1", "free"); ok("許可外は共通フレーズが正しくても IPsec を張れない", r.startswith("ipsec-failed"), r); down("c1")
ok("遮断を記録", "SRC=203.0.113.2" in sh("dmesg | grep vpngate-source"))
r = up("c3", "office"); ok("許可した接続元は使える", r.startswith("10.99.") and reach("c3", "192.168.50.10"), r); down("c3")
access(vpn_deny="203.0.113.0/24"); r = up("c3", "office"); ok("拒否した接続元は遮断", r.startswith("ipsec-failed"), r); down("c3")

# --- 管理画面の接続元 ---
other = "ip netns exec lan curl -sk -m 3 --interface 192.168.50.66 -o /dev/null -w '%{http_code}' https://192.168.50.1:8443/login"
ok("制限前は開ける", sh(other) == "200", sh(other))
ok("自分を締め出す設定は保存できない", "HTTP=400" in access(admin_allow="192.168.50.66"))
ok("管理画面の接続元を制限", "HTTP=303" in access(admin_allow="192.168.50.10"))
ok("許可外からは開けない", sh(other) == "000" and "HTTP=200" in ui("/access"), sh(other))
sh("vpngate-ctl access-reset"); ok("コンソールから解除できる", sh(other) == "200", sh(other))
ok("変更を監査ログに記録", all(x in ui("/logs") for x in ("アクセス制限を変更", "アクセス制限を解除")))
finish()
