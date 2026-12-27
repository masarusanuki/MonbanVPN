"""結合テスト 3: IP アドレスによるアクセス制限。"""
import time

from lib import ADMIN, PW, curl, down, finish, login, ok, post, sh, ui, up

login()
post("/network", {"server_address": "203.0.113.1", "address_mode": "local", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1",
                  "range_start": "10.99.0.10", "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0",
                  "before_code": "internet", "denied_networks": "", "mtu": "1350", "masquerade": "on", "log_connections": "on", "password": ADMIN})
U = {"password": PW, "enabled": "on", "max_sessions": "1"}


def user(name, **extra):
    r = post("/users/new", U | {"name": name, "email": name + "@example.jp"} | extra)
    ok(f"ユーザー作成 {name}", "HTTP=200" in r, r[-300:])


def reach(n, ip, url="", tries=6):
    """届けば True。接続直後は許可の登録を待つ。"""
    return any("LAN-OK" in curl(n, url or f"http://{ip}/") or time.sleep(1) for _ in range(tries))


def access(**values):
    return post("/access", {"vpn_allow": "", "vpn_deny": "", "admin_allow": "", "password": ADMIN} | values)


user("free"); user("office")

# --- VPN の接続元 ---
ok("接続", up("c1", "free").startswith("10.99."))
ok("制限の前は届く", reach("c1", "192.168.50.10"))
r = access(vpn_allow="203.0.113.3"); ok("接続元を制限", "HTTP=303" in r, r[-300:]); time.sleep(2)
ok("許可外になった接続は通信できない", not reach("c1", "192.168.50.10", tries=1))
r = sh("monban_vpn_ctl session-list")
ok("許可外になった接続を切断", "free" not in r, r[-300:]); down("c1")
r = up("c1", "free"); ok("許可外は共通フレーズが正しくても IPsec を張れない", r.startswith("ipsec-failed"), r); down("c1")
ok("遮断を記録", "SRC=203.0.113.2" in sh("dmesg | grep monban_vpn_source"))
r = up("c3", "office"); ok("許可した接続元は使える", r.startswith("10.99.") and reach("c3", "192.168.50.10"), r); down("c3")
access(vpn_deny="203.0.113.0/24"); r = up("c3", "office"); ok("拒否した接続元は遮断", r.startswith("ipsec-failed"), r); down("c3")

# --- 管理画面の接続元 ---
other = "ip netns exec lan curl -sk -m 3 --interface 192.168.50.66 -o /dev/null -w '%{http_code}' https://192.168.50.1:8443/login"
ok("制限前は開ける", sh(other) == "200", sh(other))
ok("自分を締め出す設定は保存できない", "HTTP=400" in access(admin_allow="192.168.50.66"))
ok("管理画面の接続元を制限", "HTTP=303" in access(admin_allow="192.168.50.10"))
ok("許可外からは開けない", sh(other) == "000" and "HTTP=200" in ui("/access"), sh(other))
sh("monban_vpn_ctl access-reset"); ok("コンソールから解除できる", sh(other) == "200", sh(other))
ok("変更を監査ログに記録", all(x in ui("/logs") for x in ("アクセス制限を変更", "アクセス制限を解除")))
finish()
