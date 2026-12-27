"""結合テスト 8: ブラウザーを使わず、コマンドだけで設定して接続する。"""
import json
import re
import time

from lib import ADMIN, curl, down, finish, mail, ok, sh, up, verify

CTL = "monban_vpn_ctl "
r = sh(CTL + "set network server_address=203.0.113.1 address_mode=local pool=10.99.0.0/24 gateway_ip=10.99.0.1 range_start=10.99.0.10 "
       "range_end=10.99.0.250 dns1=192.168.50.10 masquerade=on allowed_networks=0.0.0.0/0")
ok("アドレスの設定", "保存しました" in r, r)
r = sh(CTL + "user-add cli1 cli1@example.jp --mfa off")
got = dict(re.findall(r"^  (\S[^:]*): +(\S+)", r, re.M))
ok("本人に渡すものがそろって出る", got.get("サーバーアドレス") == "203.0.113.1" and got.get("ユーザー名") == "cli1"
   and got.get("共通フレーズ") == sh(CTL + "psk-show"), r)
ip = up("c1", got["ユーザー名"], got["パスワード"], got["共通フレーズ"])
ok("表示されたものだけで接続できる", ip.startswith("10.99."), ip)
for _ in range(10):         # 端末が IP を受け取ってから通信が許可されるまで、1 秒足らずの間がある
    r = curl("c1", "http://192.168.50.10/")
    if "LAN-OK" in r:
        break
    time.sleep(.3)
ok("通信できる", "LAN-OK" in r, r)
rows = json.loads(sh(CTL + "session-list --json")); ok("接続の一覧", [x["user"] for x in rows] == ["cli1"], rows)
sh(CTL + "session-drop " + rows[0]["sid"]); time.sleep(2)
ok("切断", json.loads(sh(CTL + "session-list --json")) == []); down("c1")

r = sh("echo Another-Horse-7 | " + CTL + "user-password cli1 --password; " + CTL + "user-set cli1 --mfa on"); ok("パスワードと確認コードの変更", "保存しました" in r, r)
GW = "https://10.99.0.1:8443"
page = lambda n, url=GW: curl(n, url + "/login", "-k -o /dev/null -w '%{http_code}'")       # noqa: E731
r = sh(CTL + "set access admin_vpn=nobody1"); ok("登録のない利用者には管理画面を許可できない", "nobody1" in r, r)
ok("初期値では全員が開ける", "admin_vpn = *" in sh(CTL + "show access"))
r = sh(CTL + "set access admin_vpn=cli1"); ok("VPN から管理画面を開ける利用者の設定", "保存しました" in r, r)
since = time.time(); ip = up("c1", "cli1", "Another-Horse-7"); ok("確認コードの前は、許可した利用者も管理画面を開けない", page("c1") == "000"); r = curl("c1", "http://192.168.50.10/")
ok("確認コードの前は通信できない", ip.startswith("10.99.") and "LAN-OK" not in r, (ip, r))
code = mail("cli1", since)
if not code:
    ok("確認コードのメール", False, sh("ls -l /tmp/mail"))
verify("c1", code); r = curl("c1", "http://192.168.50.10/"); ok("確認コードの後は通信できる", "LAN-OK" in r, r)
r = page("c1"); ok("許可した利用者は、VPN から管理画面を開ける", r == "200", r)
form = f"-k -b /tmp/jarv -c /tmp/jarv -H 'Origin: {GW}'"
code = sh(CTL + "admin-code boss"); curl("c1", GW + "/login", f"{form} -d name=boss -d password={ADMIN}")
csrf = re.search(r'name="csrf" value="([^"]+)"', curl("c1", GW + "/login/code", form))
curl("c1", GW + "/login/code", f"{form} --data-urlencode code={code} --data-urlencode csrf={csrf and csrf[1]}")
r = curl("c1", GW + "/access", form); ok("VPN からログインして操作できる", "admin_vpn" in r and "cli1" in r, r[-300:])
ok("LAN 側のアドレスでは開けない", page("c1", "https://192.168.50.1:8443") == "000")
ok("管理画面のほかのポートは閉じたまま", sh("ip netns exec c1 timeout 3 bash -c '</dev/tcp/10.99.0.1/22' && echo open") != "open")
other = re.search(r"パスワード: +(\S+)", sh(CTL + "user-add cli2 cli2@example.jp --mfa off")); up("c2", "cli2", other[1] if other else ""); time.sleep(2)
ok("ほかの利用者は、VPN から管理画面を開けない", "LAN-OK" in curl("c2", "http://192.168.50.10/") and page("c2") == "000")
sh(CTL + "set access 'admin_vpn=*'"); ok("* なら、接続中のほかの利用者も開ける", page("c2") == "200"); sh(CTL + "set access admin_vpn=cli1"); down("c2"); sh(CTL + "user-delete cli2 --yes")
sh("systemctl restart monban_vpn_core"); time.sleep(4); r = page("c1"); ok("core の再起動後も開ける", r == "200", r)
sh(CTL + "set access admin_vpn="); ok("許可を外すと、すぐに開けなくなる", page("c1") == "000" and "LAN-OK" in curl("c1", "http://192.168.50.10/")); down("c1")
sh(CTL + "set access admin_vpn=cli1")       # この後、利用者を消すと外れることを見る

ok("一般ユーザーは使えない", "root で" in sh("runuser -u nobody -- /usr/sbin/monban_vpn_ctl user-list"))
r = sh(CTL + "client-file windows /tmp/w8.ps1; stat -c%a /tmp/w8.ps1"); ok("端末用のファイル", r.endswith("600"), r)
r = sh(CTL + "client-file windows-zip /tmp/w8.zip; python3 -c \"import zipfile; z=zipfile.ZipFile('/tmp/w8.zip'); print(z.namelist()); print(z.read('setup.cmd').decode()[:40])\"")
ok("Windows に渡す設定パッケージ", "setup.cmd" in r and "vpn-windows.ps1" in r and "@echo off" in r, r[-300:])
sh(CTL + "client-file mac-profile /tmp/w8.mobileconfig; " + CTL + "client-file mac-script /tmp/w8.sh; " + CTL + "psk-show > /tmp/psk8")
leak = sh('''python3 - <<'P'
import zipfile
psk = open("/tmp/psk8").read().strip().encode()
bad = [n for n in ("/tmp/w8.ps1", "/tmp/w8.mobileconfig", "/tmp/w8.sh") if psk in open(n, "rb").read()]
z = zipfile.ZipFile("/tmp/w8.zip")
bad += [n for n in z.namelist() if psk in z.read(n)]
print("ない" if psk and not bad else bad)
P''')
ok("配るファイルに共通フレーズが入らない", leak.strip() == "ない", leak)
sh("rm -f /tmp/w8.ps1 /tmp/w8.zip /tmp/w8.mobileconfig /tmp/w8.sh /tmp/psk8")
r = sh(CTL + "user-delete cli1 < /dev/null"); ok("確認なしでは消さない", "--yes" in r, r)
sh(CTL + "user-delete cli1 --yes"); ok("削除", "cli1" not in sh(CTL + "user-list"))
r = sh(CTL + "show access"); ok("利用者を消すと、管理画面の許可も消える", "cli1" not in r, r)
r = sh(CTL + "log -n 200"); ok("監査ログに root の操作が残る", any("user.deleted" in x and " root " in x for x in r.splitlines()), r[-300:])
name = "taro.yamada_1234567890.abcdefghijklmnopqrs" + "@" + "s.example.ac.jp"      # ちょうど 64 文字の長い名前
name = name.replace("@", "x" * (64 - len(name)) + "@")
r = sh(CTL + f"user-add {name} {name} --mfa off"); pw = re.search(r"パスワード: +(\S+)", r); ok("メールアドレスをユーザー名にできる", len(name) == 64 and pw, r)
ip = up("c1", name, pw[1] if pw else ""); time.sleep(3)
ok("64 文字のメールアドレスの名前で接続できる", "LAN-OK" in curl("c1", "http://192.168.50.10/"), ip)
rows = json.loads(sh(CTL + "session-list --json")); ok("接続の一覧に名前が全て出る", [x["user"] for x in rows] == [name], rows)
down("c1"); r = sh(CTL + f"user-delete {name} --yes; " + CTL + "user-list"); ok("その利用者を削除", name not in r, r)
finish()
