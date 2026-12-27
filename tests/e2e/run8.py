"""結合テスト 8: ブラウザーを使わず、コマンドだけで設定して接続する。"""
import json
import re
import time

from lib import curl, down, finish, mail, ok, sh, up, verify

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
since = time.time(); ip = up("c1", "cli1", "Another-Horse-7"); r = curl("c1", "http://192.168.50.10/")
ok("確認コードの前は通信できない", ip.startswith("10.99.") and "LAN-OK" not in r, (ip, r))
code = mail("cli1", since)
if not code:
    ok("確認コードのメール", False, sh("ls -l /tmp/mail"))
verify("c1", code); r = curl("c1", "http://192.168.50.10/"); ok("確認コードの後は通信できる", "LAN-OK" in r, r); down("c1")

ok("一般ユーザーは使えない", "root で" in sh("runuser -u nobody -- /usr/sbin/monban_vpn_ctl user-list"))
r = sh(CTL + "client-file windows /tmp/w8.ps1; stat -c%a /tmp/w8.ps1; rm -f /tmp/w8.ps1"); ok("端末用のファイル", r.endswith("600"), r)
r = sh(CTL + "user-delete cli1 < /dev/null"); ok("確認なしでは消さない", "--yes" in r, r)
sh(CTL + "user-delete cli1 --yes"); ok("削除", "cli1" not in sh(CTL + "user-list"))
r = sh(CTL + "log -n 200"); ok("監査ログに root の操作が残る", any("user.deleted" in x and " root " in x for x in r.splitlines()), r[-300:])
name = "taro.yamada_1234567890.abcdefghijklmnopqrs" + "@" + "s.example.ac.jp"      # ちょうど 64 文字の長い名前
name = name.replace("@", "x" * (64 - len(name)) + "@")
r = sh(CTL + f"user-add {name} {name} --mfa off"); pw = re.search(r"パスワード: +(\S+)", r); ok("メールアドレスをユーザー名にできる", len(name) == 64 and pw, r)
ip = up("c1", name, pw[1] if pw else ""); time.sleep(3)
ok("64 文字のメールアドレスの名前で接続できる", "LAN-OK" in curl("c1", "http://192.168.50.10/"), ip)
rows = json.loads(sh(CTL + "session-list --json")); ok("接続の一覧に名前が全て出る", [x["user"] for x in rows] == [name], rows)
down("c1"); r = sh(CTL + f"user-delete {name} --yes; " + CTL + "user-list"); ok("その利用者を削除", name not in r, r)
finish()
