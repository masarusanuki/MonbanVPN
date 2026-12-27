"""更新試験: 公開中の版で接続したまま、新しいパッケージへ更新する。最後に削除も確かめる。引数: 新しいパッケージのパス"""
import re
import sys
import time

from lib import DEBIAN, PSK, curl, denials, down, finish, ok, sh, up

NEW, CTL = sys.argv[1], "monban_vpn_ctl "
UNITS = "strongswan monban_vpn_core monban_vpn_l2tp monban_vpn_portal monban_vpn_admin"
KEYS = "/etc/monban_vpn/master.key " + ("/etc/swanctl" if DEBIAN else "/etc/strongswan/swanctl") + "/conf.d/monban_vpn_secrets.conf"
VERSION = "dpkg-query -W -f '${Version}' monban-vpn" if DEBIAN else "rpm -q --qf '%{VERSION}' monban_vpn"


def add(user):
    return re.search(r"パスワード: +(\S+)", sh(CTL + f"user-add {user} {user}@example.jp --mfa off"))[1]


def lan(n):
    return any("LAN-OK" in curl(n, "http://192.168.50.10/") or time.sleep(1) for _ in range(5))


def console(n):
    return curl(n, "https://10.99.0.1:8443/login", "-k -o /dev/null -w %{http_code}")


def counts():
    q = "import sqlite3; c = sqlite3.connect('/var/lib/monban_vpn/monban_vpn.db')\n" \
        "print([c.execute('select count(*) from ' + t).fetchone()[0] for t in ('users', 'history', 'settings', 'events')])"
    return eval(sh(f'python3 -c "{q}"'))


def running():
    return sh(f"systemctl is-active {UNITS} | sort -u")


def confined():
    want = "monban_vpn_{} (enforce)" if DEBIAN else ":monban_vpn_{}_t:"
    got = {s: sh(f"tr -d '\\0' < /proc/$(systemctl show -P MainPID monban_vpn_{s})/attr/current") for s in ("core", "l2tp")}
    return all(want.format(s) in got[s] for s in got), got


old = sh(VERSION)
print("更新前の版:", old)
pw = add("seven")
ip = up("c1", "seven", pw)
ok("更新前に接続", ip.startswith("10.99.") and lan("c1"), (ip, sh("systemctl is-active strongswan monban_vpn_core monban_vpn_l2tp | xargs")))
before, keys, page = counts(), sh(f"cat {KEYS} | sha256sum"), console("c1")

log = sh(f"DEBIAN_FRONTEND=noninteractive apt-get -q install -y --no-install-recommends {NEW} </dev/null" if DEBIAN else f"rpm -U {NEW}", 300)
time.sleep(6)
new = sh(VERSION)
print("更新後の版:", new)
ok("新しい版に替わった", new != old and new in log + sh("rpm -qa monban_vpn"), log[-400:])
after = counts()
ok("利用者、履歴、設定を引き継ぐ", after[:3] == before[:3] and after[3] >= before[3], (before, after))
ok("鍵と共通フレーズを引き継ぐ", sh(f"cat {KEYS} | sha256sum") == keys)
ok("サービスが動いている", running() == "active", sh(f"systemctl is-active {UNITS} | xargs"))
bad = [u for u in sh("systemctl --failed --no-legend --plain | awk '{print $1}'").split() if "dnf-makecache" not in u]
ok("失敗したサービスがない", not bad, bad)
ok("core と l2tp は囲いの中", *confined())
ok("更新前からの接続で通信できる", lan("c1"))
ok("更新前からの接続で管理画面を開ける", console("c1") == page, (page, console("c1")))
sid = re.search(r"\b[0-9a-f]{16}\b", sh(CTL + "session-list"))
sh(CTL + f"session-drop {sid[0] if sid else '-'}")
time.sleep(4)
ok("更新前からの接続を切れる", sid and "LAN-OK" not in curl("c1", "http://192.168.50.10/"))
down("c1")
ok("l2tp を再起動しなくても、新しく接続できる", up("c2", "seven", pw).startswith("10.99.") and lan("c2"))
down("c2")
sh("systemctl restart monban_vpn_l2tp")
time.sleep(3)
ok("l2tp の再起動後も囲いの中", *confined())
ok("更新後に作った利用者で接続できる", up("c1", "eight", add("eight")).startswith("10.99.") and lan("c1"))
down("c1")
ok("共通フレーズを変えられる", "変更しました" in sh(f"echo '{PSK}' | {CTL} psk-set"))
if not DEBIAN:
    wrong = sh("restorecon -nvR /usr/libexec/monban_vpn /etc/monban_vpn /var/lib/monban_vpn /var/log/monban_vpn /run/monban_vpn")
    ok("ファイルのラベルに狂いがない", wrong == "", wrong)
ok("囲いに拒まれたものはない", denials() == [], denials()[-3:])

log = sh("dpkg -r monban-vpn" if DEBIAN else "rpm -e monban_vpn", 120)
left = sh("systemctl --failed --no-legend --plain | grep monban_vpn; systemctl list-unit-files --no-legend | grep monban_vpn")
ok("削除しても、失敗したサービスや設定の残りがない", left == "", (left, log[-300:]))
ok("削除しても、データと鍵は残る", counts()[0] == 2 and sh("test -s /etc/monban_vpn/master.key && echo yes") == "yes")
finish()
