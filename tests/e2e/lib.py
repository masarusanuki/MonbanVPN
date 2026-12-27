"""結合テストの共通部品。"""
import concurrent.futures as cf
import os, re, subprocess, time

PW, ADMIN = "Correct-Horse-9", "Admin-Battery-77"
A = "https://192.168.50.1:8443"
fails = []


def sh(cmd, t=60):
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=t)
    return (r.stdout + r.stderr).strip()


def ok(name, cond, info=""):
    if not cond:
        fails.append(name)
    print(("OK   " if cond else "FAIL ") + name + ("" if cond else f"   <<{str(info)[:400]}>>"), flush=True)


def ui(path, data=None):
    q = " ".join(f"--data-urlencode '{k}={v}'" for k, v in (data or {}).items())
    o = f"-H 'Origin: {A}' {q}" if data is not None else ""
    return sh(f"ip netns exec lan curl -sk -m 20 -b /tmp/jar -c /tmp/jar {o} -w '\\nHTTP=%{{http_code}}' '{A}{path}'")


def post(path, data):
    csrf = re.search(r'name="csrf" value="([^"]+)"', ui("/login/code") if path == "/login/code" else ui("/network"))
    if path.startswith("/users"):
        data = {"admin_password": "Admin-Battery-77"} | data
    return ui(path, data | {"csrf": csrf[1]})


def retry(n, start):
    """端末役をつなぐ。混み合って間に合わなかったときだけ、1 度やり直す (認証の失敗はやり直さない)。"""
    out = start()
    if out == "timeout":
        sh(f"bash /root/e2e/client.sh down {n}")
        # 認証だけ済んで ppp が来なかったときは、アドレスの予約が残る。
        # その予約は「認証の途中」とみなされる 20 秒を過ぎるまで譲られないので、それより長く待つ
        time.sleep(22)
        out = start()
    return out


def up(n, user, pw=PW, psk=None, ike="", esp=""):
    return retry(n, lambda: sh(f"bash /root/e2e/client.sh up {n} {user} '{pw}' '{psk or PSK}' '{ike}' '{esp}'").splitlines()[-1])


def down(*names):
    with cf.ThreadPoolExecutor() as ex:
        list(ex.map(lambda n: sh(f"bash /root/e2e/client.sh down {n}"), names))


def curl(n, url, extra=""):
    return sh(f"ip netns exec {n} curl -s -m 5 {extra} '{url}'")


def mail(user, since):
    """確認コードのメールを待つ。接続をやり直した分も待てるように、長めに取る。"""
    for _ in range(150):
        try:
            if os.path.getmtime(f"/tmp/mail/{user}") > since:
                return re.search(r"^    (\S+)$", open(f"/tmp/mail/{user}").read(), re.M)[1]
        except FileNotFoundError:
            pass
        time.sleep(.3)
    return ""


def verify(n, code, gw="10.99.0.1"):
    return curl(n, f"http://{gw}/verify", f"-H 'Origin: http://{gw}' -A 'Mozilla/5.0 (Windows NT 10.0) Edg/1' -d code={code} -w '%{{http_code}}' -o /dev/null")


DEBIAN = os.path.exists("/etc/debian_version")
SWANCTL = "/etc/swanctl" if DEBIAN else "/etc/strongswan/swanctl"
FLOWS = "conntrack -L 2>/dev/null" if DEBIAN else "cat /proc/net/nf_conntrack"     # 接続追跡の一覧を出すコマンド
PSK = re.search(r'secret = "(.*)"', open(SWANCTL + "/conf.d/monban_vpn_secrets.conf").read())[1]


def denials():
    """白紙から設定した後に、囲いが拒んだ記録。SELinux は auditd があれば、そのファイルに出る。"""
    began = int(sh("stat -c %W /var/lib/monban_vpn/monban_vpn.db"))
    text = sh(f"journalctl -k --since @{began} --no-pager -o cat" + ("" if DEBIAN else "; cat /var/log/audit/audit.log 2>/dev/null"))
    found = []
    for line in text.splitlines():
        at = re.search(r"audit\((\d+)", line)
        if at and int(at[1]) >= began and (
                ('apparmor="DENIED"' in line and "monban_vpn_" in line)
                or ("avc:  denied" in line and "permissive=1" not in line and re.search("scontext=[^ ]*:monban_vpn_(core|l2tp)_t:", line))):
            found.append(line)
    return found


def login():
    code = sh("monban_vpn_ctl admin-code boss")
    ui("/login", {"name": "boss", "password": ADMIN})
    return post("/login/code", {"code": code})


def finish():
    print("失敗:", len(fails), fails)
