"""接続元の詳しい情報を集める (IKE SA、逆引きホスト名、認証ページを開いた端末)。"""
import re
import socket
import subprocess
import threading
import time


class Shared:
    """重い照会の結果を、同時に待っている全員で使う。

    100 人が一斉に接続しても、照会は人数分ではなく数回で済む。自分が頼むより前に始まった照会の結果は、
    自分の接続を含まないかもしれないので使わない。gather 秒だけ待つと、その間に来た人の分も 1 回にまとまる。
    """

    def __init__(self, func, gather=0):
        self.func, self.gather, self.lock, self.began, self.value = func, gather, threading.Lock(), 0, None

    def __call__(self):
        asked = time.monotonic()
        with self.lock:
            if self.began < asked:
                self.began = 0          # 失敗したら次の人がやり直す
                time.sleep(self.gather)
                began = time.monotonic()
                self.value = self.func()
                self.began = began
            return self.value


def _run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True).stdout


def _read(path):
    with open(path) as f:
        return f.read()


def _flows():
    """接続追跡のうち L2TP の行だけ。表は数万件になり得るので、認証を妨げないよう別のプロセスで絞り込む。"""
    return _run("sed", "-n", "/ sport=1701 /p", "/proc/net/nf_conntrack").splitlines()


def find_tunnel(text, ifname):
    """/proc/net/pppol2tp から、その ppp インターフェースの L2TP トンネル ID を得る。"""
    tunnel = None
    for line in text.splitlines():
        m = re.search(r"SESSION 'sess (\d+)/\d+'", line)
        if m:
            tunnel = int(m[1])
        elif line.split() == ["interface", ifname]:
            return tunnel
    return None


def find_mark(lines, ip, port):
    """conntrack から、その L2TP の流れに付いた IPsec SA の mark を得る。"""
    for line in lines:
        if f" dst={ip} sport=1701 dport={port} " in line:
            m = re.search(r" mark=(\d+)", line)
            return int(m[1]) if m else None
    return None


def find_peer(text, tunnel):
    """`ip l2tp show tunnel` から、そのトンネルの接続元 (IP, ポート) を得る。"""
    m = re.search(rf"^Tunnel {tunnel}, .*?(?=^Tunnel |\Z)", text, re.M | re.S)
    ip = m and re.search(r"From \S+ to (\d+\.\d+\.\d+\.\d+)", m[0])
    port = m and re.search(r"ports: \d+/(\d+)", m[0])
    return (ip[1], int(port[1])) if ip and port else None


tunnels = Shared(lambda: (_read("/proc/net/pppol2tp"), _run("ip", "l2tp", "show", "tunnel")))
associations = Shared(lambda: (_flows(), _run("swanctl", "--list-sas", "--raw")), gather=3)


def peer(ifname):
    """ppp インターフェースの接続元 (IP, L2TP のポート)。端末の申告値は使わない。"""
    try:
        sessions, listing = tunnels()
    except (OSError, subprocess.SubprocessError):
        return None
    tunnel = find_tunnel(sessions, ifname)
    return find_peer(listing, tunnel) if tunnel is not None else None


def parse_sas(text, remote, mark=None):
    """`swanctl --list-sas --raw` から該当する IKE SA を選ぶ。

    mark が分かれば SA を一意に特定できる。なければ接続元 IP が一致する最新のもの。
    """
    found = []
    for line in text.splitlines():
        if not line.startswith("list-sa event"):
            continue
        ike = dict(re.findall(r"([a-z0-9-]+)=([^\s{}\[\]]*)", line.split("child-sas {")[0]))
        if ike.get("remote-host") == remote and ike.get("state") == "ESTABLISHED":
            child = dict(re.findall(r"([a-z0-9-]+)=([^\s{}\[\]]*)", line.partition("child-sas {")[2]))
            if mark and int(child.get("mark-in", "0"), 16) == mark:
                found = [(0, ike, child)]
                break
            found.append((int(ike.get("uniqueid", 0)), ike, child))
    if not found:
        return {}
    _, ike, child = max(found, key=lambda x: x[0])

    def algs(sa, *keys):
        return "/".join(sa[k] for k in keys if sa.get(k))
    info = {"port": ike.get("remote-port"), "ike_id": ike.get("remote-id"),
            "nat": ike.get("nat-remote") == "yes",
            "ike": algs(ike, "encr-alg", "encr-keysize", "integ-alg", "prf-alg", "dh-group"),
            "esp": algs(child, "encr-alg", "encr-keysize", "integ-alg")}
    if len(found) > 1:          # 同じ NAT の内側に複数端末。最新の SA を記録している
        info["same_address_connections"] = len(found)
    return {k: v for k, v in info.items() if v not in (None, "")}


def probe(remote, port=None):
    """接続後に別スレッドで調べる。接続追跡の表は大きくなるので、認証の途中では読まない。"""
    info = {}
    try:
        flows, sas = associations()
        info = parse_sas(sas, remote, find_mark(flows, remote, port) if port else None)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        info["hostname"] = re.sub(r"[^A-Za-z0-9._-]", "?", socket.gethostbyaddr(remote)[0])[:253]
    except OSError:
        pass
    return info


def device(user_agent):
    """User-Agent から OS とブラウザを推定する (自己申告なので参考情報)。"""
    def first(table):
        return next((name for key, name in table if key in user_agent), "")
    os_name = first((("Windows NT", "Windows"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS X", "macOS"),
                     ("Android", "Android"), ("Linux", "Linux")))
    browser = first((("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")))
    return " / ".join(x for x in (os_name, browser) if x)
