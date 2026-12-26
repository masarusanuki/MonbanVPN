"""接続元の詳しい情報を集める (IKE SA、逆引きホスト名、認証ページを開いた端末)。"""
import re
import socket
import subprocess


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


def find_mark(text, ip, port):
    """conntrack から、その L2TP の流れに付いた IPsec SA の mark を得る。"""
    for line in text.splitlines():
        if f" dst={ip} sport=1701 dport={port} " in line:
            m = re.search(r" mark=(\d+)", line)
            return int(m[1]) if m else None
    return None


def peer(ifname):
    """ppp インターフェースの接続元 (IP, IPsec の mark)。端末の申告値は使わない。"""
    try:
        with open("/proc/net/pppol2tp") as f:
            tunnel = find_tunnel(f.read(), ifname)
        if tunnel is None:
            return None
        out = subprocess.run(["ip", "l2tp", "show", "tunnel", "tunnel_id", str(tunnel)],
                             capture_output=True, text=True, timeout=5, check=True).stdout
        # 指定した以外のトンネルも出力されることがあるので、番号が一致する部分だけを見る
        out = re.search(rf"^Tunnel {tunnel}, .*?(?=^Tunnel |\Z)", out, re.M | re.S)[0]
        ip = re.search(r"From \S+ to (\d+\.\d+\.\d+\.\d+)", out)[1]
        port = re.search(r"ports: \d+/(\d+)", out)[1]
    except (OSError, subprocess.SubprocessError, TypeError):
        return None
    try:
        with open("/proc/net/nf_conntrack") as f:
            return ip, find_mark(f.read(), ip, port)
    except OSError:
        return ip, None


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


def probe(remote, mark=None):
    info = {}
    try:
        out = subprocess.run(["swanctl", "--list-sas", "--raw"], capture_output=True, text=True, timeout=10)
        info = parse_sas(out.stdout, remote, mark)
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
