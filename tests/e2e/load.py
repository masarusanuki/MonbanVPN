"""負荷試験: 100 人が一斉に接続する。半分は同じ NAT の内側、半分は多要素認証あり。

サーバー側のサービスは CPU 2 個 (0, 1) に限定する。端末役は残りの CPU で動かす。
"""
import concurrent.futures as cf
import os
import re
import sys
import time

from lib import A, FLOWS, PSK, curl, finish, login, ok, post, sh, ui, verify

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
UNITS = "strongswan monban_vpn_core monban_vpn_l2tp monban_vpn_portal monban_vpn_admin"
names = [f"v{i}" for i in range(N)]
mfa = {n for i, n in enumerate(names) if i % 2}
env = "PATH=/usr/sbin:/usr/bin GATE=/run/gate PATIENCE=100 POLLS=250 taskset -c 2-$(($(nproc)-1))"


def each(func, items=names, workers=None):
    with cf.ThreadPoolExecutor(workers or max(1, len(items))) as ex:
        return dict(zip(items, ex.map(func, items), strict=False))


def usage(unit):
    v = dict(x.split("=") for x in sh(f"systemctl show {unit} -p MemoryCurrent -p CPUUsageNSec").split())
    return int(v["MemoryCurrent"]) / 1048576, int(v["CPUUsageNSec"]) / 1e9


def total():
    return [sum(x) for x in zip(*(usage(u) for u in UNITS.split()), strict=False)]


def story(n):
    """失敗した端末について、端末側とサーバー側で何が起きていたか。"""
    return sh(f"date +%T; tail -1 /run/cl-{n}/init.log; grep -vE '^(Overr|PPPoL)' /run/cl-{n}/ppp.log | tail -6; tail -4 /run/cl-{n}/xl.log; "
              f"journalctl -u monban_vpn_core --since '-5min' --no-pager | grep '\"actor\": \"{n}\"' | grep -oE '^.{{15}}|kind[^,]*|reason[^,}}]*' | paste -sd' '; "
              f"P=$(swanctl --list-sas --raw | grep 'remote-id=10.0.0.{100 + int(n[1:])} ' | grep -o 'mark-in=[0-9a-f]*' | cut -d= -f2); echo mark $P; "
              "for m in $P; do " + FLOWS + " | grep mark=$((16#$m)); done; pgrep -c pppd")


def twins():
    """xl2tpd が同じトンネル番号を割り当てた端末。xl2tpd の制約で、つなぎ直すと直る。"""
    log = sh("journalctl -u monban_vpn_l2tp --since '-6min' --no-pager | grep -oE 'Connection established.*Local: [0-9]+' | grep -oE '[0-9]+$' | sort | uniq -d").split()
    ids = {n: sh(f"grep -oE 'Remote: [0-9]+ .ref' /run/cl-{n}/xl.log | grep -oE '[0-9]+' | tail -1") for n in names}
    return {n for n, i in ids.items() if i and i in log}


def reach(items):
    """社内へ届くか。トンネル番号が重なった端末だけ、1 回つなぎ直す。"""
    test = lambda n: curl(n, "http://192.168.50.10/", "--retry 3 --retry-all-errors")
    out = each(test, items, 20)
    lost = [n for n, x in out.items() if "LAN-OK" not in x]
    for n in lost:
        print(n, story(n), flush=True)
    again = sorted(set(lost) & twins()) if lost else []
    if again:
        print("     トンネル番号の重複でつなぎ直した端末:", again, flush=True)
        each(dial, again); time.sleep(3); out |= each(test, again)
    return out


def dial(n, tries=2):
    for t in range(tries):
        out = sh(f"{env} bash /root/e2e/client.sh up {n} {n} Correct-Horse-9 '{PSK}'", 400).splitlines()[-1]
        if out.startswith("10.99."):
            return out, t, time.time()
        print(f"     {n} の {t + 1} 回目: {out}\n{story(n)}", flush=True)
    return out, t, time.time()


def round_(title, limit):
    sh("rm -f /run/gate /run/cl-v*/ready")
    with cf.ThreadPoolExecutor(N) as ex:
        jobs = {n: ex.submit(dial, n) for n in names}
        while int(sh("ls /run/cl-v*/ready 2>/dev/null | wc -l")) < N:
            time.sleep(1)
        before = total()[1]
        began = time.time(); open("/run/gate", "w").close()
        out = {n: j.result() for n, j in jobs.items()}
    bad = {n: o[0] for n, o in out.items() if not o[0].startswith("10.99.")}
    took = sorted(o[2] - began for o in out.values())
    ok(f"{title}: {N} 人全員が接続", not bad, bad)
    ok(f"{title}: IP の重複なし", len({o[0] for o in out.values()}) == N)
    ok(f"{title}: {limit} 秒以内", took[-1] < limit, took[-1])
    print(f"     中央値 {took[N // 2]:.0f} 秒、最後 {took[-1]:.0f} 秒、やり直し {sum(o[1] for o in out.values())} 人、サーバーの CPU {total()[1] - before:.0f} 秒", flush=True)
    if bad:         # 原因を調べるための記録
        print(sh(f"tail -3 /run/cl-{next(iter(bad))}/init.log; journalctl -t pppd --since '-5min' --no-pager | grep -c 'no reply from RADIUS'; "
                 "journalctl -u monban_vpn_core --since '-5min' --no-pager | grep -oE 'vpn.(rejected|locked|auth_failed).*reason[^,}]*' | cut -c1-20 | sort | uniq -c"), flush=True)
    return began


# --- 準備 ---
login()
r = post("/network", {"before_code": "internet", "server_address": "203.0.113.1", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1", "range_start": "10.99.0.10",
     "range_end": "10.99.0.250", "dns1": "192.168.50.10", "allowed_networks": "0.0.0.0/0", "mtu": "1350", "masquerade": "on",
     "log_connections": "on", "password": "Admin-Battery-77"})
r = post("/mail", {"smtp_host": "192.168.50.10", "smtp_port": "465", "smtp_security": "tls", "smtp_from": "vpn@example.jp", "password": "Admin-Battery-77"})
csrf = re.search(r'name="csrf" value="([^"]+)"', ui("/network"))[1]
def create(n):
    """ui() は cookie のファイルを書き換えるので、並行して呼ばない。"""
    q = {"csrf": csrf, "name": n, "email": f"{n}@example.jp", "password": "Correct-Horse-9", "admin_password": "Admin-Battery-77", "enabled": "on", "max_sessions": "1"}
    q |= {"mfa": "on"} if n in mfa else {}
    args = " ".join(f"--data-urlencode '{k}={v}'" for k, v in q.items())
    return sh(f"ip netns exec lan curl -sk -m 60 -b /tmp/jar -H 'Origin: {A}' {args} '{A}/users/new'")


r = each(create, workers=4)
ok(f"利用者 {N} 人を登録", all("ユーザーを作成しました" in x for x in r.values()), [n for n, x in r.items() if "作成しました" not in x])
sh("; ".join(f"ip netns del {n} 2>/dev/null; ip netns add {n}; ip -n {n} link set lo up; " + (
    f"ip link add q{i} netns nat type veth peer name eth0 netns {n}; ip -n nat link set q{i} master br0 up; ip -n {n} link set eth0 up; "
    f"ip -n {n} addr add 10.0.0.{100 + i}/24 dev eth0; ip -n {n} route add 203.0.113.1 via 10.0.0.1" if i < N // 2 else
    f"ip link add q{i} type veth peer name eth0 netns {n}; ip link set q{i} master wan0 up; ip -n {n} link set eth0 up; "
    f"ip -n {n} addr add 203.0.113.{100 + i}/24 dev eth0") for i, n in enumerate(names)), 300)
for u in UNITS.split():
    sh(f"systemctl set-property --runtime {u} AllowedCPUs=0-1")

# --- 一斉接続 ---
began = round_("一斉接続", 180)
time.sleep(2)           # 接続の登録が済むまでの一瞬 (約 0.3 秒) は、わざと遮断している
free = reach([n for n in names if n not in mfa])
ok("多要素認証なしの全員が社内へ届く", all("LAN-OK" in x for x in free.values()), [n for n, x in free.items() if "LAN-OK" not in x])
held = each(lambda n: curl(n, "http://192.168.50.10/", "-m 3"), sorted(mfa), 20)
ok("コード入力前は全員が遮断される", not any("LAN-OK" in x for x in held.values()))


def code(n):
    for _ in range(300):
        try:
            if os.path.getmtime(f"/tmp/mail/{n}") > began:
                return re.search(r"^    (\S+)$", open(f"/tmp/mail/{n}").read(), re.M)[1]
        except FileNotFoundError:
            pass
        time.sleep(1)
    return ""


codes = each(code, sorted(mfa)); ok("同時 3 接続までのメールサーバーでも全員にコードが届く", all(codes.values()), [n for n, c in codes.items() if not c])
print(f"     メールサーバーが断った回数 {sh('cat /tmp/smtp-busy 2>/dev/null') or 0}", flush=True)
done = each(lambda n: verify(n, codes[n]), sorted(mfa), 20); ok("全員のコードが通る", all(x in ("200", "303", "302") for x in done.values()), done)
free = each(lambda n: curl(n, "http://192.168.50.10/", "--retry 3 --retry-all-errors"), workers=20)
ok(f"{N} 人全員が社内へ届く", all("LAN-OK" in x for x in free.values()), [n for n, x in free.items() if "LAN-OK" not in x])

# --- 通信中 ---
mem, _ = total(); print(f"     サーバーのサービスのメモリー {mem:.0f} MB", flush=True)
ok("サービスのメモリーは 1.5 GB 未満", mem < 1536, mem)
c0 = usage("monban_vpn_core")[1]; time.sleep(30); print(f"     通信がないときの core の CPU {(usage('monban_vpn_core')[1] - c0) / 30 * 100:.0f}% (1 コア比)", flush=True)
big = [n for n in names if n in ("v0", "v1", f"v{N - 1}")]
got = each(lambda n: curl(n, "http://192.168.50.10/big", "-m 60 -o /dev/null -w '%{size_download}'"), big)
ok("5 MB を受信", set(got.values()) == {"5000000"}, got)
sh("systemctl kill -s KILL monban_vpn_core", 20); time.sleep(12)
free = each(lambda n: curl(n, "http://192.168.50.10/", "--retry 3 --retry-all-errors"), workers=20)
ok("core が落ちても全員の通信が続く", all("LAN-OK" in x for x in free.values()), [n for n, x in free.items() if "LAN-OK" not in x])
login(); time.sleep(8)
rows = {x.split(",")[1]: int(x.strip().split(",")[4]) for x in ui("/usage?format=csv").splitlines() if ",v" in x}
# 再送も通信量に入るので、ファイルの大きさではなく、端末側のカーネルが数えた受信量と比べる。
# 端末側の IPsec が順番の入れ替わりで捨てた分 (1 個 1280 バイト) は、サーバーが送った量には入る
lost = {n: int(sh(f"ip netns exec {n} grep XfrmInStateSeqError /proc/net/xfrm_stat").split()[1]) for n in big}
real = {n: int(sh(f"ip netns exec {n} grep ppp /proc/net/dev").split()[1]) + lost[n] * 1280 for n in big}
ok("通信量の集計が端末側の値と合う (誤差 3% 以内)", all(real[n] > 5_000_000 and abs(rows.get(n, 0) / real[n] - 1) < .03 for n in big), ({n: rows.get(n) for n in big}, real))
print("     サーバーの集計、端末側、端末側が捨てた数", {n: (rows.get(n), real[n], lost[n]) for n in big}, flush=True)
page = ui("/"); ok("接続状況に全員が出る", page.count('class="tag ok"') == N, page.count('class="tag ok"'))
ok("pppd とセッションの数が一致", int(sh("pgrep -c -f '[p]ppd.*ppp-options'")) == N, sh("pgrep -c pppd"))

# --- 接続追跡を 5 万件まで増やして、全員が一斉につなぎ直す ---
sh("""ip netns exec v0 python3 -c '
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i in range(50000):
    s.sendto(b"x",("192.168.50.%d"%(10+i%2),1024+i//2))
    if i%200==0: time.sleep(.05)'""", 200)
print("     接続追跡", sh("sysctl -n net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max").split(), flush=True)
sh("rm -f /tmp/mail/*"); round_("一斉再接続", 180)
free = reach([n for n in names if n not in mfa])
ok("再接続後も通信できる", all("LAN-OK" in x for x in free.values()), [n for n, x in free.items() if "LAN-OK" not in x])
log = sh("journalctl -k --no-pager | grep -ciE 'out of memory|table full'"); ok("メモリー不足と接続追跡のあふれなし", log == "0", log)
log = sh("journalctl -u monban_vpn_core --since '-20min' --no-pager | grep -c 'traffic.lost'"); ok("通信記録の取りこぼしなし", log == "0", log)
finish()
