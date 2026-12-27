"""接続元の詳しい情報を集める (端末名、IKE SA、逆引きホスト名、認証ページを開いた端末)。"""
from __future__ import annotations

import ipaddress
import re
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Generic, TypeVar, cast

from . import distro, ops

T = TypeVar("T")

GROUP = 30322
SNAPLEN = 512
# 共通フレーズを知っている端末からしか届かないが、大量に送られても core が詰まらないようにする
RULE = f"limit rate 100/second burst 300 packets log group {GROUP} snaplen {SNAPLEN} queue-threshold 1"


def parse_hostname(packet: bytes) -> tuple[str, str] | None:
    """L2TP の接続要求 (SCCRQ) の IP パケットから、(接続元 IP, 端末名) を読む。違うものなら None。"""
    if len(packet) < 40 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    body = packet[(packet[0] & 15) * 4 + 8:]
    if len(body) < 20 or body[0] & 0xC8 != 0xC8 or body[1] & 15 != 2:       # 制御メッセージ、長さと番号あり、版 2
        return None
    body, kind, name = body[12:struct.unpack("!H", body[2:4])[0]], None, b""
    while len(body) >= 6:
        flags, vendor, attr = struct.unpack("!3H", body[:6])
        size = flags & 0x3FF
        if size < 6 or size > len(body):
            break
        if vendor == 0 and not flags & 0x4000:                              # 0x4000 は値が隠されている印
            if attr == 0:
                kind = body[6:size]
            elif attr == 7:
                name = body[6:size]
        body = body[size:]
    return (str(ipaddress.IPv4Address(packet[12:16])), clean_name(name)) if kind == b"\0\1" else None


def clean_name(raw: bytes) -> str:
    """端末の自己申告なので、表示を乱す文字を除いて短くする。日本語の Windows の文字コードも読む。"""
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        text = raw.decode("cp932", "replace")
    return "".join(c for c in text if c.isprintable()).strip()[:64]


class Names:
    """接続要求で届いた端末名。IPsec の接続ごとの mark で、どの VPN 接続のものかを特定する。"""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock, self.lock = clock, threading.Lock()
        self.seen: dict[int, tuple[str, str, float]] = {}       # mark -> (IP, 端末名, 時刻)。接続と結び付いたら時刻を 0 にする

    def add(self, packet: bytes, mark: int = 0) -> None:
        got = parse_hostname(packet)
        if got and mark:
            with self.lock:
                self.seen.pop(mark, None)
                self.seen[mark] = (*got, self.clock())
                while len(self.seen) > 5000:
                    del self.seen[next(iter(self.seen))]

    def by_mark(self, mark: int) -> str:
        """その接続の端末名。同じ IP から次に来る端末の候補にならないよう、済みの印を付ける。"""
        with self.lock:
            ip, name, _ = self.seen.get(mark, ("", "", 0))
            if ip:
                self.seen[mark] = ip, name, 0
            return name

    def guess(self, remote: str) -> str:
        """mark を調べ終わる前の見込み。直前の 1 分に同じ IP から来て、まだどの接続とも
        結び付いていない端末が 1 台だけなら、その名前。"""
        with self.lock:
            found = [mark for mark, (ip, _, ts) in self.seen.items() if ip == remote and ts > self.clock() - 60]
            if len({self.seen[mark][1] for mark in found}) != 1:
                return ""
            name = self.seen[found[0]][1]
            for mark in found:          # 数秒以内に来る次の端末の候補から外す。違っていれば by_mark が直す
                self.seen[mark] = remote, name, 0
            return name


def label(info: Mapping[str, Any], remote: str = "") -> str:
    """記録に付ける端末名。申告がない端末は、OS と端末側の IP で見分ける。"""
    if info.get("device_name"):
        return info["device_name"]
    inner = info.get("ike_id") or ""
    inner = inner if re.fullmatch(r"[0-9.]{7,15}", inner) and inner != remote else ""
    return (info.get("device", "").split(" / ")[0] or "名前なし") + (f" ({inner})" if inner else "")


class Shared(Generic[T]):
    """重い照会の結果を、同時に待っている全員で使う。

    100 人が一斉に接続しても、照会は人数分ではなく数回で済む。自分が頼むより前に始まった照会の結果は、
    自分の接続を含まないかもしれないので使わない。gather 秒だけ待つと、その間に来た人の分も 1 回にまとまる。
    """

    def __init__(self, func: Callable[[], T], gather: float = 0) -> None:
        self.func, self.gather, self.lock = func, gather, threading.Lock()
        self.began: float = 0
        self.value: T | None = None

    def __call__(self) -> T:
        asked = time.monotonic()
        with self.lock:
            if self.began < asked:
                self.began = 0          # 失敗したら次の人がやり直す
                time.sleep(self.gather)
                began = time.monotonic()
                self.value = self.func()
                self.began = began
            return cast(T, self.value)


def _run(*cmd: str) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True).stdout


def _read(path: str) -> str:
    with open(path) as f:
        return f.read()


def _flows() -> list[str]:
    """接続追跡のうち L2TP の行だけ。表は数万件になり得るので、全体は抱えない。"""
    if not distro.CONNTRACK:
        return _run("conntrack", "-L", "-p", "udp", "--reply-port-src", "1701").splitlines()
    with open(distro.CONNTRACK, "rb") as f:
        return [line.decode() for line in f if b" sport=1701 " in line]


def find_tunnel(text: str, ifname: str) -> int | None:
    """/proc/net/pppol2tp から、その ppp インターフェースの L2TP トンネル ID を得る。"""
    tunnel = None
    for line in text.splitlines():
        m = re.search(r"SESSION 'sess (\d+)/\d+'", line)
        if m:
            tunnel = int(m[1])
        elif line.split() == ["interface", ifname]:
            return tunnel
    return None


def find_mark(lines: Iterable[str], ip: str, port: int) -> int | None:
    """conntrack から、その L2TP の流れに付いた IPsec SA の mark を得る。"""
    for line in lines:
        if f" dst={ip} sport=1701 dport={port} " in line:
            m = re.search(r" mark=(\d+)", line)
            return int(m[1]) if m else None
    return None


def find_peer(text: str, tunnel: int) -> tuple[str, int] | None:
    """`ip l2tp show tunnel` から、そのトンネルの接続元 (IP, ポート) を得る。"""
    m = re.search(rf"^Tunnel {tunnel}, .*?(?=^Tunnel |\Z)", text, re.M | re.S)
    ip = m and re.search(r"From \S+ to (\d+\.\d+\.\d+\.\d+)", m[0])
    port = m and re.search(r"ports: \d+/(\d+)", m[0])
    return (ip[1], int(port[1])) if ip and port else None


tunnels = Shared(lambda: (_read("/proc/net/pppol2tp"), _run("ip", "l2tp", "show", "tunnel")))
associations = Shared(lambda: (_flows(), ops.request("sas")), gather=3)


def peer(ifname: str) -> tuple[str, int] | None:
    """ppp インターフェースの接続元 (IP, L2TP のポート)。端末の申告値は使わない。"""
    try:
        sessions, listing = tunnels()
    except (OSError, subprocess.SubprocessError):
        return None
    tunnel = find_tunnel(sessions, ifname)
    return find_peer(listing, tunnel) if tunnel is not None else None


def parse_sas(text: str, remote: str, mark: int | None = None) -> dict[str, Any]:
    """`swanctl --list-sas --raw` の出力から該当する IKE SA を選ぶ。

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

    def algs(sa: Mapping[str, str], *keys: str) -> str:
        return "/".join(sa[k] for k in keys if sa.get(k))
    info = {"port": ike.get("remote-port"), "ike_id": ike.get("remote-id"),
            "nat": ike.get("nat-remote") == "yes",
            "ike": algs(ike, "encr-alg", "encr-keysize", "integ-alg", "prf-alg", "dh-group"),
            "esp": algs(child, "encr-alg", "encr-keysize", "integ-alg")}
    if len(found) > 1:          # 同じ NAT の内側に複数端末。最新の SA を記録している
        info["same_address_connections"] = len(found)
    return {k: v for k, v in info.items() if v not in (None, "")}


def probe(remote: str, port: int | None = None) -> dict[str, Any]:
    """接続後に別スレッドで調べる。接続追跡の表は大きくなるので、認証の途中では読まない。"""
    info = {}
    try:
        flows, sas = associations()
        mark = find_mark(flows, remote, port) if port else None
        info = parse_sas(sas, remote, mark) | ({"mark": mark} if mark else {})
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        info["hostname"] = re.sub(r"[^A-Za-z0-9._-]", "?", socket.gethostbyaddr(remote)[0])[:253]
    except OSError:
        pass
    return info


def device(user_agent: str) -> str:
    """User-Agent から OS とブラウザを推定する (自己申告なので参考情報)。"""
    def first(table: Iterable[tuple[str, str]]) -> str:
        return next((name for key, name in table if key in user_agent), "")
    os_name = first((("Windows NT", "Windows"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS X", "macOS"),
                     ("Android", "Android"), ("Linux", "Linux")))
    browser = first((("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")))
    return " / ".join(x for x in (os_name, browser) if x)
