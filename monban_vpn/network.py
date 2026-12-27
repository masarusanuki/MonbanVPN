"""管理画面で設定するアドレス割り当てと到達範囲。検証と pppd/xl2tpd 設定の生成。"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from .config import Config

DEFAULTS: dict[str, Any] = {
    "server_address": "", "public_ip": "", "address_mode": "local", "lan_iface": "", "pool": "10.99.0.0/24", "gateway_ip": "10.99.0.1",
    "range_start": "10.99.0.10", "range_end": "10.99.0.250", "dns1": "", "dns2": "",
    "allowed_networks": "0.0.0.0/0", "denied_networks": "",
    "masquerade": True, "mtu": 1350, "client_to_client": False, "log_connections": True,
}


@dataclass(frozen=True)
class Network:
    server_address: str
    public_ip: ipaddress.IPv4Address | None     # ルーターの NAT の内側に置く場合の、ルーターのグローバル IP
    pool: ipaddress.IPv4Network
    gateway_ip: ipaddress.IPv4Address
    range_start: ipaddress.IPv4Address
    range_end: ipaddress.IPv4Address
    dns: tuple[ipaddress.IPv4Address, ...]
    allowed_networks: tuple[ipaddress.IPv4Network, ...]
    denied_networks: tuple[ipaddress.IPv4Network, ...]
    masquerade: bool
    client_to_client: bool
    log_connections: bool
    mtu: int
    address_mode: str           # local = このサーバーが発行 / dhcp = LAN の DHCP サーバーから取得
    lan_iface: str
    lan_network: ipaddress.IPv4Network | None = None
    lan_ip: ipaddress.IPv4Address | None = None

    @property
    def dhcp(self) -> bool:
        return self.address_mode == "dhcp"

    def client_network(self) -> ipaddress.IPv4Network:
        """端末に割り当てる IP が属するネットワーク。"""
        return self.lan_network if self.dhcp and self.lan_network else self.pool

    def dynamic_ips(self) -> Iterator[str]:
        for n in range(int(self.range_start), int(self.range_end) + 1):
            ip = ipaddress.IPv4Address(n)
            if ip != self.gateway_ip:
                yield str(ip)

    def usable(self, ip: str | ipaddress.IPv4Address) -> bool:
        ip = ipaddress.IPv4Address(ip)
        return ip in self.pool and ip not in (self.gateway_ip, self.pool.network_address,
                                              self.pool.broadcast_address)


def _addr(value: object, label: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(str(value).strip())
    except ValueError:
        raise ValueError(f"{label} は IPv4 アドレスで指定してください") from None


def parse_nets(value: object, label: str) -> tuple[ipaddress.IPv4Network, ...]:
    items = [v for v in re.split(r"[\s,]+", str(value).strip()) if v]
    if len(items) > 100:
        raise ValueError(f"{label} が多すぎます")
    try:
        nets = [ipaddress.IPv4Network(v) for v in items]
    except ValueError:
        raise ValueError(f"{label} は 192.168.1.0/24 のような形式で指定してください") from None
    return tuple(ipaddress.collapse_addresses(nets))


def parse(raw: dict[str, Any], interfaces: list[dict[str, str]] | None = None) -> Network:
    raw = DEFAULTS | raw
    server = str(raw["server_address"]).strip()
    if server and not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z", server):
        raise ValueError("サーバーアドレスは FQDN か IPv4 アドレスで指定してください")
    public = _addr(raw["public_ip"], "ルーターのグローバル IP") if str(raw["public_ip"]).strip() else None
    if public and (public.is_multicast or public.is_loopback or public.is_unspecified or public.is_reserved):
        raise ValueError("ルーターのグローバル IP が正しくありません")
    try:
        pool = ipaddress.IPv4Network(str(raw["pool"]).strip())
    except ValueError:
        raise ValueError("VPN アドレス帯は 10.99.0.0/24 のような形式で指定してください") from None
    if not 16 <= pool.prefixlen <= 29 or not pool.is_private:
        raise ValueError("VPN アドレス帯は /16〜/29 のプライベートアドレスにしてください")
    try:
        mtu = int(raw["mtu"])
    except (TypeError, ValueError):
        mtu = 0
    if not 1280 <= mtu <= 1400:
        raise ValueError("MTU は 1280〜1400 で指定してください")
    mode = raw["address_mode"]
    lan: tuple[ipaddress.IPv4Network, ipaddress.IPv4Address] | tuple[None, None] = (None, None)
    if mode not in ("local", "dhcp"):
        raise ValueError("アドレスの割り当て方法が不正です")
    if mode == "dhcp":
        found = [i for i in (host_interfaces() if interfaces is None else interfaces)
                 if i["ifname"] == raw["lan_iface"]]
        if not found:
            raise ValueError("DHCP で使う LAN 側インターフェースを選んでください")
        lan = (ipaddress.IPv4Interface(found[0]["address"]).network,
               ipaddress.IPv4Interface(found[0]["address"]).ip)
    net = Network(
        server, public, pool, _addr(raw["gateway_ip"], "ゲートウェイ IP"),
        _addr(raw["range_start"], "割り当て開始"), _addr(raw["range_end"], "割り当て終了"),
        tuple(_addr(raw[k], "DNS サーバー") for k in ("dns1", "dns2") if str(raw[k]).strip()),
        parse_nets(raw["allowed_networks"], "接続を許可する宛先"),
        parse_nets(raw["denied_networks"], "接続を拒否する宛先"),
        bool(raw["masquerade"]), bool(raw["client_to_client"]), bool(raw["log_connections"]), mtu, mode, str(raw["lan_iface"]) if mode == "dhcp" else "", *lan)
    ends = (pool.network_address, pool.broadcast_address)
    if net.gateway_ip not in pool or net.gateway_ip in ends:
        raise ValueError("ゲートウェイ IP は VPN アドレス帯の中から選んでください")
    if not (net.usable(net.range_start) or net.range_start == net.gateway_ip) \
            or not net.usable(net.range_end) or net.range_start > net.range_end:
        raise ValueError("割り当て範囲が VPN アドレス帯に収まっていません")
    if not net.allowed_networks:
        raise ValueError("接続を許可する宛先を 1 つ以上指定してください")
    if any(d in pool for d in net.dns):
        raise ValueError("DNS サーバーに VPN アドレス帯の中の IP は使えません")
    return net


def host_interfaces() -> list[dict[str, str]]:
    """サーバーの IPv4 インターフェース一覧。"""
    out = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True,
                         check=True, timeout=5).stdout
    return [{"ifname": link["ifname"], "address": f"{a['local']}/{a['prefixlen']}"}
            for link in json.loads(out) if not link["ifname"].startswith("ppp") and link["ifname"] != "lo"
            for a in link.get("addr_info", []) if "local" in a]


def counters(ifname: str, ifindex: int) -> tuple[int, int] | None:
    """ppp インターフェースの通信量 (利用者から見た上り, 下り)。番号が使い回されていたら None。"""
    try:
        base = f"/sys/class/net/{ifname}/"
        with open(base + "ifindex") as i, open(base + "statistics/rx_bytes") as r, open(base + "statistics/tx_bytes") as t:
            return (int(r.read()), int(t.read())) if int(i.read()) == ifindex else None
    except (OSError, ValueError):
        return None


def apply_public_ip(net: Network) -> None:
    """ルーターのグローバル IP をサーバー自身も持つ。

    Windows は、NAT の内側にあるサーバーへは標準設定で接続できない。nftables でルーターの NAT を打ち消し、
    IPsec からはグローバル IP で直接受けたように見せることで、端末の設定変更を不要にする。
    """
    out = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", "lo"], capture_output=True, text=True,
                         check=True, timeout=5).stdout
    have = {a["local"] for link in json.loads(out) for a in link.get("addr_info", []) if a.get("label") == "lo:vpn-public"}
    want = {str(net.public_ip)} if net.public_ip else set()
    for ip in have - want:
        subprocess.run(["ip", "addr", "del", ip + "/32", "dev", "lo"], capture_output=True, timeout=5)
    for ip in want - have:
        subprocess.run(["ip", "addr", "add", ip + "/32", "dev", "lo", "label", "lo:vpn-public"], check=True,
                       capture_output=True, timeout=5)


def write_l2tp(net: Network, cfg: Config) -> None:
    """xl2tpd と pppd の設定を /run に生成する。IP は RADIUS 応答で core が割り当てる。"""
    d = os.path.join(cfg.run_dir, "l2tp")
    os.makedirs(d, mode=0o700, exist_ok=True)
    # 返事の送信元がグローバル IP でないと IPsec の対象から外れる
    listen = f"listen-addr = {net.public_ip}\n" if net.public_ip else ""
    files = {
        "xl2tpd.conf": f"""[global]
port = 1701
{listen}access control = no
auth file = {d}/l2tp-secrets

[lns default]
assign ip = no
local ip = {net.gateway_ip}
require authentication = yes
refuse pap = yes
name = monban_vpn
ppp debug = no
pppoptfile = {d}/ppp-options
length bit = yes
""",
        "l2tp-secrets": "",
        "ppp-options": "\n".join([
            "name monban_vpn", "auth",
            "refuse-pap", "refuse-chap", "refuse-mschap", "refuse-eap", "require-mschap-v2",
            "noccp",        # IPsec の内側で MPPE の二重暗号化や圧縮をしない (速度のため)
            "novj", "novjccomp", "noipv6", "nodefaultroute", "noproxyarp", "nodetach",
            f"mtu {net.mtu}", f"mru {net.mtu}", "lcp-echo-interval 30", "lcp-echo-failure 4", "hide-password",
            *(f"ms-dns {d}" for d in net.dns),
            "plugin radius.so", f"radius-config-file {cfg.etc_dir}/radius/radiusclient.conf",
            "ip-up-script /usr/libexec/monban_vpn/ip-up", "ip-down-script /usr/libexec/monban_vpn/ip-down",
        ]) + "\n",
    }
    for name, text in files.items():
        tmp = os.path.join(d, name + ".tmp")
        # xl2tpd も書ける場所。先に置かれたリンクをたどって、別のファイルを書き換えない
        if os.path.lexists(tmp):
            os.unlink(tmp)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(text)
        os.replace(tmp, os.path.join(d, name))
