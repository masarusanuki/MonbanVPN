"""nftables の専用テーブル `inet monban_vpn`。

方針: ppp から来る通信は `authorized` に載るまで社内へ通さない。インターネットへは、設定に従って通す
(確認コードのメールを同じ端末で読めるように)。
core が停止してもテーブルは残すため、障害時は「新規は通れない」側に倒れる。
"""
from __future__ import annotations

import logging
import os
import pwd
import socket
import struct
import subprocess
from collections.abc import Callable, Iterable, Mapping
import ipaddress
from ipaddress import IPv4Network
from typing import Any, cast

from . import distro, origin, proxy, radius, traffic, wpad
from .config import CAPTIVE_DNS, PORTAL_HTTP
from .access import Access
from .config import Config
from .network import Network, host_routes

log = logging.getLogger("monban_vpn")

Pairs = Iterable[tuple[str, str]]       # (インターフェース, IP)

TABLE = "inet monban_vpn"


def _elements(nets: Iterable[object]) -> str:
    return ", ".join(str(n) for n in nets)


def _source_rules(access: Access) -> str:
    """VPN の接続元の制限。共通フレーズの確認より前に、IPsec の入口で捨てる。"""
    log = 'limit rate 5/second burst 20 packets log prefix "monban_vpn_source: " level warn'
    wrong = [f"ip saddr {{ {_elements(access.vpn_deny)} }}"] if access.vpn_deny else []
    if access.vpn_allow:
        wrong.append(f"ip saddr != {{ {_elements(access.vpn_allow)} }}")
    # L2TP も PPP も IPv4 でだけ動かすので、IPv6 の入口は常に閉じる (接続元の制限が効かなくなるのを防ぐ)
    wrong.append("meta nfproto ipv6")
    return "\n    ".join(f"{proto} {src} {verdict}" for src in wrong for proto, verdict in (
        ("udp dport { 500, 4500 }", log), ("udp dport { 500, 4500 }", "drop"), ("meta l4proto esp", "drop")))


def ruleset(cfg: Config, net: Network, authorized: Pairs = (), sessions: Pairs = (),
            web: Mapping[str, Any] | None = None, squid_uid: int | None = None, access: Access | None = None,
            console: Pairs = (), routes: Iterable[IPv4Network] | None = (), waiting: Pairs = ()) -> str:
    gw = net.gateway_ip
    portal = PORTAL_HTTP

    def pairs(items: Pairs) -> str:
        text = ", ".join(f'"{ifname}" . {ip}' for ifname, ip in items)
        return f"elements = {{ {text} }}" if text else ""

    undo_nat = "\n    ".join(
        f'iifname != "lo" iifname != "ppp*" fib daddr type local ip daddr != {net.public_ip} {what} dnat ip to {net.public_ip}'
        for what in ("udp dport { 500, 4500 }", "meta l4proto esp")) if net.public_ip else ""
    sources = _source_rules(access) if access else ""
    admins = access.admin if access else cfg.admin_networks
    denied = (f"ip daddr {{ {_elements(net.denied_networks)} }} reject with icmpx admin-prohibited"
              if net.denied_networks else "")
    conn_log = (f"ct state new {traffic.RULE}" if net.log_connections else "")
    blocked = 'limit rate 5/second burst 20 packets log prefix "monban_vpn_blocked: " level warn'
    # WAN が ppp* でないことは config.load が確かめている
    vpn_in, vpn_out = 'iifname "ppp*"', 'oifname "ppp*"'
    c2c = f"{vpn_out} oifname . ip daddr != @authorized drop" if net.client_to_client else f"{vpn_out} drop"
    c2c_out = f"{vpn_in} accept" if net.client_to_client else ""
    # DHCP で得た LAN のアドレスは、その LAN の中ではそのまま使う
    same_lan = f'oifname != "{net.lan_iface}"' if net.dhcp else ""
    # 変換後のポートを 500 や 4500 などのサーバー自身のポートに重ねない。重なると、他の利用者から
    # サーバーへ届く IKE が「返事」とみなされ、送った端末へ転送されてしまう
    out = f'{vpn_in} oifname != "ppp*" {same_lan}'
    masq = f"{out} meta l4proto {{ tcp, udp }} masquerade to :16384-65535\n    {out} masquerade" if net.masquerade else ""
    # VPN のために有効にした転送で、WAN 側の隣の機器から別の LAN への通り道を作らない。
    # サーバーから始めた通信の返事と、コンテナなどの公開ポート (宛先の変換) は通す
    others = "" if cfg.route_others else (
        f'iifname "{cfg.wan_iface}" oifname != "ppp*" ct status dnat accept\n    '
        f'iifname "{cfg.wan_iface}" oifname != "ppp*" ct state != {{ established, related }} drop')
    allowed = _elements(net.allowed_networks)
    # 確認コードの前。経路が分からないとき (None) と、Web 通信を記録する設定のときは、何も通さない
    early = net.before_code == "internet" and routes is not None and not (web and web["mode"] != "off")
    intranet = _elements(net.intranet(routes or ()))
    dns = _elements(d for d in net.dns if not any(d in n for n in net.denied_networks))
    # 記録を残すため accept ではなく forward_allowed へ送る。TCP (ゾーン転送や大量の持ち出し) は通さない
    early_dns = f"ip daddr {{ {dns} }} udp dport 53 jump forward_allowed" if dns else ""
    early_nat = "iifname . ip saddr @waiting goto captive_early" if early else ""
    early_jump = "iifname . ip saddr != @authorized iifname . ip saddr @waiting jump forward_early" if early else ""
    early_chain = f"""
  chain captive_early {{
    ip daddr != {{ {intranet} }} ip daddr {{ {allowed} }} accept
    tcp dport 80 dnat ip to {gw}:{PORTAL_HTTP}
  }}
  chain forward_early {{
    {vpn_out} return
    tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    {early_dns}
    ip daddr {{ {intranet} }} return
    ip daddr {{ {allowed} }} jump forward_allowed
  }}""" if early else ""
    early_reply = "oifname . ip daddr @waiting ct state established,related accept" if early else ""
    ports = f"{{ {proxy.HTTP_PORT}, {proxy.HTTPS_PORT} }}"
    inner = f"{{ {proxy.HTTP_PORT}, {proxy.HTTPS_PORT}, {proxy.EXPLICIT_PORT} }}"
    web_dnat = web_in = quic = web_out = ""
    if web and web["mode"] != "off":
        # 利用者どうしの通信は、プロキシを通すと出口で捨てられるだけなので回さない。
        # DHCP モードでは端末も社内のアドレスなので、ここで外すと社内あての通信まで記録されなくなる
        skip = [] if net.dhcp else [f"ip daddr {net.pool} return"]
        skip += [f"ip daddr {{ {_elements(n)} }} return" for n in (web["bypass"], net.denied_networks) if n]
        web_dnat = "\n    ".join([
            # 到達を許可していない宛先は転送せず、forward チェーンで拒否させる
            *skip, f"ip daddr != {{ {allowed} }} return", "fib daddr type local return",
            # 転送すると宛先が書き換わるので、その前に記録する (このチェーンを通るのは最初のパケットだけ)
            f"tcp dport {{ 80, 443 }} {traffic.RULE}" if net.log_connections else "",
            f"tcp dport 80 redirect to :{proxy.HTTP_PORT}", f"tcp dport 443 redirect to :{proxy.HTTPS_PORT}"])
        web_in = (f"iifname . ip saddr @authorized tcp dport {ports} ct status dnat accept\n"
                  f"    iifname . ip saddr @authorized ip daddr {gw} tcp dport {proxy.EXPLICIT_PORT} accept\n"
                  # 端末からの DHCPINFORM。core が受け取り、プロキシの自動設定を答える
                  f"    udp dport 67 {wpad.RULE}\n    udp dport 67 drop")
        # HTTP/3 はプロキシを迂回するので止める (ブラウザーは自動で TCP に切り替わる)
        exempt = f"ip daddr != {{ {_elements(web['bypass'])} }} " if web["bypass"] else ""
        quic = f"{exempt}udp dport 443 reject with icmpx admin-prohibited"
    if squid_uid is not None:
        # プロキシを踏み台にして、許可外の宛先・サーバー自身・他の利用者へ届かせない
        deny = f"ip daddr {{ {_elements(net.denied_networks)} }} reject" if net.denied_networks else ""
        web_out = f"""
  chain proxy_out {{
    type filter hook output priority filter; policy accept;
    oifname "lo" tcp dport {proxy.LOG_PORT} meta skuid != {{ 0, {squid_uid} }} reject
    meta skuid != {squid_uid} accept
    ct state established,related accept
    meta l4proto {{ tcp, udp }} th dport 53 accept
    oifname "lo" tcp dport {proxy.LOG_PORT} accept
    fib daddr type local reject
    {vpn_out} reject
    {deny}
    ip daddr != {{ {allowed} }} reject
    meta nfproto ipv6 reject
  }}"""
    return f"""
table {TABLE} {{}}
delete table {TABLE}
table {TABLE} {{
  set sessions {{ type ifname . ipv4_addr; {pairs(sessions)} }}
  set authorized {{ type ifname . ipv4_addr; {pairs(authorized)} }}
  # 確認コードを待つ間、インターネットだけを使える端末。コードを入力しない接続を繰り返した利用者は載せない
  set waiting {{ type ifname . ipv4_addr; {pairs(waiting)} }}
  # 接続したまま管理画面を開ける利用者のうち、認証を終えた端末
  set console {{ type ifname . ipv4_addr; {pairs(console)} }}

  # 1 つの IP アドレスから同時に開ける接続の数
  set portal_conns {{ type ipv4_addr; flags dynamic; size 65535; }}
  set dns_conns {{ type ipv4_addr; flags dynamic; size 65535; }}
  set admin_conns {{ type ipv4_addr; flags dynamic; size 65535; }}

  # IPsec の接続 (mark) ごとの、使ったことのある L2TP のトンネル番号とセッション番号の組
  set l2tp_ids {{ typeof meta mark . @th,96,32; flags dynamic,timeout; size 65535; }}
  set l2tp_tries {{ type mark; flags dynamic,timeout; size 65535; timeout 1h; }}

  # カーネルは、番号さえ合えば別の IPsec 接続から来たパケットも、その番号の利用者のものとして受け取る。
  # 正しい端末が使う組は数個なので、新しい組を試せる回数を抑え、他人の番号を総当たりで探させない
  chain l2tp_guess {{
    @th,65,1 1 goto l2tp_guess_long
    meta mark . @th,80,32 @l2tp_ids return
    add @l2tp_tries {{ meta mark limit rate 6/minute burst 10 packets }} add @l2tp_ids {{ meta mark . @th,80,32 timeout 1h }} return
    counter drop
  }}
  chain l2tp_guess_long {{
    meta mark . @th,96,32 @l2tp_ids return
    add @l2tp_tries {{ meta mark limit rate 6/minute burst 10 packets }} add @l2tp_ids {{ meta mark . @th,96,32 timeout 1h }} return
    counter drop
  }}

  chain early {{
    type filter hook prerouting priority raw; policy accept;
    # 同じ NAT の内側にいる複数クライアントを IPsec SA ごとの mark で分離する。
    # seed を固定しないと、ルールを読み直すたびに zone が変わって既存の接続が切れる
    udp dport 1701 meta secpath exists meta mark != 0 ct original zone set jhash meta mark mod 65535 seed 0x76706e67 offset 1
    {vpn_in} meta nfproto ipv6 drop
    # 送信元詐称の防止: そのセッションに割り当てた IP 以外は捨てる
    {vpn_in} iifname . ip saddr != @sessions {blocked}
    {vpn_in} iifname . ip saddr != @sessions drop
  }}

  chain l2tp_in_nat {{
    type nat hook input priority 100; policy accept;
    udp dport 1701 meta secpath exists ct mark set meta mark
  }}

  chain l2tp_out_mark {{
    type route hook output priority mangle; policy accept;
    udp sport 1701 ct direction reply ct mark != 0 meta mark set ct mark
  }}

  chain l2tp_out {{
    type filter hook output priority filter; policy accept;
    # IPsec で保護されない L2TP は絶対に送らない
    udp sport 1701 oifname != "lo" rt ipsec missing drop
    # xl2tpd が止まっている間に、サーバーの一般ユーザーが L2TP のサーバーになりすますのを防ぐ。
    # 対象は制御メッセージだけ。カーネルが包んだ通信は、中身を送ったプロセス (認証ページなど) の持ち主のまま届く
    udp sport 1701 @th,64,1 1 meta skuid != 0 drop
    # 認証サーバーと話せるのは pppd (root) だけ
    oifname "lo" udp dport {{ {", ".join(map(str, radius.PORTS))} }} meta skuid != 0 drop
  }}

  chain captive {{
    type nat hook prerouting priority dstnat; policy accept;
    {undo_nat}
    {vpn_in} jump captive_vpn
  }}
  chain captive_vpn {{
    ip daddr {gw} tcp dport 80 dnat ip to {gw}:{PORTAL_HTTP}
    iifname . ip saddr @authorized goto web_proxy
    {early_nat}
    udp dport 53 dnat ip to {gw}:{CAPTIVE_DNS}
    tcp dport 53 dnat ip to {gw}:{CAPTIVE_DNS}
    tcp dport 80 dnat ip to {gw}:{PORTAL_HTTP}
  }}

  chain web_proxy {{
    {web_dnat}
  }}
{web_out}

  chain input {{
    type filter hook input priority filter - 5; policy accept;
    # IPsec を通っていない L2TP は受け付けない (共通フレーズの迂回防止)
    udp dport 1701 meta secpath missing counter drop
    udp dport 1701 jump l2tp_guess
    # L2TP の接続要求 (制御メッセージで、トンネル番号が 0) だけを core に渡し、端末名を読み取る
    udp dport 1701 @th,64,1 1 @th,96,16 0 {origin.RULE}
    {sources}
    ip daddr {gw} tcp dport {cfg.admin_port} iifname . ip saddr @console jump input_console
    tcp dport {cfg.admin_port} iifname != "lo" ip saddr != {{ {_elements(admins)} }} drop
    tcp dport {cfg.admin_port} meta nfproto ipv6 iifname != "lo" drop
    tcp dport {cfg.admin_port} ct state new add @admin_conns {{ ip saddr ct count over 20 }} reject with tcp reset
    {vpn_in} jump input_vpn
    iifname != "lo" tcp dport {inner} drop
    # 認証ページと内部 DNS は VPN の内側専用
    iifname != "lo" tcp dport {{ {PORTAL_HTTP}, {CAPTIVE_DNS} }} drop
    iifname != "lo" udp dport {CAPTIVE_DNS} drop
    iifname != "lo" ip daddr {gw} drop
  }}
  chain input_console {{
    ct state new add @admin_conns {{ ip saddr ct count over 20 }} reject with tcp reset
    accept
  }}
  chain input_vpn {{
    ip daddr {gw} tcp dport {portal} ct state new add @portal_conns {{ ip saddr ct count over 8 }} reject with tcp reset
    ip daddr {gw} tcp dport {portal} accept
    {web_in}
    ip daddr {gw} tcp dport {CAPTIVE_DNS} ct state new add @dns_conns {{ ip saddr ct count over 4 }} reject with tcp reset
    ip daddr {gw} meta l4proto {{ tcp, udp }} th dport {CAPTIVE_DNS} accept
    ip daddr {gw} icmp type echo-request limit rate 10/second accept
    ct state established,related accept
    {blocked}
    meta l4proto tcp reject with tcp reset
    drop
  }}

  chain forward {{
    type filter hook forward priority filter - 5; policy accept;
    {vpn_in} jump forward_vpn
    {vpn_out} jump forward_to_vpn
    {others}
  }}
  chain forward_vpn {{
    ct state invalid drop
    # ポート番号がなく変換で区別できないので、他の利用者からサーバーへの IPsec を横取りできてしまう
    meta l4proto {{ esp, ah }} drop
    {early_jump}
    iifname . ip saddr != @authorized {blocked}
    iifname . ip saddr != @authorized meta l4proto tcp reject with tcp reset
    iifname . ip saddr != @authorized reject with icmpx admin-prohibited
    tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    {c2c}
    {denied}
    {quic}
    ip daddr {{ {_elements(net.allowed_networks)} }} jump forward_allowed
    {blocked}
    reject with icmpx admin-prohibited
  }}
{early_chain}
  chain forward_allowed {{
    {conn_log}
    accept
  }}
  chain forward_to_vpn {{
    {early_reply}
    oifname . ip daddr != @authorized drop
    tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    ct state established,related accept
    {c2c_out}
    drop
  }}

  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    {masq}
  }}
}}
"""


class Firewall:
    routes: Iterable[IPv4Network] | None = ()       # 最後にルールを書いたときの、サーバーの経路

    def __init__(self, cfg: Config, net: Network | None = None, web: Mapping[str, Any] | None = None) -> None:
        self.cfg, self.web = cfg, web
        self.net = cast(Network, net)       # 作った後に Engine が必ず入れる
        self.access: Access | None = None
        self.squid_uid: int | None = None
        try:
            self.squid_uid = pwd.getpwnam(distro.PROXY_USER).pw_uid
        except KeyError:
            pass

    @staticmethod
    def _routes() -> list[IPv4Network] | None:
        try:
            return host_routes()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            log.exception("経路を調べられないため、確認コードの前の通信を止めます")
            return None

    @staticmethod
    def _nft(script: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["nft", "-f", "-"], input=script, text=True,
                              capture_output=True, check=check, timeout=10)

    def apply(self, authorized: Pairs = (), sessions: Pairs = (), console: Pairs = (), waiting: Pairs = ()) -> None:
        routes = self._routes()
        self._nft(ruleset(self.cfg, self.net, authorized, sessions, self.web, self.squid_uid,
                          self.access, console, routes, waiting))
        self.routes = routes
        for _, ip in authorized:
            self._arp("replace", ip)

    def routes_changed(self) -> bool:
        """確認コードの前に社内とみなす範囲は、ルールを書いた時点の経路で決まる。後から経路が増えていないか調べる。"""
        if self.net.before_code != "internet" or (self.web and self.web["mode"] != "off"):
            return False
        now, before = self._routes(), self.routes
        if (now is None) != (before is None):
            return True
        if now is None or before is None:
            return False
        # 並び順やメトリックの違いで書き直さないよう、まとめた範囲どうしで比べる
        return set(ipaddress.collapse_addresses(set(now))) != set(ipaddress.collapse_addresses(set(before)))

    def present(self) -> bool:
        return subprocess.run(["nft", "list", "chain", "inet", "monban_vpn", "forward_vpn"],
                              capture_output=True, timeout=10).returncode == 0

    def watch(self, callback: Callable[[], object]) -> None:
        """他のツールがテーブルを消したら、すぐ callback を呼ぶ (専用スレッドで動かす)。"""
        with subprocess.Popen(["nft", "monitor", "tables"], stdout=subprocess.PIPE,
                              text=True) as proc:
            for line in proc.stdout or ():
                if TABLE in line and not self.present():
                    callback()

    @staticmethod
    def forget_flows() -> None:
        """接続追跡を消す。NAT の規則は新しい流れにだけ効くので、残っていると再接続した端末が古い変換のままになる。"""
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:     # NETLINK_NETFILTER
            s.settimeout(5)
            # ctnetlink の IPCTNL_MSG_CT_DELETE。条件を付けないと IPv4 の全件が対象になる
            s.send(struct.pack("=IHHIIBBH", 20, 0x102, 5, 1, 0, socket.AF_INET, 0, 0))
            error = struct.unpack_from("=i", s.recv(4096), 16)[0]
        if error:
            raise OSError(-error, os.strerror(-error))

    def add_session(self, ifname: str, ip: str, waiting: bool = False) -> None:
        self._nft("\n".join(f'add element {TABLE} {name} {{ "{ifname}" . {ip} }}'
                            for name in ("sessions", *(["waiting"] if waiting else []))))

    def _arp(self, action: str, ip: str) -> None:
        """DHCP モード: LAN 内からの ARP に、端末の代わりにサーバーが応答する。"""
        if self.net.dhcp:
            subprocess.run(["ip", "neigh", action, "proxy", ip, "dev", self.net.lan_iface],
                           capture_output=True, timeout=5, check=action == "replace")

    def authorize(self, ifname: str, ip: str, console: bool = False) -> None:
        self._arp("replace", ip)
        self._nft("\n".join(f'add element {TABLE} {name} {{ "{ifname}" . {ip} }}'
                            for name in ("authorized", *(["console"] if console else []))))

    def remove(self, ifname: str, ip: str) -> None:
        self._arp("del", ip)
        for name in ("console", "waiting", "authorized", "sessions"):
            self._nft(f'add element {TABLE} {name} {{ "{ifname}" . {ip} }}\n'
                      f'delete element {TABLE} {name} {{ "{ifname}" . {ip} }}')
