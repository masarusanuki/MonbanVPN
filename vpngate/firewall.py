"""nftables の専用テーブル `inet vpngate`。

方針: ppp から来る通信は `authorized` に載るまで認証ページ以外すべて遮断する。
core が停止してもテーブルは残すため、障害時は「新規は通れない」側に倒れる。
"""
import os
import pwd
import socket
import struct
import subprocess

from . import origin, proxy, traffic, wpad
from .config import CAPTIVE_DNS, PORTAL_HTTP

TABLE = "inet vpngate"


def _elements(nets):
    return ", ".join(str(n) for n in nets)


def _source_rules(access):
    """VPN の接続元の制限。共通フレーズの確認より前に、IPsec の入口で捨てる。"""
    log = 'limit rate 5/second burst 20 packets log prefix "vpngate-source: " level warn'
    wrong = [f"ip saddr {{ {_elements(access.vpn_deny)} }}"] if access.vpn_deny else []
    if access.vpn_allow:
        wrong += [f"ip saddr != {{ {_elements(access.vpn_allow)} }}", "meta nfproto ipv6"]
    return "\n    ".join(f"{proto} {src} {verdict}" for src in wrong for proto, verdict in (
        ("udp dport { 500, 4500 }", log), ("udp dport { 500, 4500 }", "drop"), ("meta l4proto esp", "drop")))


def ruleset(cfg, net, authorized=(), sessions=(), web=None, squid_uid=None, access=None):
    gw, pool = net.gateway_ip, net.pool
    portal = PORTAL_HTTP

    def pairs(items):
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
    blocked = 'limit rate 5/second burst 20 packets log prefix "vpngate-blocked: " level warn'
    # WAN 自体が PPPoE (ppp0 など) の場合があるので VPN 側と区別する
    vpn_in = f'iifname "ppp*" iifname != "{cfg.wan_iface}"'
    vpn_out = f'oifname "ppp*" oifname != "{cfg.wan_iface}"'
    c2c = "" if net.client_to_client else f"{vpn_out} drop"
    c2c_out = f"{vpn_in} accept" if net.client_to_client else ""
    # DHCP で得た LAN のアドレスは、その LAN の中ではそのまま使う
    same_lan = f'oifname != "{net.lan_iface}"' if net.dhcp else ""
    masq = f'{vpn_in} oifname != "ppp*" {same_lan} masquerade' if net.masquerade else ""
    allowed = _elements(net.allowed_networks)
    ports = f"{{ {proxy.HTTP_PORT}, {proxy.HTTPS_PORT} }}"
    inner = f"{{ {proxy.HTTP_PORT}, {proxy.HTTPS_PORT}, {proxy.EXPLICIT_PORT} }}"
    web_dnat = web_in = quic = web_out = ""
    if web and web["mode"] != "off":
        skip = [f"ip daddr {{ {_elements(n)} }} return" for n in (web["bypass"], net.denied_networks) if n]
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
    # 認証サーバーと話せるのは pppd (root) だけ
    oifname "lo" udp dport {{ 1812, 1813 }} meta skuid != 0 drop
  }}

  chain captive {{
    type nat hook prerouting priority dstnat; policy accept;
    {undo_nat}
    {vpn_in} jump captive_vpn
  }}
  chain captive_vpn {{
    ip daddr {gw} tcp dport 80 dnat ip to {gw}:{PORTAL_HTTP}
    iifname . ip saddr @authorized goto web_proxy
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
    # L2TP の接続要求 (制御メッセージで、トンネル番号が 0) だけを core に渡し、端末名を読み取る
    udp dport 1701 @th,64,1 1 @th,96,16 0 {origin.RULE}
    {sources}
    tcp dport {cfg.admin_port} iifname != "lo" ip saddr != {{ {_elements(admins)} }} drop
    tcp dport {cfg.admin_port} meta nfproto ipv6 iifname != "lo" drop
    {vpn_in} jump input_vpn
    iifname != "lo" tcp dport {inner} drop
    # 認証ページと内部 DNS は VPN の内側専用
    iifname != "lo" tcp dport {{ {PORTAL_HTTP}, {CAPTIVE_DNS} }} drop
    iifname != "lo" udp dport {CAPTIVE_DNS} drop
    iifname != "lo" ip daddr {gw} drop
  }}
  chain input_vpn {{
    ip daddr {gw} tcp dport {portal} accept
    {web_in}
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
  }}
  chain forward_vpn {{
    ct state invalid drop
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
  chain forward_allowed {{
    {conn_log}
    accept
  }}
  chain forward_to_vpn {{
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
    def __init__(self, cfg, net=None, web=None):
        self.cfg, self.net, self.web, self.access = cfg, net, web, None
        try:
            self.squid_uid = pwd.getpwnam("squid").pw_uid
        except KeyError:
            self.squid_uid = None

    @staticmethod
    def _nft(script, check=True):
        return subprocess.run(["nft", "-f", "-"], input=script, text=True,
                              capture_output=True, check=check, timeout=10)

    def apply(self, authorized=(), sessions=()):
        self._nft(ruleset(self.cfg, self.net, authorized, sessions, self.web, self.squid_uid,
                          self.access))
        for _, ip in authorized:
            self._arp("replace", ip)

    def present(self):
        return subprocess.run(["nft", "list", "chain", "inet", "vpngate", "forward_vpn"],
                              capture_output=True, timeout=10).returncode == 0

    def watch(self, callback):
        """他のツールがテーブルを消したら、すぐ callback を呼ぶ (専用スレッドで動かす)。"""
        with subprocess.Popen(["nft", "monitor", "tables"], stdout=subprocess.PIPE,
                              text=True) as proc:
            for line in proc.stdout:
                if TABLE in line and not self.present():
                    callback()

    @staticmethod
    def forget_flows():
        """接続追跡を消す。NAT の規則は新しい流れにだけ効くので、残っていると再接続した端末が古い変換のままになる。"""
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:     # NETLINK_NETFILTER
            s.settimeout(5)
            # ctnetlink の IPCTNL_MSG_CT_DELETE。条件を付けないと IPv4 の全件が対象になる
            s.send(struct.pack("=IHHIIBBH", 20, 0x102, 5, 1, 0, socket.AF_INET, 0, 0))
            error = struct.unpack_from("=i", s.recv(4096), 16)[0]
        if error:
            raise OSError(-error, os.strerror(-error))

    def add_session(self, ifname, ip):
        self._nft(f'add element {TABLE} sessions {{ "{ifname}" . {ip} }}')

    def _arp(self, action, ip):
        """DHCP モード: LAN 内からの ARP に、端末の代わりにサーバーが応答する。"""
        if self.net.dhcp:
            subprocess.run(["ip", "neigh", action, "proxy", ip, "dev", self.net.lan_iface],
                           capture_output=True, timeout=5, check=action == "replace")

    def authorize(self, ifname, ip):
        self._arp("replace", ip)
        self._nft(f'add element {TABLE} authorized {{ "{ifname}" . {ip} }}')

    def remove(self, ifname, ip):
        self._arp("del", ip)
        for name in ("authorized", "sessions"):
            self._nft(f'add element {TABLE} {name} {{ "{ifname}" . {ip} }}\n'
                      f'delete element {TABLE} {name} {{ "{ifname}" . {ip} }}')
