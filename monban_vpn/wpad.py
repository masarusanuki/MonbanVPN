"""端末へのプロキシ自動設定。

VPN 端末からの DHCPINFORM に、自動設定ファイル (PAC) の場所をオプション 252 で答える。
要求は nftables の NFLOG で受け取るので、UDP 67 番を開かず、同じサーバーの DHCP サーバーとも衝突しない。
設定を無視する端末の通信も強制転送でプロキシを通るため、これは利便性のためのもので、強制の手段ではない。
"""
from __future__ import annotations

import ipaddress
import socket
import struct
from collections.abc import Callable, Mapping
from typing import Any

from . import proxy
from .dhcp import ACK, MAGIC, _checksum
from .network import Network

GROUP = 30321
INFORM = 8
RULE = f"limit rate 20/second burst 50 packets log group {GROUP} snaplen 1500 queue-threshold 1"


def url(net: Network) -> str:
    return f"http://{net.gateway_ip}/wpad.dat"


def pac(web: Mapping[str, Any], net: Network) -> str:
    """PAC。プロキシにつながらない間 (コード入力前など) は直接通信し、認証ページへ誘導される。"""
    if web["mode"] == "off":
        return 'function FindProxyForURL(url, host) { return "DIRECT"; }\n'
    skip = " || ".join(f'isInNet(ip, "{n.network_address}", "{n.netmask}")' for n in web["bypass"])
    bypass = f'  var ip = dnsResolve(host);\n  if (ip && ({skip})) return "DIRECT";\n' if skip else ""
    return f"""function FindProxyForURL(url, host) {{
  if (host == "{net.gateway_ip}" || isPlainHostName(host)) return "DIRECT";
  if (!/^(http:\\/\\/[^\\/:]+(:80)?|https:\\/\\/[^\\/:]+(:443)?)(\\/|$)/.test(url)) return "DIRECT";
{bypass}  return "PROXY {net.gateway_ip}:{proxy.EXPLICIT_PORT}; DIRECT";
}}
"""


def answer(packet: bytes, net: Network) -> bytes | None:
    """DHCPINFORM の IP パケットに対する応答の IP パケット。対象外なら None。"""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    size = (packet[0] & 15) * 4
    body = packet[size + 8:]
    if size < 20 or packet[size + 2:size + 4] != b"\0\x43" or len(body) < 244 or body[0] != 1 or body[236:240] != MAGIC:
        return None
    pos, kind = 240, None
    while pos + 1 < len(body) and body[pos] != 255:
        if body[pos] == 0:
            pos += 1
            continue
        value = body[pos + 2:pos + 2 + body[pos + 1]]
        if body[pos] == 53 and len(value) == 1:
            kind = value[0]
        pos += 2 + body[pos + 1]
    if kind != INFORM:
        return None
    # 宛先は端末の申告 (ciaddr) ではなく、詐称を検査済みの送信元 IP にする
    src, dst = net.gateway_ip.packed, packet[12:16]
    options = [(53, bytes([ACK])), (54, src), (252, url(net).encode())]
    if net.dns:
        options.append((6, b"".join(d.packed for d in net.dns)))
    reply = b"\x02" + body[1:3] + b"\0" + body[4:8] + b"\0\0" + body[10:12] + dst + b"\0" * 12 + body[28:44] \
        + b"\0" * 192 + MAGIC + b"".join(bytes([k, len(v)]) + v for k, v in options) + b"\xff"
    reply = reply.ljust(300, b"\0")
    udp = struct.pack("!4H", 67, 68, 8 + len(reply), 0) + reply
    csum = _checksum(src + dst + struct.pack("!2H", 17, len(udp)) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    head = struct.pack("!2B3H2BH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + src + dst
    return head[:10] + struct.pack("!H", _checksum(head)) + head[12:] + udp


def responder(get_net: Callable[[], Network]) -> Callable[..., None]:
    """NFLOG で受け取ったパケットに答える関数を作る。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

    def handle(packet: bytes, _mark: int = 0) -> None:
        reply = answer(packet, get_net())
        if reply:
            try:
                sock.sendto(reply, (str(ipaddress.IPv4Address(reply[16:20])), 0))
            except OSError:
                pass            # 切断直後など。端末は必要なら再送する
    return handle
