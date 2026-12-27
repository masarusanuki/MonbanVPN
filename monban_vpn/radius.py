"""pppd の radius プラグインだけを相手にする最小 RADIUS サーバー (127.0.0.1 限定)。

chap-secrets に平文パスワードを置かず、失敗回数の制限も掛けるために使う。
"""
from __future__ import annotations

import collections
import hashlib
import hmac
import ipaddress
import logging
import socketserver
import struct
import threading
from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .engine import Engine

log = logging.getLogger("monban_vpn.radius")
MICROSOFT = 311
Attrs = dict[int | tuple[int, int], bytes]       # 属性の番号か (ベンダー, 番号) -> 値
PORTS = 572, 573            # packaging/files/radiusclient.conf と揃える


def parse(packet: bytes) -> tuple[int, int, bytes, Attrs, bytes]:
    if len(packet) < 20:
        raise ValueError("短すぎるパケット")
    code, ident, length = struct.unpack("!BBH", packet[:4])
    if not 20 <= length <= len(packet):
        raise ValueError("長さが不正")
    attrs: Attrs = {}
    pos = 20
    while pos < length:
        if pos + 2 > length:
            raise ValueError("属性が不正")
        kind, size = packet[pos], packet[pos + 1]
        if size < 2 or pos + size > length:
            raise ValueError("属性長が不正")
        value = packet[pos + 2:pos + size]
        if kind == 26 and len(value) >= 6:
            vendor, vtype, vlen = struct.unpack("!IBB", value[:6])
            if vlen < 2 or 4 + vlen > len(value):
                raise ValueError("VSA が不正")
            attrs[(vendor, vtype)] = value[6:4 + vlen]
        else:
            attrs[kind] = value
        pos += size
    return code, ident, packet[4:20], attrs, packet[:length]


def build(code: int, ident: int, request_auth: bytes, attrs: Iterable[bytes], secret: bytes) -> bytes:
    body = b"".join(attrs)
    head = struct.pack("!BBH", code, ident, 20 + len(body))
    auth = hashlib.md5(head + request_auth + body + secret).digest()
    return head + auth + body


def vsa(vtype: int, value: bytes) -> bytes:
    return struct.pack("!BBIBB", 26, 8 + len(value), MICROSOFT, vtype, 2 + len(value)) + value


def handle_auth(packet: bytes, secret: bytes, engine: Engine) -> bytes | None:
    code, ident, auth, attrs, _ = parse(packet)
    if code != 1:
        return None
    username = attrs.get(1, b"").decode("utf-8", "replace")
    challenge, resp = attrs.get((MICROSOFT, 11), b""), attrs.get((MICROSOFT, 25), b"")
    if len(challenge) == 16 and len(resp) == 50:      # MS-CHAPv2 以外は常に拒否
        # NAS-Port は pppN の N。接続元はそこからカーネルに問い合わせて求める
        ifname = f"ppp{int.from_bytes(attrs[5], 'big')}" if len(attrs.get(5, b"")) == 4 else ""
        granted = engine.authenticate_ppp(username, challenge, resp[2:18], resp[26:50], ifname)
        if granted:
            success, ip = granted
            return build(2, ident, auth, [
                vsa(26, resp[:1] + success.encode()),
                b"\x08\x06" + ipaddress.IPv4Address(ip).packed,           # Framed-IP-Address
                b"\x09\x06\xff\xff\xff\xff",                            # Framed-IP-Netmask
            ], secret)
    return build(3, ident, auth, [], secret)


def handle_acct(packet: bytes, secret: bytes) -> bytes | None:
    code, ident, auth, _, raw = parse(packet)
    expect = hashlib.md5(raw[:4] + b"\x00" * 16 + raw[20:] + secret).digest()
    if code != 4 or not hmac.compare_digest(auth, expect):
        return None
    return build(5, ident, auth, [], secret)


def make_servers(engine: Engine, secret: bytes, host: str = "127.0.0.1",
                 ports: tuple[int, int] = PORTS) -> list[socketserver.BaseServer]:
    class Auth(socketserver.BaseRequestHandler):
        cache: collections.OrderedDict[tuple[tuple[str, int], bytes], bytes | None] = collections.OrderedDict()   # 再送を二重に失敗計上しない (None = 処理中)
        lock = threading.Lock()

        def handle(self) -> None:
            data, sock = self.request
            key = (self.client_address, data)
            try:
                with self.lock:
                    first = key not in self.cache
                    if first:
                        self.cache[key] = None
                        while len(self.cache) > 256:
                            self.cache.popitem(last=False)
                    reply = self.cache[key]
                if first:           # DHCP で数秒かかることがあるため、要求ごとに別スレッドで処理する
                    reply = handle_auth(data, secret, engine)
                    with self.lock:
                        self.cache[key] = reply
                if reply:
                    sock.sendto(reply, self.client_address)
            except ValueError as e:
                log.warning("不正な RADIUS パケット: %s", e)

    class Acct(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data, sock = self.request
            try:
                reply = handle_acct(data, secret)
            except ValueError:
                return
            if reply:
                sock.sendto(reply, self.client_address)

    class AuthServer(socketserver.ThreadingUDPServer):
        daemon_threads = True

    return [AuthServer((host, ports[0]), Auth),
            socketserver.UDPServer((host, ports[1]), Acct)]
