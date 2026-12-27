"""多要素認証が済むまでの DNS。

全ての A 問い合わせに認証ページの IP を返す。外部へは一切転送しないので、
未認証のまま DNS トンネルで通信したり内部ホスト名を調べたりできない。
"""
from __future__ import annotations

import socketserver
import struct
from collections.abc import Callable
from ipaddress import IPv4Address

from . import limits


WINDOWS_PROBE = b"\x03dns\x08msftncsi\x03com\0"


def answer(query: bytes, ip: bytes) -> bytes | None:
    if len(query) < 12:
        return None
    qid, flags, qd, _, _, _ = struct.unpack("!6H", query[:12])
    if flags & 0x8000 or qd != 1:
        return None
    pos = 12
    while pos < len(query) and query[pos]:
        if query[pos] > 63:
            return None
        pos += query[pos] + 1
    end = pos + 5
    if end > len(query) or pos - 12 > 254:
        return None
    qtype, qclass = struct.unpack("!2H", query[pos + 1:end])
    rflags = 0x8480 | (flags & 0x0100) | ((flags & 0x7800))
    if flags & 0x7800:                                  # QUERY 以外
        return struct.pack("!6H", qid, rflags | 4, 1, 0, 0, 0) + query[12:end]
    if query[12:end - 4].lower() == WINDOWS_PROBE:      # Windows の通信確認。決まった値を返すだけ
        ip = b"\x83\x6b\xff\xff"
    if qtype in (1, 255) and qclass == 1:
        rr = struct.pack("!HHHIH", 0xC00C, 1, 1, 0, 4) + ip
        return struct.pack("!6H", qid, rflags, 1, 1, 0, 0) + query[12:end] + rr
    return struct.pack("!6H", qid, rflags, 1, 0, 0, 0) + query[12:end]


def make_servers(gateway: Callable[[], IPv4Address], port: int) -> list[socketserver.BaseServer]:
    """gateway は現在のゲートウェイ IP を返す関数 (管理画面から変わり得る)。"""
    class UDP(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data, sock = self.request
            reply = answer(data, gateway().packed)
            if reply:
                sock.sendto(reply, self.client_address)

    class TCP(socketserver.StreamRequestHandler):
        timeout = 5

        def handle(self) -> None:
            try:
                with limits.deadline(self.connection, self.timeout):
                    self.reply()
            except OSError:
                pass

        def reply(self) -> None:
            head = self.rfile.read(2)
            if len(head) == 2:
                reply = answer(self.rfile.read(min(struct.unpack("!H", head)[0], 1024)),
                               gateway().packed)
                if reply:
                    self.wfile.write(struct.pack("!H", len(reply)) + reply)

    class TCPServer(limits.Slots, socketserver.ThreadingTCPServer):
        limit = 64
        allow_reuse_address = True
        daemon_threads = True

    return [socketserver.UDPServer(("0.0.0.0", port), UDP), TCPServer(("0.0.0.0", port), TCP)]
