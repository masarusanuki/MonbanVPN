"""VPN 端末の代わりに、LAN の DHCP サーバーから IP アドレスを借りる。

端末ごとに固定の仮想 MAC / クライアント ID を使うので、同じユーザーには同じ IP が
割り当てられやすく、DHCP サーバー側で予約もできる。
Ethernet の送信元はサーバー自身の MAC のままにする (スイッチや仮想化基盤の MAC 詐称防止に
掛からないように)。応答はブロードキャストで返してもらう。
"""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import os
import socket
import struct
import time
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network
from typing import Any

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = 1, 2, 3, 4, 5, 6, 7
MAGIC = b"\x63\x82\x53\x63"
BROADCAST = b"\xff" * 6


class DhcpError(Exception):
    pass


def identity(user: str, slot: int = 0) -> bytes:
    """ユーザーと同時接続の番号から決まる仮想 MAC (ローカル管理アドレス)。"""
    return b"\x02" + hashlib.sha256(f"vpngate:{user}:{slot}".encode()).digest()[:5]


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build(kind: int, xid: int, mac: bytes, src_mac: bytes, options: Iterable[tuple[int, bytes]] = (),
          ciaddr: str = "0.0.0.0", dst_mac: bytes = BROADCAST, dst_ip: str = "255.255.255.255") -> bytes:
    zero = b"\0" * 4
    opts = b"".join(bytes([k, len(v)]) + v for k, v in
                    [(53, bytes([kind])), (61, b"\x01" + mac), *options]) + b"\xff"
    body = struct.pack("!4BI2H", 1, 1, 6, 0, xid, 0, 0x8000 if kind not in (RELEASE, DECLINE) else 0) \
        + socket.inet_aton(ciaddr) + zero * 3 + mac + b"\0" * 10 + b"\0" * 192 + MAGIC + opts
    body = body.ljust(300, b"\0")
    src, dst = socket.inet_aton(ciaddr), socket.inet_aton(dst_ip)
    udp = struct.pack("!4H", 68, 67, 8 + len(body), 0) + body
    csum = _checksum(src + dst + struct.pack("!2H", 17, len(udp)) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    ip = struct.pack("!2B3H2BH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + src + dst
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + udp


def parse(frame: bytes) -> dict[str, Any] | None:
    """自分宛ての DHCP 応答なら dict、それ以外は None。"""
    if len(frame) < 14 + 20 + 8 + 240 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return None
    ihl = (frame[14] & 15) * 4
    if ihl < 20:
        return None
    udp = frame[14 + ihl:]
    if udp[:4] != struct.pack("!2H", 67, 68):
        return None
    body = udp[8:]
    if len(body) < 240 or body[0] != 2 or body[236:240] != MAGIC:
        return None
    opts, pos = {}, 240
    while pos < len(body) and body[pos] != 255:
        if body[pos] == 0:
            pos += 1
            continue
        if pos + 2 > len(body) or pos + 2 + body[pos + 1] > len(body):
            return None
        opts[body[pos]] = body[pos + 2:pos + 2 + body[pos + 1]]
        pos += 2 + body[pos + 1]
    if len(opts.get(53, b"")) != 1:
        return None
    return {"xid": struct.unpack("!I", body[4:8])[0], "mac": body[28:34], "ip": socket.inet_ntoa(body[16:20]),
            "kind": opts[53][0], "options": opts, "server_mac": frame[6:12]}


def _kernel_filter(sock: socket.socket) -> None:
    """UDP 宛先ポート 68 だけを受け取る。混雑した LAN でも負荷を増やさないため。"""
    code = [(0x28, 0, 0, 12), (0x15, 0, 8, 0x0800), (0x30, 0, 0, 23), (0x15, 0, 6, 17),
            (0x28, 0, 0, 20), (0x45, 4, 0, 0x1FFF), (0xB1, 0, 0, 14), (0x48, 0, 0, 16),
            (0x15, 0, 1, 68), (0x6, 0, 0, 0xFFFF), (0x6, 0, 0, 0)]
    prog = b"".join(struct.pack("HBBI", *c) for c in code)
    buf = ctypes.create_string_buffer(prog)
    sock.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(code), ctypes.addressof(buf)))


class Refused(DhcpError):
    """DHCP サーバーが明示的に拒否した。"""


class Client:
    def __init__(self, iface: str, network: IPv4Network, own_ip: IPv4Address,
                 timeouts: tuple[float, ...] = (2, 4)) -> None:
        self.iface, self.network, self.own_ip, self.timeouts = iface, network, str(own_ip), timeouts

    def _open(self) -> socket.socket:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        try:
            _kernel_filter(s)
            s.bind((self.iface, 0x0800))
        except OSError:
            s.close()
            raise
        return s

    def _exchange(self, s: socket.socket, kind: int, mac: bytes, options: list[tuple[int, bytes]],
                  want: tuple[int, ...]) -> dict[str, Any]:
        xid = int.from_bytes(os.urandom(4), "big")
        for wait in self.timeouts:
            s.send(build(kind, xid, mac, s.getsockname()[4], options))
            deadline = time.monotonic() + wait
            while (left := deadline - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    msg = parse(s.recv(2048))
                except TimeoutError:
                    break
                if msg and msg["xid"] == xid and msg["mac"] == mac and msg["kind"] in want \
                        and len(msg["options"].get(54, b"")) == 4:
                    return msg
        raise DhcpError("DHCP サーバーから応答がありません")

    def _check(self, ip: str) -> None:
        addr = ipaddress.IPv4Address(ip)
        if addr not in self.network or ip == self.own_ip or addr in (
                self.network.network_address, self.network.broadcast_address):
            raise DhcpError(f"DHCP サーバーが範囲外のアドレス {ip} を返しました")

    def discover(self, mac: bytes) -> dict[str, Any]:
        """割り当ては確定せず、提示された IP だけを見る (設定画面での確認用)。"""
        try:
            with self._open() as s:
                msg = self._exchange(s, DISCOVER, mac, [(55, b"\x01\x03\x06\x33")], (OFFER,))
        except OSError as e:
            raise DhcpError(f"{self.iface}: {e}") from None
        self._check(msg["ip"])
        return msg

    def _lease(self, msg: dict[str, Any], mac: bytes) -> dict[str, Any]:
        self._check(msg["ip"])
        seconds = struct.unpack("!I", msg["options"].get(51, b"\0\0\x0e\x10")[:4].rjust(4, b"\0"))[0]
        seconds = max(120, min(seconds, 7 * 86400))
        return {"ip": msg["ip"], "mac": mac.hex(), "server": socket.inet_ntoa(msg["options"][54]),
                "server_mac": msg["server_mac"].hex(), "seconds": seconds}

    def acquire(self, mac: bytes) -> dict[str, Any]:
        for _ in range(2):
            offer = self.discover(mac)
            lease = self._request(mac, [(50, socket.inet_aton(offer["ip"])), (54, offer["options"][54])])
            if not self.in_use(lease["ip"]):
                return lease
            self._decline(lease)        # サーバーに知らせ、次は別のアドレスをもらう
        raise DhcpError(f"DHCP サーバーが、LAN の別の機器が使っているアドレス {lease['ip']} を返しました")

    def in_use(self, ip: str, wait: float = 0.4) -> bool:
        """その IP を LAN の機器が使っているか (RFC 5227 の ARP Probe)。

        確かめずに使うと、サーバーがその機器の代わりに ARP へ答え、機器あての通信を端末へ渡してしまう。"""
        target = socket.inet_aton(ip)
        try:
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as s:
                s.bind((self.iface, 0x0806))
                mine = s.getsockname()[4]
                s.send(BROADCAST + mine + b"\x08\x06" + struct.pack("!2H2BH", 1, 0x0800, 6, 4, 1)
                       + mine + b"\0" * 4 + b"\0" * 6 + target)
                deadline = time.monotonic() + wait
                while (left := deadline - time.monotonic()) > 0:
                    s.settimeout(left)
                    frame = s.recv(2048)
                    if len(frame) >= 42 and frame[28:32] == target and frame[22:28] != mine:
                        return True
        except TimeoutError:
            pass
        except OSError as e:
            raise DhcpError(f"{self.iface}: {e}") from None
        return False

    def _decline(self, lease: dict[str, Any]) -> None:
        try:
            with self._open() as s:
                s.send(build(DECLINE, int.from_bytes(os.urandom(4), "big"), bytes.fromhex(lease["mac"]),
                             s.getsockname()[4], [(50, socket.inet_aton(lease["ip"])),
                                                  (54, socket.inet_aton(lease["server"]))]))
        except OSError:
            pass

    def renew(self, lease: dict[str, Any]) -> dict[str, Any]:
        """INIT-REBOOT 形式で確認する。応答がブロードキャストになり確実に受け取れる。"""
        new = self._request(bytes.fromhex(lease["mac"]), [(50, socket.inet_aton(lease["ip"]))])
        if new["ip"] != lease["ip"]:
            raise Refused("DHCP サーバーがアドレスの継続を認めませんでした")
        return new

    def _request(self, mac: bytes, options: list[tuple[int, bytes]]) -> dict[str, Any]:
        try:
            with self._open() as s:
                msg = self._exchange(s, REQUEST, mac, options, (ACK, NAK))
        except OSError as e:
            raise DhcpError(f"{self.iface}: {e}") from None
        if msg["kind"] == NAK:
            raise Refused("DHCP サーバーに拒否されました")
        return self._lease(msg, mac)

    def release(self, lease: dict[str, Any]) -> None:
        try:
            with self._open() as s:
                s.send(build(RELEASE, int.from_bytes(os.urandom(4), "big"), bytes.fromhex(lease["mac"]),
                             s.getsockname()[4], [(54, socket.inet_aton(lease["server"]))], lease["ip"],
                             bytes.fromhex(lease["server_mac"]), lease["server"]))
        except OSError:
            pass            # 期限が来れば自然に返却される
