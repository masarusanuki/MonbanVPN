"""通信記録: 誰が、いつ、どの IP アドレスへ、どのプロトコルで通信したか。

nftables の `log group` (NFLOG) で、新しい通信の最初のパケットのヘッダーだけを受け取る。
続きのパケットはここを通らないので、通信速度には影響しない。本文は受け取らない。
"""
from __future__ import annotations

import errno
import ipaddress
import logging
import os
import shutil
import socket
import sqlite3
import struct
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

log = logging.getLogger("monban_vpn.traffic")

GROUP = 30320
SNAPLEN = 96            # IP ヘッダー (最大 60) とポート番号に足りる長さ
MANY = 1000             # 1 人が 1 分に残せる宛先の種類。超えた分は OTHERS の行に回数だけを足す
OTHERS = "(その他)"
MIN_FREE = 200 << 20    # ディスクの空きがこれを下回ったら、監査ログのために記録を止める
RULE = f"log group {GROUP} snaplen {SNAPLEN} queue-threshold 50"

PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 132: "SCTP"}
SERVICES = {("TCP", 20): "FTP", ("TCP", 21): "FTP", ("TCP", 22): "SSH", ("TCP", 23): "Telnet", ("TCP", 25): "SMTP",
            ("TCP", 53): "DNS", ("UDP", 53): "DNS", ("TCP", 80): "HTTP", ("TCP", 88): "Kerberos", ("UDP", 88): "Kerberos",
            ("TCP", 110): "POP3", ("UDP", 123): "NTP", ("TCP", 135): "RPC", ("UDP", 137): "NetBIOS", ("UDP", 138): "NetBIOS",
            ("TCP", 139): "SMB", ("TCP", 143): "IMAP", ("UDP", 161): "SNMP", ("TCP", 389): "LDAP", ("UDP", 389): "LDAP",
            ("TCP", 443): "HTTPS", ("UDP", 443): "HTTP/3", ("TCP", 445): "SMB", ("TCP", 465): "SMTPS", ("UDP", 500): "IKE",
            ("TCP", 515): "LPD", ("TCP", 587): "SMTP", ("TCP", 631): "IPP", ("TCP", 636): "LDAPS", ("TCP", 993): "IMAPS",
            ("TCP", 995): "POP3S", ("TCP", 1433): "SQL Server", ("TCP", 1521): "Oracle", ("TCP", 2049): "NFS",
            ("TCP", 3306): "MySQL", ("TCP", 3389): "RDP", ("UDP", 3389): "RDP", ("TCP", 5432): "PostgreSQL",
            ("TCP", 5900): "VNC", ("TCP", 9100): "印刷"}


def parse_packet(data: bytes) -> tuple[str, str, str, int | None] | None:
    """IPv4 パケットの先頭から (送信元, 宛先, プロトコル名, 宛先ポート) を取り出す。"""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    size, number = (data[0] & 15) * 4, data[9]
    first = not struct.unpack("!H", data[6:8])[0] & 0x1fff      # 分割された 2 個目以降にはポートがない
    port: int | None = None
    if number in (6, 17, 132) and first and len(data) >= size + 4:
        port = struct.unpack("!H", data[size + 2:size + 4])[0]
    return (str(ipaddress.IPv4Address(data[12:16])), str(ipaddress.IPv4Address(data[16:20])),
            PROTOCOLS.get(number, f"IP {number}"), port)


def _attrs(data: bytes) -> Iterator[tuple[int, bytes]]:
    while len(data) >= 4:
        size, kind = struct.unpack("=HH", data[:4])
        if size < 4:
            return
        yield kind & 0x3fff, data[4:size]
        data = data[(size + 3) & ~3:]


def packets(data: bytes) -> Iterator[tuple[bytes, int]]:
    """netlink の受信データから、記録対象の (パケット, mark) を順に返す。"""
    while len(data) >= 16:
        size, kind = struct.unpack("=IH", data[:6])
        if size < 16:
            return
        if kind == 4 << 8:              # NFNL_SUBSYS_ULOG / NFULNL_MSG_PACKET
            mark = 0
            for attr, value in _attrs(data[20:size]):
                if attr == 2 and len(value) == 4:       # NFULA_MARK (PAYLOAD より先に届く)
                    mark = struct.unpack("!I", value)[0]
                elif attr == 9:         # NFULA_PAYLOAD
                    yield value, mark
        elif kind == 2:                 # NLMSG_ERROR
            code = -struct.unpack("=i", data[16:20])[0]
            if code:
                raise OSError(code, "NFLOG: " + os.strerror(code))
        data = data[(size + 3) & ~3:]


def _config(group: int, attr: int, value: bytes) -> bytes:
    body = struct.pack("!BBH", 0, 0, group) + struct.pack("=HH", 4 + len(value), attr) + value
    body += b"\0" * (-len(body) % 4)
    return struct.pack("=IHHII", 16 + len(body), 4 << 8 | 1, 5, 0, 0) + body     # REQUEST | ACK


def _open(group: int, snaplen: int) -> socket.socket:
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)       # NETLINK_NETFILTER
    try:
        s.setsockopt(socket.SOL_SOCKET, 33, 4 << 20)                # SO_RCVBUFFORCE
        s.bind((0, 0))
        for attr, value in ((1, b"\x01\0\0\0"),                     # この group を受け取る
                            (2, struct.pack("!IBB", snaplen, 2, 0)),
                            (4, struct.pack("!I", 100))):           # 最長 1 秒でまとめて受け取る
            s.send(_config(group, attr, value))
    except BaseException:
        s.close()
        raise
    return s


def receive(group: int, snaplen: int, handle: Callable[[bytes, int], object],
            lose: Callable[[], object] = lambda: None) -> None:
    """NFLOG の group を受け取り続ける (core の専用スレッド)。取りこぼすたびに lose を呼ぶ。"""
    while True:
        try:
            with _open(group, snaplen) as s:
                while True:
                    try:
                        data = s.recv(1 << 18)
                    except OSError as e:
                        if e.errno != errno.ENOBUFS:
                            raise
                        lose()
                        continue
                    for packet, mark in packets(data):
                        handle(packet, mark)
        except Exception:
            log.exception("NFLOG の受信エラー")
            lose()
        time.sleep(2)


def add_device(db: sqlite3.Connection, table: str) -> None:
    """以前の版の DB に、端末名の列を足す。"""
    if "device" not in {r["name"] for r in db.execute(f"PRAGMA table_info({table})")}:
        db.execute(f"ALTER TABLE {table} ADD COLUMN device TEXT NOT NULL DEFAULT ''")


def has_room(path: str) -> bool:
    return path == ":memory:" or shutil.disk_usage(os.path.dirname(path)).free > MIN_FREE


Flow = tuple[str, str, str, str, str, int | None]      # (ユーザー, 端末, IP, 宛先, プロトコル, ポート)


class TrafficLog:
    def __init__(self, path: str, who: Callable[[str], tuple[str, str]],
                 clock: Callable[[], float] = time.time) -> None:
        if path != ":memory:":
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS traffic(id INTEGER PRIMARY KEY, ts REAL NOT NULL, user TEXT NOT NULL,
              ip TEXT NOT NULL, dst TEXT NOT NULL, proto TEXT NOT NULL, port INTEGER, count INTEGER NOT NULL,
              device TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS traffic_ts ON traffic(ts);
            CREATE INDEX IF NOT EXISTS traffic_user ON traffic(user, ts);
            CREATE INDEX IF NOT EXISTS traffic_dst ON traffic(dst, ts);""")
        add_device(self.db, "traffic")
        self.lock, self.who, self.clock, self.lost, self.path = threading.Lock(), who, clock, 0, path
        self.buffer: dict[Flow, list[float]] = {}       # 宛先など -> [最初の時刻, 回数]
        self.kinds: dict[str, list[float]] = {}         # ユーザー -> [1 分の始まり, 宛先の種類の数]
        self.recent: dict[Flow, tuple[int | None, float]] = {}  # 直近 1 分に書いた行: 宛先など -> (id, 時刻)
        # 大きな検索や CSV 出力の間も記録を止めないよう、読み取りは別の接続で行う
        self.reader, self.read_lock = self.db, self.lock
        if path != ":memory:":
            self.reader, self.read_lock = sqlite3.connect(path, check_same_thread=False, isolation_level=None), threading.Lock()
            self.reader.row_factory = sqlite3.Row
            self.reader.execute("PRAGMA query_only=ON")

    def add(self, packet: bytes, _mark: int = 0) -> None:
        flow = parse_packet(packet)
        if flow:
            self.add_flow(self.clock(), *flow)

    def add_flow(self, ts: float, ip: str, dst: str, proto: str, port: int | None) -> None:
        with self.lock:                 # 数秒以内の同じ宛先への通信は 1 行にまとめ、回数を数える
            who = self.who(ip)
            key: Flow = (*who, ip, dst, proto, port)
            if key not in self.buffer and key not in self.recent:
                now = self.clock()
                kinds = self.kinds.get(who[0])
                if not kinds or now >= kinds[0] + 60:
                    kinds = self.kinds[who[0]] = [now, 0]
                kinds[1] += 1
                if kinds[1] > MANY:
                    key = (*who, ip, OTHERS, proto, None)
            self.buffer.setdefault(key, [ts, 0])[1] += 1

    def flush(self) -> None:
        """数秒ごとに書く。同じ宛先への通信は 1 分間は同じ行に足し、行数を抑える。"""
        with self.lock:
            rows, self.buffer = self.buffer, {}
            if not rows:
                return
            if not has_room(self.path):
                self.lost += len(rows)
                return
            old = self.clock() - 60
            self.recent = {k: v for k, v in self.recent.items() if v[1] > old}
            self.db.execute("BEGIN")
            try:
                for key, (ts, count) in rows.items():
                    if key in self.recent:
                        self.db.execute("UPDATE traffic SET count=count+? WHERE id=?", (count, self.recent[key][0]))
                    else:
                        self.recent[key] = (self.db.execute(
                            "INSERT INTO traffic(ts,user,device,ip,dst,proto,port,count) VALUES(?,?,?,?,?,?,?,?)",
                            (ts, *key, count)).lastrowid, ts)
                self.db.execute("COMMIT")
            except sqlite3.Error as e:      # 書けなくても、接続の時間切れなどの定期処理は続ける
                log.error("記録を書けません: %s", e)
                self.lost, self.recent = self.lost + len(rows), {}
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")

    def rename(self, user: str, ip: str, since: float, device: str) -> None:
        """端末名は接続の数秒後に確定することがある。それまでに書いた分を直す。"""
        self.flush()
        with self.lock:
            self.db.execute("UPDATE traffic SET device=? WHERE user=? AND ts>=? AND ip=?", (device, user, since, ip))
            self.recent = {}

    def prune(self, days: int) -> None:
        with self.lock:
            self.db.execute("DELETE FROM traffic WHERE ts<?", (self.clock() - days * 86400,))

    def search(self, user: str = "", text: str = "", device: str = "", proto: str = "", port: int | None = None,
               since: float | None = None, until: float | None = None, before: int | None = None,
               limit: int = 200) -> list[dict[str, Any]]:
        self.flush()
        with self.read_lock:
            rows = self.reader.execute(
                "SELECT * FROM traffic WHERE id<? AND ts>=? AND ts<? AND (?='' OR user=?) AND (?='' OR dst=? OR ip=?) AND (?='' OR device=?) "
                "AND (?='' OR proto=?) AND (? IS NULL OR port=?) ORDER BY id DESC LIMIT ?",
                (int(before) if before else 1 << 62, float(since or 0), float(until or 1e12), user, user,
                 text, text, text, device, device, proto, proto, port, port, max(1, min(int(limit), 20000)))).fetchall()
        return [dict(r) | {"service": SERVICES.get((r["proto"], r["port"]), "")} for r in rows]

    def lose(self) -> None:
        self.lost += 1          # 定期処理が監査ログに残す
