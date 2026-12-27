"""監査ログ。

1 件ごとに DB・journald・JSON Lines ファイルへ書き、必要なら外部 syslog にも送る。
各行は直前の行の MAC を含む鍵つきハッシュ鎖になっていて、書き換え・削除・並べ替えを検出できる。
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import queue
import socket
import sqlite3
import ssl
import threading
import time
import unicodedata
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any, cast

log = logging.getLogger("monban_vpn.audit")

WARNING = {"vpn.auth_failed", "vpn.locked", "vpn.rejected", "mfa.failed", "mfa.mail_failed",
           "mfa.mail_limited", "mfa.early_blocked", "admin.login_failed", "admin.locked", "admin.code_failed",
           "admin.confirm_failed", "admin.mail_failed", "admin.mail_limited", "firewall.restored", "log.pruned", "log.forward_dropped",
           "traffic.lost", "user.mail_failed", "log.base_sealed", "psk.load_failed", "proxy.apply_failed"}
NOTICE = {"psk.viewed", "psk.rotated", "settings.updated", "network.updated", "user.created",
          "user.deleted", "user.updated", "user.password_reset", "admin.set", "admin.deleted", "admin.updated",
          "admin.password_changed", "backup.created", "admin.bypass_issued", "admin.bypass_used", "log.exported", "proxy.updated", "backup.restored", "vpn.lease_lost",
          "access.updated", "access.reset"}


def severity(kind: str) -> str:
    return "warning" if kind in WARNING else "notice" if kind in NOTICE else "info"


class Forwarder:
    """外部 syslog (RFC 5424) への転送。詰まっても VPN 本体を待たせない。"""

    def __init__(self) -> None:
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=5000)
        self.target: tuple[str, int, str] | None = None
        self.dropped = 0
        threading.Thread(target=self._run, daemon=True).start()

    def configure(self, host: str, port: int | str, proto: str) -> None:
        self.target = (host, int(port), proto) if host else None

    def put(self, record: dict[str, Any]) -> None:
        if self.target:
            try:
                self.queue.put_nowait(record)
            except queue.Full:
                self.dropped += 1

    @staticmethod
    def format(record: dict[str, Any]) -> bytes:
        level = {"warning": 4, "notice": 5}.get(record["severity"], 6)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record["ts"]))
        body = json.dumps(record, ensure_ascii=False)
        return f"<{13 * 8 + level}>1 {ts} {socket.gethostname()} monban_vpn - {record['kind']} - {body}".encode()

    def _run(self) -> None:
        conn, current = None, None
        while True:
            record = self.queue.get()
            while self.target:
                try:
                    if conn is None or current != self.target:
                        if conn:
                            conn.close()
                        current = self.target
                        host, port, proto = current
                        if proto == "udp":
                            conn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            conn.connect((host, port))
                        else:
                            conn = socket.create_connection((host, port), timeout=10)
                            if proto == "tls":
                                conn = ssl.create_default_context().wrap_socket(conn, server_hostname=host)
                    data = self.format(record)
                    if current[2] != "udp":
                        data = str(len(data)).encode() + b" " + data        # RFC 6587
                    conn.sendall(data)
                    break
                except Exception as e:      # 不正なホスト名は UnicodeError になる。スレッドを止めない
                    log.warning("syslog 転送に失敗、再試行します: %s", e)
                    if conn:
                        conn.close()
                    conn = None
                    time.sleep(10)


def clean(value: Any) -> Any:
    """表示の順序を変える文字や制御文字で、ログを読み違えさせない。"""
    if isinstance(value, str):
        return "".join("?" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") else c for c in value)
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    return [clean(v) for v in value] if isinstance(value, (list, tuple)) else value


class Audit:
    def __init__(self, db: sqlite3.Connection, lock: AbstractContextManager[Any], key: bytes, path: str | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.db, self.lock, self.clock, self.path = db, lock, clock, path
        self.key = hmac.digest(key, b"vpngate audit chain", "sha256")
        self.forwarder = Forwarder()
        base = db.execute("SELECT mac FROM audit_base WHERE mac LIKE '%.legacy'").fetchone()
        head = db.execute("SELECT * FROM audit_head").fetchone()
        if head and hmac.compare_digest(head["mac"], self._head_mac(head["last"], self._last_mac(), "head")):
            # 0.3.0 までの封印。この版の封印に替えるのは一度だけ。先頭を封印していなかった 0.1.0 のログも、
            # このときだけ受け入れる。以後に「古い版のログ」と偽って先頭を消しても、検査で見つかる
            if base:
                self._seal_base(base["mac"].removesuffix(".legacy"))
            db.execute("UPDATE audit_head SET mac=?", (self._head_mac(head["last"], self._last_mac()),))
            if base:
                self.write("log.base_sealed", "system")

    def _mac(self, prev: str, ts: float, kind: str, actor: str, remote: str, detail: str) -> str:
        text = json.dumps([prev, repr(ts), kind, actor, remote, detail], ensure_ascii=False)
        return hmac.digest(self.key, text.encode(), "sha256").hex()

    def _last_mac(self) -> str:
        row = self.db.execute("SELECT mac FROM events ORDER BY id DESC LIMIT 1").fetchone()
        return row["mac"] if row else ""

    def _head_mac(self, last_id: int, mac: str, label: str = "head2") -> str:
        return hmac.digest(self.key, f"{label}:{last_id}:{mac}".encode(), "sha256").hex()

    def _base_mac(self, mac: str) -> str:
        return hmac.digest(self.key, f"base:{mac}".encode(), "sha256").hex()

    def _seal_base(self, mac: str) -> None:
        self.db.execute("REPLACE INTO audit_base VALUES(1,?)", (mac + "." + self._base_mac(mac),))

    def write(self, kind: str, actor: str = "", remote: str = "", **detail: Any) -> None:
        # ログ行の偽造 (改行の挿入など) を防ぐ
        actor, remote = ("".join(c if c.isprintable() else "?" for c in str(v))[:200] for v in (actor, remote))
        detail = clean(detail)
        text = json.dumps(detail, ensure_ascii=False) if detail else ""
        if len(text) > 8000:                # JSON として壊さずに切り詰める
            text = json.dumps({"truncated": text[:4000]}, ensure_ascii=False)
        with self.lock:
            ts = self.clock()
            mac = self._mac(self._prev_mac(), ts, kind, actor, remote, text)
            self.db.execute("BEGIN")
            try:
                cur = self.db.execute("INSERT INTO events(ts,kind,actor,remote,detail,mac) VALUES(?,?,?,?,?,?)",
                                      (ts, kind, actor, remote, text, mac))
                row_id = cast(int, cur.lastrowid)
                # 末尾の切り捨ても検出できるよう、最新行を別に封印しておく
                self.db.execute("REPLACE INTO audit_head VALUES(1,?,?)",
                                (row_id, self._head_mac(row_id, mac)))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            record = {"id": row_id, "ts": ts, "severity": severity(kind), "kind": kind,
                      "actor": actor, "remote": remote, "detail": detail, "mac": mac}
            line = json.dumps(record, ensure_ascii=False)
            if self.path:
                try:                                    # logrotate 後も追従するよう毎回開く
                    fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "w") as f:
                        f.write(line + "\n")
                except OSError as e:
                    log.error("監査ログファイルに書けません: %s", e)
        log.log(logging.WARNING if record["severity"] == "warning" else logging.INFO, "%s", line)
        self.forwarder.put(record)

    def _prev_mac(self) -> str:
        """鎖の 1 つ前の MAC。保持期限で全ての行が消えたときは、封印してある値から続ける (verify と同じ見方)。"""
        row = self.db.execute("SELECT mac FROM events ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            return cast(str, row["mac"])
        base = self.db.execute("SELECT mac FROM audit_base").fetchone()
        return cast(str, base["mac"]).partition(".")[0] if base else ""

    def verify(self) -> dict[str, Any]:
        """鎖をたどり、最初に壊れている行の id を返す (正常なら None)。"""
        with self.lock:
            last, count = 0, 0
            prev: str | None = None
            for r in self.db.execute("SELECT * FROM events ORDER BY id"):
                if prev is None:        # 保持期限で削除した直後の先頭は、直前の MAC を保存してある
                    base = self.db.execute("SELECT mac FROM audit_base").fetchone()
                    prev, _, seal = base["mac"].partition(".") if base else ("", "", "")
                    if base and not hmac.compare_digest(seal, self._base_mac(prev)):
                        return {"ok": False, "count": count, "bad_id": r["id"]}
                if self._mac(prev, r["ts"], r["kind"], r["actor"], r["remote"], r["detail"]) != r["mac"]:
                    return {"ok": False, "count": count, "bad_id": r["id"]}
                prev, last, count = r["mac"], r["id"], count + 1
            head = self.db.execute("SELECT * FROM audit_head").fetchone()
            # 起動のたびに必ず 1 件書くので、空なら消されている
            if head is None or not count or head["last"] != last or head["mac"] != self._head_mac(last, prev or ""):
                return {"ok": False, "count": count, "bad_id": last + 1}
            return {"ok": True, "count": count, "bad_id": None}

    def prune(self, days: int) -> None:
        with self.lock:
            row = self.db.execute("SELECT id,mac FROM events WHERE ts<? ORDER BY id DESC LIMIT 1",
                                  (self.clock() - days * 86400,)).fetchone()
            if not row:
                return
            self.db.execute("BEGIN")
            try:
                n = self.db.execute("DELETE FROM events WHERE id<=?", (row["id"],)).rowcount
                self._seal_base(row["mac"])
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.write("log.pruned", "system", count=n, days=days)
