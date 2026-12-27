"""SQLite 永続化。開くのは root で動く core だけ。"""
from __future__ import annotations

import os
import sqlite3
from typing import Any

# 表の 1 行。書き込む前の行は dict のまま渡すことがある
Row = sqlite3.Row | dict[str, Any]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  name TEXT PRIMARY KEY, department TEXT NOT NULL DEFAULT '', email TEXT NOT NULL, nthash BLOB NOT NULL,
  mfa INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1,
  max_sessions INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '',
  static_ip TEXT UNIQUE,
  created REAL NOT NULL, last_login REAL, last_remote TEXT, consent TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS admins(
  name TEXT PRIMARY KEY, email TEXT NOT NULL, pwhash TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  sid TEXT PRIMARY KEY, user TEXT NOT NULL, ifname TEXT NOT NULL, ifindex INTEGER NOT NULL,
  ip TEXT NOT NULL, remote TEXT NOT NULL, pid INTEGER NOT NULL,
  state TEXT NOT NULL, started REAL NOT NULL, authorized REAL, lease TEXT);
CREATE TABLE IF NOT EXISTS failures(ts REAL NOT NULL, scope TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS failures_scope ON failures(scope, ts);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL,
  remote TEXT NOT NULL, detail TEXT NOT NULL, mac TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS audit_head(one INTEGER PRIMARY KEY, last INTEGER NOT NULL, mac TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_base(one INTEGER PRIMARY KEY, mac TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history(
  sid TEXT PRIMARY KEY, user TEXT NOT NULL, ifname TEXT NOT NULL, pid INTEGER NOT NULL,
  ip TEXT NOT NULL, remote TEXT NOT NULL, mfa INTEGER NOT NULL,
  started REAL NOT NULL, authorized REAL, ended REAL, reason TEXT,
  bytes_in INTEGER, bytes_out INTEGER, origin TEXT NOT NULL DEFAULT '{}',
  device TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS usage(
  day TEXT NOT NULL, user TEXT NOT NULL, device TEXT NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  PRIMARY KEY(day, user, device)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS events_actor ON events(actor);
CREATE INDEX IF NOT EXISTS history_user ON history(user, started);
CREATE INDEX IF NOT EXISTS history_started ON history(started);
"""


# スキーマを変えるときは、ここに「版 n から n+1 へ上げる SQL」を足す (SCHEMA も最新の形に直す)
MIGRATIONS = ["""CREATE TABLE usage(
  day TEXT NOT NULL, user TEXT NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  PRIMARY KEY(day, user)) WITHOUT ROWID""",
              """ALTER TABLE history ADD COLUMN device TEXT NOT NULL DEFAULT '';
CREATE TABLE usage_new(
  day TEXT NOT NULL, user TEXT NOT NULL, device TEXT NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
  PRIMARY KEY(day, user, device)) WITHOUT ROWID;
INSERT INTO usage_new SELECT day, user, '', bytes_in, bytes_out FROM usage;
DROP TABLE usage;
ALTER TABLE usage_new RENAME TO usage""",
              # 以前の版は封印していなかった。Audit が起動時に一度だけ封印し、記録に残す
              "UPDATE audit_base SET mac=mac || '.legacy'"]
VERSION = 1 + len(MIGRATIONS)


def migrate(con: sqlite3.Connection) -> None:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version > VERSION:
        raise RuntimeError(f"DB の版 {version} は、このパッケージ (版 {VERSION}) より新しいため開けません")
    if version:
        for i in range(version, VERSION):
            con.executescript(f"BEGIN; {MIGRATIONS[i - 1]}; PRAGMA user_version={i + 1}; COMMIT;")
    con.executescript(SCHEMA)
    con.execute(f"PRAGMA user_version={VERSION}")


def connect(path: str) -> sqlite3.Connection:
    if path != ":memory:":
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    con = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA secure_delete=ON")
    migrate(con)
    return con
