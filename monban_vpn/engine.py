"""業務ロジック本体。状態の変更は全てここを通る。

- VPN 認証 (RADIUS から) と失敗回数の制限
- セッションの開始・メールコードによる解放・切断
- 管理画面のログイン (パスワード + メールコード) と各種管理操作
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from . import access, backup, config, crypto, db as database, dhcp, mailer, network, ops, origin, proxy, traffic, wpad
from .audit import Audit, severity
from .errors import UserError
from .config import Config
from .firewall import Firewall
from .network import Network

log = logging.getLogger("monban_vpn.engine")

USERNAME = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}\Z")      # メールアドレスも名前に使える
EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\Z")
PPP_IF = re.compile(r"^ppp[0-9]{1,5}\Z")

FAIL_WINDOW = 15 * 60
FAIL_PER_SOURCE = 5         # 同一ユーザー名 + 接続元
FAIL_PER_USER = 25          # 同一ユーザー名 (接続元を変える攻撃)
FAIL_PER_IP = 100           # 同一接続元 (ユーザー名を変える攻撃)。同じ拠点の多人数が共有するので大きめにする
MAIL_PER_HOUR = 10
CODE_ATTEMPTS = 5
RESEND_WAIT = 60
RESEND_MAX = 3
MISSES_PER_HOUR = 3         # コードを入力しない接続がこの回数あると、次からは入力前のインターネットも止める
ADMIN_IDLE = 15 * 60
ADMIN_LIFETIME = 8 * 3600
MAIL_RETRY = (5, 15, 30, 60, 90)       # 送信サーバーが混雑しているときに再送するまでの秒数
USAGE_EVERY = 60            # 通信量を DB に書く間隔 (秒)
ROUTES_EVERY = 60           # サーバーの経路が変わっていないかを見る間隔 (秒)
RESERVE_SECONDS = 90        # 認証してから、ppp の接続が始まるまで、アドレスを取っておく時間
RESERVE_FRESH = 20          # この時間までの予約は「認証の途中」とみなし、ほかの接続に譲らない

SETTINGS = {
    "site_name": "VPN",
    "smtp_host": "", "smtp_port": 587, "smtp_security": "starttls",
    "smtp_user": "", "smtp_password": "", "smtp_from": "", "smtp_from_name": "", "smtp_reply_to": "", "alert_to": "",
    "syslog_host": "", "syslog_port": 6514, "syslog_proto": "tls", "log_retention_days": 400, "traffic_retention_days": 90,
    "code_ttl_min": 5, "pending_timeout_min": 10, "session_max_hours": 12,
}
SETTING_RANGES = {"syslog_port": (1, 65535), "log_retention_days": (30, 3650), "traffic_retention_days": (7, 3650),
                  "smtp_port": (1, 65535), "code_ttl_min": (1, 15),
                  "pending_timeout_min": (2, 30), "session_max_hours": (1, 168)}


# 通知先アドレスへ知らせる出来事
ALERTS = {
    "vpn.locked": "VPN の認証失敗が続き、接続を制限しました",
    "mfa.early_blocked": "確認コードを入力しない接続が続き、入力前の通信を止めました",
    "admin.locked": "管理画面のログイン失敗が続き、制限しました",
    "admin.set": "管理者が追加または再設定されました",
    "admin.updated": "管理者のメールアドレスが変更されました",
    "admin.deleted": "管理者が削除されました",
    "admin.password_changed": "管理者パスワードが変更されました",
    "admin.bypass_issued": "非常用ログインコードが発行されました",
    "psk.rotated": "共通フレーズが変更されました",
    "backup.created": "バックアップが作成されました",
    "backup.restored": "バックアップから復元されました",
    "network.updated": "アドレス設定が変更されました",
    "settings.updated": "設定が変更されました",
    "proxy.updated": "プロキシ設定が変更されました",
    "access.updated": "IP アドレスによるアクセス制限が変更されました",
    "access.reset": "IP アドレスによるアクセス制限が解除されました",
    "user.created": "ユーザーが追加されました",
    "user.updated": "ユーザーの設定が変更されました",
    "user.password_reset": "ユーザーのパスワードが再設定されました",
    "user.deleted": "ユーザーが削除されました",
    "firewall.restored": "遮断ルールが消えたため復旧しました",
    "firewall.routes_changed": "サーバーの経路が変わったため、遮断ルールを作り直しました",
}
ALERT_INTERVAL = 600        # 外から起こせるものと、続けて行う作業は、同じ種類の通知を 10 分に 1 通まで。残りは件数で知らせる
THROTTLED = {"vpn.locked", "mfa.early_blocked", "admin.locked", "firewall.restored", "firewall.routes_changed", "user.created", "user.updated", "user.password_reset", "user.deleted"}
LOCKED_INTERVAL = 60        # 拒否が続く間は、同じ相手の記録を 1 分に 1 件にまとめる
AGENTS_LOGGED = 3           # 1 回の接続で記録する User-Agent の数
HOST = re.compile(r"^(?!\.)(?!.*\.\.)[A-Za-z0-9._:-]{0,253}\Z")


@dataclass
class Challenge:
    hash: crypto.CodeHash
    expires: float
    attempts: int = 0


@dataclass
class Pending:
    """認証待ちセッションの、メモリ上だけに置く状態。"""
    challenge: Challenge | None = None
    sent_at: float = 0
    sends: int = 0
    agent: str = ""
    agents: int = 0
    need_code: bool = True
    need_consent: bool = False
    limited: bool = False           # 入力しない接続が続いたため、入力前は何も通さない
    mail_state: str = "sending"     # sending / sent / failed / limited


@dataclass
class Reservation:
    """認証に成功し、ppp の接続完了を待っている IP。"""
    user: str
    expires: float
    remote: str
    port: int | None        # 接続元の L2TP ポート
    ifname: str
    lease: dict[str, Any] | None = None


@dataclass
class AdminSession:
    name: str
    remote: str
    created: float
    seen: float
    csrf: str
    challenge: Challenge | None     # None ならログイン完了


class Console(str):
    """サーバーの root が CLI から行う操作の actor。同じ名前の管理者がいても区別できるよう、文字列の中身でなく型で見分ける。"""


ROOT = Console("root")


def mask_email(addr: str) -> str:
    local, _, domain = addr.partition("@")
    return local[:2] + "***@" + domain


def mail_text(name: str) -> str:
    """端末名は接続する側が自由に決められるので、メールに URL や文章を書かせない。"""
    if not name or re.fullmatch(r"[A-Za-z0-9_-]{1,32}|名前なし( \([0-9.]{7,15}\))?", name):
        return name
    return "不明 (名前に使えない文字があります)"


def valid_password(password: object, *forbidden: str, legacy: bool = False) -> str:
    """legacy: 既存の機器から同じパスワードを引き継ぐ場合。利用者に変更を求めずに移行できるようにする。"""
    if legacy:
        if not isinstance(password, str) or not re.match(r"^[!-~]{6,128}\Z", password):
            raise UserError("引き継ぐパスワードは、空白以外の半角 6〜128 文字にしてください")
        return password
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise UserError("パスワードは 12〜128 文字にしてください")
    if not all(33 <= ord(c) <= 126 for c in password):
        raise UserError("パスワードには空白以外の半角英数字・記号だけを使ってください")
    if len(set(password)) < 6:
        raise UserError("パスワードが単純すぎます")
    if any(f and f.lower() in password.lower() for f in forbidden):
        raise UserError("パスワードにユーザー名を含めないでください")
    return password


class Engine:
    def __init__(self, cfg: Config, db: sqlite3.Connection, vault: crypto.Vault, fw: Firewall,
                 audit_path: str | None = None, send_mail: Callable[..., None] = mailer.send,
                 clock: Callable[[], float] = time.time, spawn: Callable[..., object] | None = None,
                 kill: Callable[[database.Row], object] | None = None, alive: Callable[[int, str, int], bool] | None = None,
                 restart_l2tp: Callable[[], object] | None = None,
                 interfaces: Callable[[], list[dict[str, str]]] = network.host_interfaces,
                 probe: Callable[[str, int | None], dict[str, Any]] = origin.probe,
                 peer: Callable[[str], tuple[str, int] | None] = origin.peer,
                 dhcp_client: Callable[..., dhcp.Client] = dhcp.Client, web_path: str = ":memory:",
                 traffic_path: str = ":memory:", proxy_service: Callable[[str], object] = proxy.service,
                 public_ip: Callable[[Network], object] = network.apply_public_ip,
                 set_psk: Callable[[str], object] = ops.set_psk,
                 counters: Callable[[str, int], tuple[int, int] | None] = network.counters,
                 sleep: Callable[[float], object] = time.sleep) -> None:
        self.cfg, self.db, self.vault, self.fw = cfg, db, vault, fw
        self.send_mail, self.clock = send_mail, clock
        self.spawn = spawn or (lambda f, *a: threading.Thread(target=f, args=a, daemon=True).start())
        self.kill = kill or self._kill_pppd
        self.alive = alive or self._pppd_alive
        self.lock = threading.RLock()
        self.pending: dict[str, Pending] = {}
        self.admin_sessions: dict[str, AdminSession] = {}
        self.mails: dict[str, list[float]] = {}
        self.reserved: dict[str, Reservation] = {}      # 認証済みで接続完了待ちの IP
        self.restart_l2tp = restart_l2tp or self._restart_l2tp
        self.interfaces, self.probe, self.peer = interfaces, probe, peer
        self.dhcp_client, self.proxy_service, self.set_psk = dhcp_client, proxy_service, set_psk
        self.renewing: set[str] = set()
        self.audit = Audit(db, self.lock, vault.key, audit_path, clock)
        self.alerted: dict[str, tuple[float, int]] = {}     # 種類 -> (最後に送った時刻, その後に省いた件数)
        self.acquiring: list[tuple[str, int]] = []          # DHCP サーバーに問い合わせ中の (ユーザー名, 枠)
        self.gone: set[str] = set() # 切断したが、DB から消せていないセッション
        self.freed: dict[str, tuple[str, float]] = {}       # IP -> (最後に使ったユーザー, 切断した時刻)
        self.refused: dict[tuple[str, str, str], tuple[float, int]] = {}    # (種類, 名前, 接続元) -> (最後に記録した時刻, その後に省いた件数)
        self.net_error: str | None = None
        self.public_ip = public_ip
        self.counters, self.sleep = counters, sleep
        self.meter: dict[str, dict[str, Any]] = {}      # sid -> 最新の通信量と速度
        self.metered: float = 0                         # 最後に DB へ書いた時刻
        self.routes_at: float = 0                       # 最後に経路を見た時刻
        self.mailer = threading.Semaphore(2)    # 送信サーバーは同時接続数を制限していることが多い
        self._load_network()
        self.access = self.fw.access = access.parse(self._load(access.DEFAULTS), cfg.admin_networks)
        self.web = self.fw.web = proxy.parse(self._load(proxy.DEFAULTS))
        self.names = origin.Names(clock)
        # 割り当てた IP -> (ユーザー名, 端末名)
        self.ip_user = {r["ip"]: (r["user"], r["device"]) for r in db.execute(
            "SELECT s.ip, s.user, h.device FROM sessions s JOIN history h USING(sid)")}
        self.traffic = traffic.TrafficLog(traffic_path, lambda ip: self.ip_user.get(ip, ("?", "")), clock)
        self.weblog = proxy.WebLog(web_path, lambda ip: self.ip_user.get(ip, ("?", "")), clock, self._proxy_flow)
        self._configure_syslog()

    # ---- 共通 ----------------------------------------------------------------
    def event(self, kind: str, actor: str = "", remote: str = "", **detail: Any) -> None:
        self.audit.write(kind, actor, remote, **detail)
        if kind in ALERTS:
            self._alert(kind, actor, remote, detail.get("user") or detail.get("admin") or "")

    def _alert(self, kind: str, actor: str, remote: str, target: str = "",
               before: dict[str, Any] | None = None) -> None:
        """before は変更前の設定。通知先や送信サーバーを変えて、通知を止めることを防ぐ。"""
        with self.lock:
            now, (last, skipped) = self.clock(), self.alerted.get(kind, (0, 0))
            if kind in THROTTLED and now < last + ALERT_INTERVAL:
                self.alerted[kind] = (last, skipped + 1)
                return
            self.alerted[kind] = (now, 0)
        clean, target = (v if not v or self._mailable(kind, v) else "(登録のない名前)" for v in (actor, target))
        self._mail_alert(kind, f"{ALERTS[kind]}。\n\n" + (f"操作した管理者: {clean}\n対象: {target}\n" if target else f"対象: {clean}\n")
                         + f"接続元: {remote or '-'}\n"
                         f"日時: {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now))}\n"
                         + (f"前回の通知から、同じ種類の出来事が他に {skipped} 件ありました。\n" if skipped else ""), before)

    def _mailable(self, kind: str, name: str) -> bool:
        """ログイン画面では誰でも好きな名前を試せる。偽の連絡先などを警告メールに載せさせない。"""
        if not USERNAME.match(name) or not kind.endswith(".locked"):
            return bool(USERNAME.match(name))
        with self.lock:
            return self.db.execute("SELECT 1 FROM admins WHERE name=? UNION SELECT 1 FROM users WHERE name=?", (name, name)).fetchone() is not None

    def _mail_alert(self, kind: str, text: str, before: dict[str, Any] | None = None) -> None:
        conf, sent = self.settings(), set()
        for c in filter(None, (before, conf)):
            for to in c["alert_to"].split():
                if to not in sent:
                    sent.add(to)
                    self.spawn(self._deliver, Pending(), {"user": "alert", "remote": ""}, to, f"[{conf['site_name']}] " + ALERTS[kind],
                               text + "\n詳しくは管理画面の「ログ」を確認してください。\n", "alert", c if c["smtp_host"] else None)

    def _summarize(self, now: float) -> None:
        """省いた通知と記録の件数を、間隔が過ぎたら必ず残す。"""
        for kind, (last, skipped) in list(self.alerted.items()):
            if now >= last + ALERT_INTERVAL:
                del self.alerted[kind]
                if skipped:
                    self.alerted[kind] = (now, 0)
                    self._mail_alert(kind, f"{ALERTS[kind]}。\n\n前回の通知から、同じ種類の出来事が他に {skipped} 件ありました。\n")
        for key, (last, skipped) in list(self.refused.items()):
            if now >= last + LOCKED_INTERVAL:
                del self.refused[key]
                if skipped:
                    self.audit.write(*key, repeated=skipped)

    def _locked_event(self, kind: str, name: str, remote: str, **detail: Any) -> None:
        key = kind, name, remote
        last, skipped = self.refused.get(key, (0, 0))
        if self.clock() < last + LOCKED_INTERVAL:
            self.refused[key] = (last, skipped + 1)
            return
        self.refused[key] = (self.clock(), 0)
        self.event(kind, name, remote, **detail, **({"repeated": skipped} if skipped else {}))

    @staticmethod
    def _restart_l2tp() -> None:
        ops.request("l2tp-restart")

    def _configure_syslog(self) -> None:
        conf = self.settings()
        self.audit.forwarder.configure(conf["syslog_host"], conf["syslog_port"], conf["syslog_proto"])

    @property
    def portal_url(self) -> str:
        return self.cfg.portal_url or f"http://{self.net.gateway_ip}/"

    def _load(self, defaults: Mapping[str, Any]) -> dict[str, Any]:
        out = dict(defaults)
        with self.lock:
            for row in self.db.execute("SELECT key,value FROM settings").fetchall():
                if row["key"] in out:
                    out[row["key"]] = json.loads(self.vault.open(row["value"], "setting:" + row["key"]))
        return out

    def _store(self, values: Mapping[str, Any]) -> None:
        for key, value in values.items():
            self.db.execute("REPLACE INTO settings VALUES(?,?)",
                            (key, self.vault.seal(json.dumps(value).encode(), "setting:" + key)))

    def _load_network(self) -> None:
        raw = self.network_settings()
        try:
            net, self.net_error = network.parse(raw, self.interfaces()), None
        except ValueError as e:         # 起動時に LAN 側 IF がまだ無い場合など。直るまで接続は拒否する
            net, self.net_error = network.parse(raw | {"address_mode": "local"}), str(e)
        self.net = self.fw.net = net
        self.public_ip(net)

    def _dhcp(self) -> dhcp.Client:
        return self.dhcp_client(self.net.lan_iface, self.net.lan_network, self.net.lan_ip)

    def settings(self) -> dict[str, Any]:
        return self._load(SETTINGS)

    def network_settings(self) -> dict[str, Any]:
        return self._load(network.DEFAULTS)

    def _user(self, name: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()

    def _need_user(self, name: str) -> sqlite3.Row:
        user = self._user(name)
        if not user:
            raise UserError("ユーザーが見つかりません")
        return user

    def _fail(self, *scopes: str) -> None:
        now = self.clock()
        self.db.executemany("INSERT INTO failures VALUES(?,?)", [(now, s) for s in scopes])

    def _fail_count(self, scope: str) -> int:
        return self.db.execute("SELECT count(*) FROM failures WHERE scope=? AND ts>?",
                               (scope, self.clock() - FAIL_WINDOW)).fetchone()[0]

    def _forget_failures(self, kind: str, name: str) -> None:
        """この名前の失敗を消す。失敗した接続元の、接続元ごとの合計も一緒に消す (ほかの人が巻き込まれたままにしない)。"""
        prefix = f"{kind}:src:{name}|"
        rows = self.db.execute("SELECT DISTINCT scope FROM failures WHERE substr(scope,1,?)=?",
                               (len(prefix), prefix)).fetchall()
        gone = [f"{kind}:user:{name}", *(f"{kind}:ip:{r['scope'].split('|', 1)[1]}" for r in rows)]
        self.db.execute(f"DELETE FROM failures WHERE substr(scope,1,?)=? OR scope IN ({','.join('?' * len(gone))})",
                        (len(prefix), prefix, *gone))

    def _scopes(self, kind: str, name: str, remote: str) -> dict[str, int]:
        return {f"{kind}:src:{name}|{remote}": FAIL_PER_SOURCE,
                f"{kind}:user:{name}": FAIL_PER_USER,
                f"{kind}:ip:{remote}": FAIL_PER_IP}

    def _locked(self, scopes: Mapping[str, int]) -> bool:
        return any(self._fail_count(s) >= limit for s, limit in scopes.items())

    def _mail_allowed(self, name: str, limit: int = MAIL_PER_HOUR) -> bool:
        now = self.clock()
        recent = [t for t in self.mails.get(name, []) if t > now - 3600]
        if len(recent) >= limit:
            self.mails[name] = recent
            return False
        self.mails[name] = recent + [now]
        return True

    def _new_challenge(self) -> tuple[str, Challenge]:
        code = crypto.new_code()
        ttl = self.settings()["code_ttl_min"] * 60
        return code, Challenge(crypto.CodeHash(code), self.clock() + ttl)

    # ---- VPN 認証 (RADIUS) ----------------------------------------------------
    def authenticate_ppp(self, raw_name: str, auth_challenge: bytes, peer_challenge: bytes, nt_response: bytes,
                         ifname: str) -> tuple[str, str] | None:
        peer = self.peer(ifname) if PPP_IF.match(ifname) else None
        if not peer:            # 接続元が不明だと失敗回数の制限も監査もできないので拒否する
            self.event("vpn.rejected", raw_name[:64], "", reason="unknown origin", ifname=ifname)
            return None
        return self.authenticate(raw_name, auth_challenge, peer_challenge, nt_response, *peer, ifname)

    def authenticate(self, raw_name: str, auth_challenge: bytes, peer_challenge: bytes, nt_response: bytes, remote: str,
                     port: int | None = None, ifname: str = "") -> tuple[str, str] | None:
        """成功時は (MS-CHAPv2 の authenticator response, 割り当てる IP)、失敗時は None。"""
        plain = raw_name.rpartition("\\")[2]        # Windows の DOMAIN\user
        name = plain.lower()
        if not self.access.vpn_ok(remote):      # 通常は IPsec の入口で遮断済み。二重の確認
            self._locked_event("vpn.rejected", "?", remote, tried=name[:64], reason="source address")
            return None
        with self.lock:
            known = USERNAME.match(name)
            # 存在しない名前は 1 つにまとめ、failures を際限なく増やさせない
            user = self._user(name) if known else None
            scopes = self._scopes("vpn", name if user else "?", remote)
            limits = dict(scopes)
            if user and self.db.execute("SELECT 1 FROM history WHERE user=? AND remote=? AND authorized>? LIMIT 1",
                                        (name, remote, self.clock() - 30 * 86400)).fetchone():
                # 他人がわざと失敗しても、いつもの場所にいる本人は締め出さない。
                # 同じ拠点の誰かが止められても困るので、接続元ごとの合計も当てはめない。名前 + 接続元の制限は残る
                del limits[f"vpn:user:{name}"], limits[f"vpn:ip:{remote}"]
            if self._locked(limits):
                self._locked_event("vpn.locked", name if user else "?", remote, tried=name[:64])
                return None
            nthash = self.vault.open(user["nthash"], "nt:" + name) if user else b"\x00" * 16
            expect = crypto.mschapv2_nt_response(nthash, peer_challenge, auth_challenge, plain)
            good = hmac.compare_digest(expect, nt_response)
            if not (user and good and user["enabled"]):
                self._fail(*scopes)
                self.event("vpn.auth_failed", name, remote,
                           reason="disabled" if user and good else "credentials")
                return None
        try:                        # DHCP は数秒かかり得るので、ロックの外で行う
            ip = self._allocate(user, remote, port, ifname)
        except dhcp.DhcpError as e:
            self.event("vpn.rejected", name, remote, reason=str(e))
            return None
        self.event("vpn.auth_ok", name, remote, ip=ip)
        return crypto.mschapv2_authenticator(nthash, nt_response, peer_challenge,
                                             auth_challenge, plain), ip

    def _recheck(self, user: sqlite3.Row) -> None:
        """認証してからアドレスが決まるまでの間に、パスワードを変えたり止めたりした利用者を通さない。"""
        now = self._user(user["name"])
        if not now or not now["enabled"] or now["nthash"] != user["nthash"]:
            raise dhcp.DhcpError("認証の途中で、パスワードか利用者の状態が変わりました")

    def _allocate(self, user: sqlite3.Row, remote: str, port: int | None, ifname: str) -> str:
        if self.net_error:
            raise dhcp.DhcpError(self.net_error)
        hold = Reservation(user["name"], self.clock() + RESERVE_SECONDS, remote, port, ifname)
        if self.net.dhcp:
            return self._allocate_dhcp(user, hold)
        with self.lock:
            self._recheck(user)
            # 固定 IP があればそれを、なければ範囲内の空きを割り当てる
            self._expire_reservations()
            self._limit_reservations(user, ifname)
            ip = user["static_ip"]
            used = {r["ip"] for r in self.db.execute("SELECT ip FROM sessions")} | set(self.reserved)
            # 複数の端末を使うユーザーでは、最初の端末が固定 IP を使い、2 台目からは範囲内から割り当てる
            if ip in used:
                old = self._replaced(user, remote)
                if ip in self.reserved or (old and old["ip"] == ip):
                    pass                        # 自分の前の接続から引き継ぐ
                elif user["max_sessions"] > 1:
                    ip = None                   # 2 台目からは範囲内のアドレスを使う
                else:                           # 固定 IP は、前の接続が片付くまで待ってもらう
                    raise dhcp.DhcpError("固定 IP を使う前の接続が残っています。少し待ってから接続し直してください")
            if not ip:
                used |= {r[0] for r in self.db.execute(
                    "SELECT static_ip FROM users WHERE static_ip IS NOT NULL")}

                def freed(i: str) -> float:       # 他人が使った直後の IP は後回し。前の人あての通信が届くのを避ける
                    who, ts = self.freed.get(i, ("", 0))
                    return ts if who != user["name"] and ts > self.clock() - 7200 else 0
                ip = min((i for i in self.net.dynamic_ips() if i not in used), key=freed, default=None)
            if not ip:
                raise dhcp.DhcpError("割り当てられるアドレスがありません")
            self.reserved[ip] = hold
            return ip

    def _limit_reservations(self, user: sqlite3.Row, ifname: str) -> None:
        """接続を途中でやめることを繰り返しても、1 人でアドレスを使い切れないようにする。"""
        for ip, hold in list(self.reserved.items()):
            if ifname and hold.ifname == ifname:        # 同じ名前が再び使われたなら、前の接続はもうない
                del self.reserved[ip]
        mine = [(ip, hold) for ip, hold in self.reserved.items() if hold.user == user["name"]]
        for ip, hold in mine[:max(0, len(mine) + 1 - user["max_sessions"])]:
            if hold.expires > self.clock() + RESERVE_SECONDS - RESERVE_FRESH:
                # 認証の途中の予約は譲らない。パスワードだけを知る人に、本人の接続を邪魔させないため
                raise dhcp.DhcpError("この利用者の別の端末が接続中です。少し待ってから接続し直してください")
            del self.reserved[ip]

    def _replaced(self, user: sqlite3.Row, remote: str) -> sqlite3.Row | None:
        """新しい接続がアドレスを引き継ぐ、前の接続。

        確認コードを求めるユーザーでは、パスワードだけで認証済みの接続を切れないようにする。新しい接続は別の
        アドレスを受け取り、コードが入った時点で _authorize が古い方を片付ける。ただし、1 台だけのユーザーが
        同じ接続元からつなぎ直したときは、前の接続がもう切れているなら、そのアドレスを引き継ぐ。"""
        rows = self.db.execute("SELECT * FROM sessions WHERE user=? ORDER BY started", (user["name"],)).fetchall()
        limit = user["max_sessions"]
        if not user["mfa"] and not self._needs_consent(user):
            return rows[0] if len(rows) >= limit else None
        waiting = [r for r in rows if r["state"] == "pending"]
        if len(waiting) >= limit:
            return waiting[0]
        return next((r for r in rows if limit == 1 and r["remote"] == remote
                     and not self.alive(r["pid"], r["ifname"], r["ifindex"])), None)

    def _allocate_dhcp(self, user: sqlite3.Row, hold: Reservation) -> str:
        name = user["name"]
        with self.lock:
            self._expire_reservations()
            self._limit_reservations(user, hold.ifname)
            old = self._replaced(user, hold.remote)
            taken = {json.loads(r["lease"])["slot"] for r in self.db.execute(
                "SELECT lease FROM sessions WHERE user=? AND lease IS NOT NULL", (name,))}
            taken |= {h.lease["slot"] for h in self.reserved.values() if h.user == name and h.lease}
            taken |= {slot for who, slot in self.acquiring if who == name}     # 同時に接続中の、ほかの端末
            # 切断される前の接続があれば、その枠 (= 同じ IP) を引き継ぐ
            slot = json.loads(old["lease"])["slot"] if old and old["lease"] else \
                next(i for i in range(len(taken) + 1) if i not in taken)
            client = self._dhcp()
            self.acquiring.append((name, slot))
        try:
            lease = client.acquire(dhcp.identity(name, slot))
            now = self.clock()
            hold.lease = self._timed(lease, now) | {"slot": slot}
            hold.expires = now + RESERVE_SECONDS
            with self.lock:
                # ほかの人が使っていれば断る。自分の接続でも、引き継ぐと決めたもの以外は横取りしない
                other = any(r["sid"] != (old["sid"] if old else None)
                            and (r["user"] != name or self.alive(r["pid"], r["ifname"], r["ifindex"]))
                            for r in self.db.execute("SELECT * FROM sessions WHERE ip=?", (lease["ip"],)))
                held = self.reserved.get(lease["ip"])
                if other or (held and held.user != name):
                    raise dhcp.DhcpError("DHCP サーバーが使用中のアドレスを返しました")
                try:                    # 応答を待つ数秒の間に変わることがある
                    self._recheck(user)
                except dhcp.DhcpError:
                    if not held and not self.db.execute("SELECT 1 FROM sessions WHERE ip=?", (lease["ip"],)).fetchone():
                        self._release(lease["ip"], hold.lease)
                    raise
                self.reserved[lease["ip"]] = hold
            return lease["ip"]
        finally:
            with self.lock:
                self.acquiring.remove((name, slot))

    @staticmethod
    def _timed(lease: dict[str, Any], now: float) -> dict[str, Any]:
        return lease | {"renew_at": now + lease["seconds"] / 2, "expires": now + lease["seconds"]}

    def _release(self, ip: str, lease: dict[str, Any] | None) -> None:
        """借りた IP を返す。同じ IP を引き継ぐ接続があれば返さない。"""
        if lease and ip not in self.reserved and self.net.dhcp:
            self.spawn(self._dhcp().release, lease)

    def _expire_reservations(self) -> None:
        now = self.clock()
        for ip, hold in list(self.reserved.items()):
            if hold.expires <= now:
                del self.reserved[ip]
                if not self.db.execute("SELECT 1 FROM sessions WHERE ip=?", (ip,)).fetchone():
                    self._release(ip, hold.lease)

    def _renew(self, sid: str) -> None:
        try:
            with self.lock:
                row = self._row(sid)
                if not row or not self.net.dhcp:
                    return
                client, lease = self._dhcp(), json.loads(row["lease"])
            refused = False
            try:
                lease |= self._timed(client.renew(lease), self.clock())
            except dhcp.DhcpError as e:
                refused = isinstance(e, dhcp.Refused)
                lease["renew_at"] = self.clock() + 60
            with self.lock:
                row = self._row(sid)
                if row and (refused or self.clock() >= lease["expires"]):
                    self._drop(row, "lease_lost", release=False)
                elif row:
                    self.db.execute("UPDATE sessions SET lease=? WHERE sid=?", (json.dumps(lease), sid))
        finally:
            self.renewing.discard(sid)

    # ---- セッション -------------------------------------------------------------
    @staticmethod
    def _pppd_alive(pid: int, ifname: str, ifindex: int) -> bool:
        try:
            with open(f"/proc/{int(pid)}/comm") as f:
                comm = f.read().strip()
            with open(f"/sys/class/net/{ifname}/ifindex") as f:
                return comm == "pppd" and int(f.read()) == ifindex
        except (OSError, ValueError):
            return False

    def _kill_pppd(self, row: database.Row) -> None:
        if self._pppd_alive(row["pid"], row["ifname"], row["ifindex"]):
            try:
                os.kill(row["pid"], signal.SIGTERM)
            except ProcessLookupError:
                pass

    def _row(self, sid: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM sessions WHERE sid=?", (sid,)).fetchone()

    def _drop(self, row: database.Row, reason: str, terminate: bool = True, release: bool = True) -> None:
        """先に通信を止め、その後 pppd を終了させる。"""
        self._measure(row)
        try:
            self.fw.remove(row["ifname"], row["ip"])
        except Exception:           # 遮断ルールを変えられなくても、pppd は必ず止める。残った許可は、次の接続か定期処理の前に作り直して消す
            log.exception("遮断ルールから外せません")
            self.fw_dirty = True
        self.pending.pop(row["sid"], None)
        if terminate:
            self.kill(row)
        now = self.clock()
        self.freed[row["ip"]] = row["user"], now
        self.gone.add(row["sid"])       # ディスクがいっぱいで下の削除に失敗しても、通信を再開させない
        try:
            self._save_usage(row)
            self.db.execute("DELETE FROM sessions WHERE sid=?", (row["sid"],))
            self.gone.discard(row["sid"])
            self.db.execute("UPDATE history SET ended=?, reason=? WHERE sid=?", (now, reason, row["sid"]))
            self.event("vpn.disconnected", row["user"], row["remote"], ip=row["ip"], reason=reason, device_name=self._device(row["sid"]),
                       seconds=int(now - row["started"]))
        except sqlite3.Error:           # 残った行は、定期処理がもう一度片付ける
            log.exception("切断の記録を書けません")
        self.meter.pop(row["sid"], None)
        if release and row["lease"]:
            self._release(row["ip"], json.loads(row["lease"]))

    fw_dirty = False

    def _clean_firewall(self) -> None:
        """外し損ねた許可を、DB の内容で作り直して消す。同じ組の新しい接続に、前の許可を引き継がせない。"""
        if self.fw_dirty:
            self._apply_firewall()
            self.fw_dirty = False

    def session_up(self, user: str, ifname: str, ip: str, pid: int, ifindex: int) -> None:
        ip = str(ipaddress.IPv4Address(ip))
        if not PPP_IF.match(ifname):
            raise UserError("不正なセッション情報")
        name = user.rpartition("\\")[2].lower()
        with self.lock:
            self._clean_firewall()
            for old in self.db.execute("SELECT * FROM sessions WHERE ifname=?", (ifname,)).fetchall():
                self._drop(old, "replaced", terminate=False, release=old["ip"] != ip)
            hold = self.reserved.get(ip)
            if hold and hold.user == name and hold.ifname in ("", ifname):
                del self.reserved[ip]
            else:                   # ほかの接続の予約には触らない
                hold = Reservation("", 0, "", None, "")
            remote = hold.remote
            row: dict[str, Any] = {
                "sid": secrets.token_hex(8), "user": name, "ifname": ifname, "ifindex": int(ifindex),
                "ip": ip, "remote": remote, "pid": int(pid), "state": "pending",
                "started": self.clock(), "authorized": None,
                "lease": json.dumps(hold.lease) if hold.lease else None}
            account = self._user(name)
            if not account or not account["enabled"] or hold.user != name:
                self.event("vpn.rejected", name, remote, ip=ip, reason="account or address mismatch")
                self._release(ip, hold.lease)
                self.kill(row)
                return
            for old in self.db.execute("SELECT * FROM sessions WHERE ip=?", (ip,)).fetchall():
                self._drop(old, "replaced", release=False)
            # 認証済みの接続は、新しい接続の認証が済むまで切らない (_authorize)
            self._make_room(account, "pending")
            need = Pending(need_code=bool(account["mfa"]), need_consent=self._needs_consent(account))
            need.limited = need.need_code and self._misses(name) >= MISSES_PER_HOUR
            self.db.execute("INSERT INTO sessions VALUES(:sid,:user,:ifname,:ifindex,:ip,:remote,:pid,"
                            ":state,:started,:authorized,:lease)", row)
            guess = self.names.guess(remote)
            self.ip_user[ip] = name, guess
            self.db.execute("INSERT INTO history(sid,user,ifname,pid,ip,remote,mfa,started,device,origin) VALUES"
                            "(:sid,:user,:ifname,:pid,:ip,:remote,:mfa,:started,:device,:origin)",
                            row | {"mfa": account["mfa"], "device": guess,
                                   "origin": json.dumps({"device_name": guess} if guess else {}, ensure_ascii=False)})
            self.fw.add_session(ifname, ip, need.need_code and not need.limited)
            self.event("vpn.connected", name, remote, ip=ip, mfa=bool(account["mfa"]), **({"device_name": guess} if guess else {}))
            self.spawn(self._record_origin, row, hold.port)
            if need.need_code or need.need_consent:
                self.pending[row["sid"]] = need
                if need.limited and self.net.before_code == "internet" and self.web["mode"] == "off":
                    self.event("mfa.early_blocked", name, remote, ip=ip)
                if need.need_code:
                    self._send_code(row, account)
            else:
                self._authorize(row)

    def _misses(self, name: str) -> int:
        """この 1 時間に、コードを入力しないまま終わったか、いま待っている接続の数。コードを入力すれば 0 に戻る。

        終わり方では区別しない。時間切れの前に自分で切れば、数えられずに済んでしまうため。
        """
        since = self.db.execute("SELECT max(authorized) at FROM history WHERE user=? AND mfa=1", (name,)).fetchone()["at"] or 0
        return int(self.db.execute("SELECT count(*) n FROM history WHERE user=? AND mfa=1 AND authorized IS NULL AND started>?",
                                   (name, max(since, self.clock() - 3600))).fetchone()["n"])

    def _record_origin(self, row: database.Row, port: int | None) -> None:
        info = dict(self.probe(row["remote"], port))
        name = self.names.by_mark(info.pop("mark", 0))
        self._add_origin(row, info | ({"device_name": name} if name else {}))

    def _add_origin(self, row: database.Row, info: dict[str, Any]) -> None:
        with self.lock:
            old = self.db.execute("SELECT origin,device,bytes_in,bytes_out FROM history WHERE sid=?", (row["sid"],)).fetchone()
            if not old:
                return
            if info:
                self.event("vpn.origin", row["user"], row["remote"], ip=row["ip"], **info)
            info = json.loads(old["origin"]) | info
            device = origin.label(info, row["remote"])
            self.db.execute("UPDATE history SET origin=?, device=? WHERE sid=?",
                            (json.dumps(info, ensure_ascii=False), device, row["sid"]))
            if device != old["device"]:
                self._rename_device(row, old, device)

    def _rename_device(self, row: database.Row, old: database.Row, device: str) -> None:
        """端末名が確定したら、それまでに書いた記録にも付け直す。"""
        moved = old["bytes_in"] or 0, old["bytes_out"] or 0
        self.db.execute("UPDATE usage SET bytes_in=max(0,bytes_in-?), bytes_out=max(0,bytes_out-?) "
                        "WHERE day=? AND user=? AND device=?", (*moved, self._day(), row["user"], old["device"]))
        self._put_usage(row["user"], device, *moved)
        if self._row(row["sid"]):
            self.ip_user[row["ip"]] = row["user"], device
        for book in (self.traffic, self.weblog):
            book.rename(row["user"], row["ip"], row["started"], device)

    def _device(self, sid: str) -> str:
        row = self.db.execute("SELECT device FROM history WHERE sid=?", (sid,)).fetchone()
        return row["device"] if row else ""

    # ---- Web プロキシの説明と同意 -----------------------------------------------
    def consent_version(self) -> str:
        """説明文かモードが変わったら、改めて同意を求める。"""
        return hashlib.sha256(f"{self.web['mode']}:{self.web['notice']}".encode()).hexdigest()[:16]

    def _needs_consent(self, account: database.Row) -> bool:
        return self.web["mode"] != "off" and account["consent"] != self.consent_version()

    def portal_ca(self, ip: str) -> str | None:
        with self.lock:
            if self.web["mode"] != "inspect" or not self._by_ip(ip):
                return None
        return proxy.ca_certificate(self.cfg)

    def portal_pac(self) -> str:
        return wpad.pac(self.web, self.net)

    def _proxy_flow(self, *flow: Any) -> None:
        if self.net.log_connections:
            self.traffic.add_flow(*flow)

    def _make_room(self, account: database.Row, state: str) -> None:
        rows = self.db.execute("SELECT * FROM sessions WHERE user=? AND state=? ORDER BY started",
                               (account["name"], state)).fetchall()
        for old in rows[:max(0, len(rows) + 1 - account["max_sessions"])]:
            self._drop(old, "max_sessions")

    def _authorize(self, row: database.Row) -> None:
        self._make_room(self._need_user(row["user"]), "authorized")
        self.fw.authorize(row["ifname"], row["ip"], self.access.console_ok(row["user"]))
        now = self.clock()
        self.db.execute("UPDATE sessions SET state='authorized', authorized=? WHERE sid=?",
                        (now, row["sid"]))
        self.db.execute("UPDATE history SET authorized=? WHERE sid=?", (now, row["sid"]))
        self.db.execute("UPDATE users SET last_login=?, last_remote=? WHERE name=?",
                        (now, row["remote"], row["user"]))
        self.pending.pop(row["sid"], None)
        self.event("vpn.authorized", row["user"], row["remote"], ip=row["ip"], device_name=self._device(row["sid"]))

    def session_down(self, ifname: str, pid: int, bytes_in: int | None = None, bytes_out: int | None = None) -> None:
        with self.lock:
            old = self.db.execute("SELECT sid,user FROM history WHERE ifname=? AND pid=? ORDER BY started DESC LIMIT 1",
                                  (ifname, int(pid))).fetchone()
            if old and bytes_in is not None and bytes_out is not None:
                self._add_usage(old["sid"], old["user"], int(bytes_in), int(bytes_out))
            for row in self.db.execute("SELECT * FROM sessions WHERE ifname=? AND pid=?",
                                       (ifname, int(pid))).fetchall():
                self._drop(row, "closed", terminate=False)

    # ---- 通信量 ----------------------------------------------------------------
    def _measure(self, row: database.Row) -> None:
        """カーネルが数えている値を読むだけなので、通信速度には影響しない。"""
        got = self.counters(row["ifname"], row["ifindex"])
        if got:
            now, old = self.clock(), self.meter.get(row["sid"])
            span = now - old["ts"] if old else 0
            rate = [max(0, n - o) / span for n, o in zip(got, old["total"], strict=True)] if old and span > 0 else [0, 0]
            self.meter[row["sid"]] = {"ts": now, "total": got, "rate": rate}

    def _save_usage(self, row: database.Row) -> None:
        if row["sid"] in self.meter:
            self._add_usage(row["sid"], row["user"], *self.meter[row["sid"]]["total"])

    def _add_usage(self, sid: str, user: str, up: int, down: int) -> None:
        """接続ごとの累計を更新し、増えた分を利用者の日別の集計に足す。core が再起動しても二重に数えない。"""
        old = self.db.execute("SELECT bytes_in,bytes_out,device FROM history WHERE sid=?", (sid,)).fetchone()
        if not old:
            return
        was = old["bytes_in"] or 0, old["bytes_out"] or 0
        total = max(up, was[0]), max(down, was[1])
        self.db.execute("UPDATE history SET bytes_in=?, bytes_out=? WHERE sid=?", (*total, sid))
        if total != was:
            self._put_usage(user, old["device"], total[0] - was[0], total[1] - was[1])

    def _put_usage(self, user: str, device: str, up: int, down: int) -> None:
        if up or down:
            self.db.execute("INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT(day,user,device) DO UPDATE SET "
                            "bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out",
                            (self._day(), user, device, up, down))

    def _day(self, ago: int = 0) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(self.clock() - ago * 86400))

    def save_usage(self) -> None:
        with self.lock:
            rows = self.db.execute("SELECT * FROM sessions").fetchall()
            self.db.execute("BEGIN")
            try:
                for row in rows:
                    self._save_usage(row)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.metered = self.clock()

    def close(self) -> None:
        """core の終了時。メモリ上にある記録を失わないように書き出す。"""
        with self.lock:
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                self._measure(row)
            self.save_usage()
            self.weblog.flush()
            self.traffic.flush()

    def list_usage(self, actor: str, remote: str, since: str = "", until: str = "", user: str = "",
                   device: str = "") -> dict[str, Any]:
        """利用者ごと、端末ごと、日ごとの合計。期間を省くと今月。"""
        since, until = str(since) or self._day()[:8] + "01", str(until) or self._day()
        args = {"since": since, "until": until, "user": str(user), "device": str(device), "today": self._day()}
        with self.lock:
            self.save_usage()
            users, devices = (self.db.execute(
                f"SELECT {key}, coalesce(u.department,'') department, sum(g.bytes_in) up, sum(g.bytes_out) down, "
                "sum(CASE WHEN day=:today THEN g.bytes_in ELSE 0 END) up_today, "
                "sum(CASE WHEN day=:today THEN g.bytes_out ELSE 0 END) down_today "
                "FROM usage g LEFT JOIN users u ON u.name=g.user WHERE day BETWEEN :since AND :until "
                "AND (:user='' OR g.user=:user) AND (:device='' OR g.device=:device) "
                f"GROUP BY {key} HAVING up+down>0 ORDER BY sum(g.bytes_in+g.bytes_out) DESC LIMIT 5000", args).fetchall()
                for key in ("g.user", "g.user, g.device"))
            days = self.db.execute(
                "SELECT day, user, device, bytes_in up, bytes_out down FROM usage WHERE day BETWEEN :since AND :until "
                "AND (:user='' OR user=:user) AND (:device='' OR device=:device) AND bytes_in+bytes_out>0 "
                "ORDER BY day DESC, user, device LIMIT 100000", args).fetchall()
        return {"users": [dict(r) for r in users], "devices": [dict(r) for r in devices], "days": [dict(r) for r in days], "since": since, "until": until}

    def _send_code(self, row: database.Row, account: database.Row) -> None:
        state = self.pending[row["sid"]]
        # 端末ごとにコードが要るので、使える台数に応じて上限を増やす
        if not self._mail_allowed("vpn:" + row["user"], MAIL_PER_HOUR + 5 * (account["max_sessions"] - 1)):
            state.mail_state, state.sent_at, state.sends = "limited", self.clock(), state.sends + 1
            self.event("mfa.mail_limited", row["user"], row["remote"])
            return
        code, state.challenge = self._new_challenge()
        state.sent_at, state.sends, state.mail_state = self.clock(), state.sends + 1, "sending"
        conf = self.settings()
        ttl, site = conf["code_ttl_min"], conf["site_name"]
        when = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(self.clock()))
        device = mail_text(self._device(row["sid"]))
        body = (f"{site} への接続の確認コードです。\n\n    {crypto.format_code(code)}\n\n"
                f"接続後に開くページ {self.portal_url} に {ttl} 分以内に入力してください。\n\n"
                f"ユーザー: {row['user']}\n" + (f"端末: {device} (端末の自己申告)\n" if device else "")
                + f"接続元: {row['remote']}\n日時: {when}\n\n"
                + ("コードを入力しない接続が続いたため、入力するまではインターネットも使えません。\n\n" if state.limited else "")
                + "心当たりがない場合、パスワードが漏れている可能性があります。\n"
                "コードを誰にも伝えず、すぐに管理者へ連絡してください。\n")
        self.spawn(self._deliver, state, row, account["email"], f"[{site}] 接続の確認コード", body)

    def _deliver(self, state: Pending, row: database.Row, to: str, subject: str, body: str, kind: str = "mfa",
                 conf: dict[str, Any] | None = None) -> None:
        try:
            for wait in (*MAIL_RETRY, None):
                if kind == "mfa" and self.pending.get(row["sid"]) is not state:
                    return              # 待っている間に切断された
                try:
                    with self.mailer:
                        self.send_mail(conf or self.settings(), to, subject, body)
                    break
                except Exception as e:
                    if wait is None or not mailer.temporary(e):
                        raise
                self.sleep(wait)
            if state.challenge:         # 送信を待った時間で、入力できる時間を減らさない
                state.challenge.expires = self.clock() + self.settings()["code_ttl_min"] * 60
            state.mail_state = "sent"
            self.event(kind + ".mail_sent", row["user"], row["remote"], to=mask_email(to))
        except Exception as e:  # SMTP の失敗は種類が多い。未認証のまま残るので安全側
            state.mail_state = "failed"
            self.event(kind + ".mail_failed", row["user"], row["remote"], error=str(e)[:300])

    # ---- 認証ページから --------------------------------------------------------
    def _by_ip(self, ip: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM sessions WHERE ip=?", (ip,)).fetchone()

    def portal_status(self, ip: str) -> dict[str, Any]:
        with self.lock:
            url, site = self.portal_url, self.settings()["site_name"]
            web = {"mode": self.web["mode"], "notice": self.web["notice"] if self.web["mode"] != "off" else ""}
            row = self._by_ip(ip)
            if not row:
                return {"state": "none", "url": url, "site": site, "traffic": self.net.log_connections}
            if row["state"] == "authorized":
                return {"state": "authorized", "user": row["user"], "url": url, "site": site, "traffic": self.net.log_connections, "web": web}
            state, account = self.pending.get(row["sid"]), self._user(row["user"])
            if not state or not account:
                return {"state": "none", "url": url, "site": site, "traffic": self.net.log_connections}
            wait = max(0, int(state.sent_at + RESEND_WAIT - self.clock() + 0.999))
            return {"state": "pending", "url": url, "site": site, "traffic": self.net.log_connections, "web": web, "need_code": state.need_code,
                    "need_consent": state.need_consent, "user": row["user"], "email": mask_email(account["email"]),
                    "mail": state.mail_state, "resend_wait": wait,
                    "resend_left": max(0, RESEND_MAX + 1 - state.sends)}

    def portal_verify(self, ip: str, code: str, user_agent: str = "", consent: bool = False) -> dict[str, Any]:
        with self.lock:
            row = self._by_ip(ip)
            if row and row["state"] == "authorized":
                return {"ok": True}
            state = self.pending.get(row["sid"]) if row else None
            if not row or not state:
                raise UserError("VPN セッションが見つかりません。接続し直してください")
            agent = re.sub(r"[^\x20-\x7e]", "?", str(user_agent))[:300]
            if agent and agent != state.agent:
                state.agent, state.agents = agent, state.agents + 1
                if state.agents <= AGENTS_LOGGED:       # 毎回変えて、ログを埋めさせない
                    self._add_origin(row, {"device": origin.device(agent), "user_agent": agent})
            if state.need_consent and not consent:
                raise UserError("説明を確認し、同意のチェックを入れてください")
            ch = state.challenge if state.need_code else None
            if not state.need_code:
                self._consent(row, state)
                self._authorize(row)
                return {"ok": True}
            if not ch or self.clock() > ch.expires:
                raise UserError("コードの有効期限が切れています。再送してください")
            ch.attempts += 1
            if ch.attempts > CODE_ATTEMPTS:         # 下の記録に失敗して切断できなかったときも、これ以上は試させない
                self._drop(row, "mfa_attempts")
                raise UserError("失敗が続いたため切断しました。15 分ほど待って接続し直してください")
            if not ch.hash.matches(code):
                self.event("mfa.failed", row["user"], row["remote"], attempt=ch.attempts)
                # 再接続で試行回数を回復させないよう、パスワード失敗と同じ枠に計上する。
                # パスワードは合っているので、接続元ごとの合計には入れない (同じ場所の人を巻き込まない)
                self._fail(*[s for s in self._scopes("vpn", row["user"], row["remote"]) if ":ip:" not in s])
                if ch.attempts >= CODE_ATTEMPTS:
                    self._drop(row, "mfa_attempts")
                    raise UserError("失敗が続いたため切断しました。15 分ほど待って接続し直してください")
                raise UserError(f"コードが違います (残り {CODE_ATTEMPTS - ch.attempts} 回)")
            state.challenge = None
            self._consent(row, state)
            self._authorize(row)
            return {"ok": True}

    def _consent(self, row: database.Row, state: Pending) -> None:
        if state.need_consent:
            version = self.consent_version()
            self.db.execute("UPDATE users SET consent=? WHERE name=?", (version, row["user"]))
            self.event("proxy.consent", row["user"], row["remote"], mode=self.web["mode"], version=version)

    def portal_resend(self, ip: str) -> dict[str, Any]:
        with self.lock:
            row = self._by_ip(ip)
            state = self.pending.get(row["sid"]) if row else None
            if not row or not state or not state.need_code:
                raise UserError("VPN セッションが見つかりません。接続し直してください")
            if self.clock() < state.sent_at + RESEND_WAIT:
                raise UserError("再送は 60 秒ほど待ってから行ってください")
            if state.sends > RESEND_MAX:
                raise UserError("再送回数の上限です。VPN を接続し直してください")
            attempts = state.challenge.attempts if state.challenge else 0
            self._send_code(row, self._need_user(row["user"]))
            if state.challenge:
                state.challenge.attempts = attempts     # 再送で試行回数を戻さない
            return {"ok": True}

    # ---- 定期処理 --------------------------------------------------------------
    def restore(self) -> None:
        """core 再起動時: 生きている認証済みセッションだけ引き継ぐ。"""
        with self.lock:
            rows = self.db.execute("SELECT * FROM sessions").fetchall()
            # 認証待ちはコードを失っているので接続し直してもらう。記録に失敗しても遮断は済むよう、先にルールを入れる
            live = {r["sid"] for r in rows if r["state"] == "authorized" and self.alive(r["pid"], r["ifname"], r["ifindex"])}
            self._write_rules([r for r in rows if r["sid"] in live])
            for row in rows:
                if row["sid"] not in live:
                    self.kill(row)
                    self.db.execute("DELETE FROM sessions WHERE sid=?", (row["sid"],))
                    self.db.execute("UPDATE history SET ended=?, reason='core_restart' WHERE sid=?",
                                    (self.clock(), row["sid"]))
            if self.web["mode"] != "off":
                proxy.ensure_ca(self.cfg)
                proxy.write(self.web, self.net, self.cfg)
            self.proxy_service("stop" if self.web["mode"] == "off" else "start")
            self.event("system.started", "system", sessions=len(live))

    def _check_session(self, row: database.Row, now: float, conf: dict[str, Any]) -> None:
        self._measure(row)
        if not self.alive(row["pid"], row["ifname"], row["ifindex"]):
            self._drop(row, "gone", terminate=False)
        elif row["state"] == "pending" and now > row["started"] + conf["pending_timeout_min"] * 60:
            self._drop(row, "mfa_timeout")
        elif row["state"] == "authorized" and now > row["authorized"] + conf["session_max_hours"] * 3600:
            self._drop(row, "max_lifetime")
        elif row["lease"] and now >= json.loads(row["lease"])["renew_at"] and row["sid"] not in self.renewing:
            self.renewing.add(row["sid"])
            self.spawn(self._renew, row["sid"])

    def check_firewall(self) -> None:
        with self.lock:
            if not self.fw.present():
                self._apply_firewall()
                self.event("firewall.restored", "system")

    def tick(self) -> None:
        # 件数が多いと時間がかかるので、認証を待たせないよう engine のロックの外で行う
        try:
            self.weblog.flush()
            self.weblog.prune(self.web["days"])
            self.traffic.flush()
            self.traffic.prune(self.settings()["traffic_retention_days"])
        except sqlite3.Error:           # 記録に失敗しても、接続の時間切れなどは続ける
            log.exception("通信の記録を整理できません")
        routes_changed = False
        if self.clock() - self.routes_at >= ROUTES_EVERY:   # 外部コマンドを使うので、ロックの外で調べる
            self.routes_at = self.clock()
            routes_changed = self.fw.routes_changed()
        with self.lock:
            now, conf = self.clock(), self.settings()
            if self.net_error:
                self._load_network()
                if not self.net_error:
                    self._apply_firewall()
            self._expire_reservations()
            if routes_changed:                  # 新しい経路の先も、コードの前は社内として遮断する
                self._apply_firewall()
                self.event("firewall.routes_changed", "system")
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                try:                    # 1 件の失敗で、残りの時間切れを止めない
                    self._check_session(row, now, conf)
                except Exception:
                    log.exception("接続の確認に失敗しました")
            self._clean_firewall()
            # 記録に失敗し得るものは、切断の処理の後で行う
            self._summarize(now)
            lost, self.traffic.lost, self.weblog.lost = self.traffic.lost + self.weblog.lost, 0, 0
            if lost:
                self.event("traffic.lost", "system", count=lost)
            if now >= self.metered + USAGE_EVERY:
                self.save_usage()
            self.check_firewall()
            self.db.execute("DELETE FROM failures WHERE ts<?", (now - FAIL_WINDOW,))
            days = conf["log_retention_days"]
            self.audit.prune(days)
            self.db.execute("DELETE FROM history WHERE ended<?", (now - days * 86400,))
            self.db.execute("DELETE FROM usage WHERE day<?", (self._day(days),))
            dropped, self.audit.forwarder.dropped = self.audit.forwarder.dropped, 0
            if dropped:
                self.event("log.forward_dropped", "system", count=dropped)
            for token, s in list(self.admin_sessions.items()):
                if now > s.seen + ADMIN_IDLE or now > s.created + ADMIN_LIFETIME:
                    del self.admin_sessions[token]
            self.mails = {k: v for k, v in self.mails.items() if v and v[-1] > now - 3600}

    # ---- 管理者ログイン --------------------------------------------------------
    @staticmethod
    def _key(token: object) -> str:
        return hashlib.sha256(str(token).encode()).hexdigest()

    def _open_admin(self, name: str, remote: str, challenge: Challenge | None) -> str:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        self.admin_sessions[self._key(token)] = AdminSession(
            name, remote, now, now, secrets.token_urlsafe(32), challenge)
        return token

    def admin_login(self, name: str, password: str, remote: str) -> dict[str, Any]:
        name = str(name).lower()[:64]
        scopes = None
        with self.lock:
            row = self.db.execute("SELECT * FROM admins WHERE name=?", (name,)).fetchone()
            # 存在しない名前は 1 つにまとめる。名前を変えながら試して、同じ場所の管理者全員を締め出させない
            scopes = self._scopes("admin", name if row else "?", remote)
            limits = dict(scopes)
            if row and self.db.execute("SELECT 1 FROM events WHERE actor=? AND kind='admin.login' AND remote=? AND ts>? "
                                       "LIMIT 1", (name, remote, self.clock() - 30 * 86400)).fetchone():
                # VPN と同じ。よそからの失敗で、いつもの場所の管理者を締め出さない
                del limits[f"admin:user:{name}"], limits[f"admin:ip:{remote}"]
            if self._locked(limits):
                self._locked_event("admin.locked", name, remote)
                raise UserError("ログインに失敗しました")
            # 並列試行で制限をすり抜けられないよう、検証前に失敗として計上する
            self._fail(*scopes)
        good = crypto.check_password(row["pwhash"] if row else None, str(password)[:256])
        with self.lock:
            if not good:
                self.event("admin.login_failed", name, remote)
                raise UserError("ログインに失敗しました")
            self._unfail(scopes)
            code, challenge = self._new_challenge()
            token = self._open_admin(name, remote, challenge)
            if self._mail_allowed("admin:" + name):
                body = (f"{self.settings()['site_name']} 管理画面のログインコードです。\n\n    {crypto.format_code(code)}\n\n"
                        f"接続元: {remote}\n心当たりがない場合はパスワードを変更してください。\n")
                self.spawn(self._deliver, Pending(), {"user": name, "remote": remote},
                           row["email"], f"[{self.settings()['site_name']}] 管理画面のログインコード", body, "admin")
            else:
                self.event("admin.mail_limited", name, remote)
            return {"token": token}

    def _unfail(self, scopes: Iterable[str]) -> None:
        for s in scopes:
            self.db.execute("DELETE FROM failures WHERE rowid=(SELECT max(rowid) FROM failures "
                            "WHERE scope=?)", (s,))

    def admin_verify(self, token: str, code: str, remote: str) -> dict[str, Any]:
        with self.lock:
            s = self.admin_sessions.get(self._key(token))
            if not s or not s.challenge or s.remote != remote:
                raise UserError("ログインし直してください")
            if self.clock() > s.challenge.expires:
                del self.admin_sessions[self._key(token)]
                raise UserError("コードの有効期限が切れました。ログインし直してください")
            s.challenge.attempts += 1
            if s.challenge.attempts > CODE_ATTEMPTS:
                del self.admin_sessions[self._key(token)]
                raise UserError("ログインし直してください")
            if not s.challenge.hash.matches(code) and not self._bypass_ok(s.name, code):
                self._fail(*[x for x in self._scopes("admin", s.name, remote) if ":ip:" not in x])
                self.event("admin.code_failed", s.name, remote)
                if s.challenge.attempts >= CODE_ATTEMPTS:
                    del self.admin_sessions[self._key(token)]
                raise UserError("コードが違います")
            del self.admin_sessions[self._key(token)]       # 認証後は別トークンに替える
            self.event("admin.login", s.name, remote)
            return {"token": self._open_admin(s.name, remote, None)}

    _bypass: tuple[str, Challenge] | None = None

    def _bypass_ok(self, name: str, code: str) -> bool:
        if not self._bypass or self._bypass[0] != name or self.clock() > self._bypass[1].expires:
            return False
        if self._bypass[1].hash.matches(code):
            self._bypass = None
            self.event("admin.bypass_used", name)
            return True
        return False

    def admin_session(self, token: str, remote: str) -> dict[str, Any] | None:
        """ログイン済みなら情報を返す。期限・接続元の変化を毎回確認する。"""
        with self.lock:
            s, now = self.admin_sessions.get(self._key(token)), self.clock()
            if not s:
                return None
            if s.remote != remote or now > s.seen + ADMIN_IDLE or now > s.created + ADMIN_LIFETIME:
                del self.admin_sessions[self._key(token)]
                return None
            if s.challenge:
                return {"name": s.name, "csrf": s.csrf, "complete": False}
            s.seen = now
            return {"name": s.name, "csrf": s.csrf, "complete": True}

    def admin_logout(self, token: str) -> None:
        with self.lock:
            self.admin_sessions.pop(self._key(token), None)

    def confirm(self, actor: str, password: str, remote: str) -> None:
        """重要操作の前にパスワードを再確認する。root は管理者のパスワードも変えられるので、求めない。"""
        if isinstance(actor, Console):
            return
        with self.lock:
            # ログインの失敗とは別に数える。外からの失敗で、作業中の管理者を止めさせない。
            # ここまで来られるのはログイン済みの管理者だけなので、接続元ごとの合計は使わない
            scopes = {k: v for k, v in self._scopes("confirm", actor, remote).items() if ":ip:" not in k}
            if self._locked(scopes):
                raise UserError("失敗が続いたため一時的に制限しています")
            self._fail(*scopes)
            row = self.db.execute("SELECT pwhash FROM admins WHERE name=?", (actor,)).fetchone()
        if not crypto.check_password(row["pwhash"] if row else None, str(password)[:256]):
            self.event("admin.confirm_failed", actor, remote)
            raise UserError("管理者パスワードが違います")
        with self.lock:
            self._unfail(scopes)

    # ---- 管理操作 (actor/remote はログイン済みセッションから core が付ける) ---------
    def list_users(self, actor: str, remote: str) -> list[dict[str, Any]]:
        with self.lock:
            return [{k: r[k] for k in r.keys() if k != "nthash"} | {
                        "dhcp_mac": dhcp.identity(r["name"]).hex(":"),
                        "locked": self._fail_count("vpn:user:" + r["name"]) >= FAIL_PER_USER}
                    for r in self.db.execute("SELECT * FROM users ORDER BY name")]

    def _user_fields(self, name: str, email: str, mfa: bool, enabled: bool, max_sessions: int, note: str,
                     static_ip: str, department: str) -> tuple[Any, ...]:
        if not EMAIL.match(str(email)):
            raise UserError("メールアドレスの形式が正しくありません")
        try:
            count = int(max_sessions)
        except (TypeError, ValueError):
            count = 0
        if not 1 <= count <= 10:
            raise UserError("同時に使える端末の数は 1〜10 にしてください")
        fixed = str(static_ip or "").strip() or None
        if fixed:
            try:
                usable = self.net.usable(fixed)
            except ValueError:
                usable = False
            if not usable:
                raise UserError(f"固定 IP は {self.net.pool} の中から選んでください")
            fixed = str(ipaddress.IPv4Address(fixed))
            if self.db.execute("SELECT 1 FROM users WHERE static_ip=? AND name<>?",
                               (fixed, name)).fetchone():
                raise UserError("その固定 IP は他のユーザーが使っています")
            if self.db.execute("SELECT 1 FROM sessions WHERE ip=? AND user<>?",
                               (fixed, name)).fetchone():
                raise UserError("その IP は接続中の別ユーザーが使っています")
        return email, int(bool(mfa)), int(bool(enabled)), count, str(note)[:200], fixed, \
            str(department).strip()[:100]

    def create_user(self, actor: str, remote: str, name: str, email: str, mfa: bool = True, enabled: bool = True,
                    max_sessions: int = 5, note: str = "", static_ip: str = "", department: str = "",
                    password: str = "", legacy: bool = False, notify: str = "none") -> dict[str, Any]:
        name = str(name).strip().lower()
        if not USERNAME.match(name):
            raise UserError("ユーザー名は英小文字・数字・. _ - @ の 64 文字以内で、先頭は英小文字か数字にしてください")
        if notify not in ("none", "info", "password"):
            raise UserError("通知の方法が不正です")
        if notify != "none" and not (self.net.server_address and self.settings()["smtp_host"]):
            raise UserError("本人へ通知するには、先に「アドレス」のサーバーアドレスと「メール」の送信設定が必要です")
        generated = "" if password else crypto.generate_secret(16)
        valid_password(password or generated, "" if generated else name, legacy=legacy and not generated)
        blob = self.vault.seal(crypto.nt_hash(password or generated), "nt:" + name)
        with self.lock:
            if self._user(name):
                raise UserError("同じ名前のユーザーがすでに存在します")
            fields = self._user_fields(name, email, mfa, enabled, max_sessions, note, static_ip,
                                       department)
            self.db.execute("INSERT INTO users(email,mfa,enabled,max_sessions,note,static_ip,department,"
                            "name,nthash,created) VALUES(?,?,?,?,?,?,?,?,?,?)", (*fields, name, blob, self.clock()))
            self.event("user.created", actor, remote, user=name, mfa=bool(mfa), **({"legacy": True} if legacy else {}))
        # 作った人がそのまま本人に渡せるよう、接続に要るものをまとめて返す
        out = {"password": generated, "email": email, "mail": "none", "server": self.net.server_address, "psk": self._read_psk() or "",
               "needs_mail": bool(mfa) and not self.settings()["smtp_host"]}
        self.event("psk.viewed", actor, remote)
        if notify != "none":
            out |= self._welcome(actor, remote, name, email, bool(mfa), password or generated if notify == "password" else "")
        return out

    def _welcome(self, actor: str, remote: str, name: str, email: str, mfa: bool, password: str) -> dict[str, Any]:
        """本人へ接続情報を送る。共通フレーズは、1 通の漏えいで全てが揃わないよう決して書かない。"""
        site = self.settings()["site_name"]
        body = (f"{site} を利用できるようになりました。\n\n"
                f"サーバーアドレス: {self.net.server_address}\nユーザー名: {name}\n"
                f"パスワード: {password or '管理者から別に受け取ってください'}\n"
                "共通フレーズ (事前共有キー): 管理者から別に受け取ってください\n"
                "VPN の種類: L2TP/IPsec (事前共有キー)\n\n"
                + (f"接続すると、確認コードがこのアドレスに届きます。\n{self.portal_url} を開いて入力してください。\n\n" if mfa else "")
                + ("このメールにはパスワードが書かれています。転送せず、端末に登録したら削除してください。\n" if password else "")
                + "心当たりがない場合は、管理者へ連絡してください。\n")
        try:
            self.send_mail(self.settings(), email, f"[{site}] 接続情報のお知らせ", body)
        except Exception as e:      # 登録は済んでいるので、失敗を伝えて続ける
            self.event("user.mail_failed", actor, remote, user=name, to=mask_email(email), error=str(e)[:300])
            return {"mail": "failed"}
        self.event("user.mail_sent", actor, remote, user=name, to=mask_email(email), password=bool(password))
        return {"mail": "sent"}

    def update_user(self, actor: str, remote: str, name: str, email: str, mfa: bool, enabled: bool, max_sessions: int,
                    note: str = "", static_ip: str = "", department: str = "") -> None:
        with self.lock:
            old = self._need_user(name)
            fields = self._user_fields(name, email, mfa, enabled, max_sessions, note, static_ip,
                                       department)
            if not fields[2]:           # 無効にするときは、保存に失敗しても通信は止める
                self._drop_user(name, "user_changed")
            self.db.execute("UPDATE users SET email=?,mfa=?,enabled=?,max_sessions=?,note=?,static_ip=?,department=? "
                            "WHERE name=?",
                            (*fields, name))
            self.event("user.updated", actor, remote, user=name, mfa=bool(mfa), enabled=bool(enabled),
                       email_changed=old["email"] != email)
            tightened = (fields[1] and not old["mfa"]) or old["email"] != email \
                or old["static_ip"] != fields[5]
            if tightened:
                self._drop_user(name, "user_changed")
            rows = self.db.execute("SELECT * FROM sessions WHERE user=? ORDER BY started", (name,)).fetchall()
            for row in rows[fields[3]:]:        # 台数を減らしたら、後からつないだものを切る
                self._drop(row, "user_changed")

    def _drop_user(self, name: str, reason: str) -> None:
        for row in self.db.execute("SELECT * FROM sessions WHERE user=?", (name,)).fetchall():
            self._drop(row, reason)
        for ip, hold in list(self.reserved.items()):        # 認証を終え、接続が完了する直前のもの
            if hold.user == name:
                del self.reserved[ip]
                self._release(ip, hold.lease)

    def reset_password(self, actor: str, remote: str, name: str, password: str = "",
                       legacy: bool = False) -> dict[str, Any]:
        generated = "" if password else crypto.generate_secret(16)
        valid_password(password or generated, "" if generated else name, legacy=legacy and not generated)
        with self.lock:
            self._need_user(name)
            blob = self.vault.seal(crypto.nt_hash(password or generated), "nt:" + name)
            self.db.execute("UPDATE users SET nthash=? WHERE name=?", (blob, name))
            self._drop_user(name, "password_reset")
            self.event("user.password_reset", actor, remote, user=name, **({"legacy": True} if legacy else {}))
        return {"password": generated}

    def unlock_user(self, actor: str, remote: str, name: str) -> None:
        with self.lock:
            self._need_user(name)
            self._forget_failures("vpn", name)
            self.event("user.unlocked", actor, remote, user=name)

    def delete_user(self, actor: str, remote: str, name: str) -> None:
        with self.lock:
            self._need_user(name)
            self._drop_user(name, "user_deleted")
            self.db.execute("DELETE FROM users WHERE name=?", (name,))
            if name in self.access.admin_vpn:       # 後から同じ名前で作られた人に引き継がせない
                self._store({"admin_vpn": " ".join(sorted(self.access.admin_vpn - {name}))})
                self.access = self.fw.access = access.parse(self._load(access.DEFAULTS), self.cfg.admin_networks)
            self.event("user.deleted", actor, remote, user=name)

    def list_sessions(self, actor: str, remote: str) -> list[dict[str, Any]]:
        with self.lock:
            none = {"total": (0, 0), "rate": (0, 0)}
            return [{k: r[k] for k in ("sid", "user", "ip", "remote", "state", "started", "authorized", "origin", "device")}
                    | {k: self.meter.get(r["sid"], none)[k] for k in ("total", "rate")}
                    for r in self.db.execute("SELECT s.*, h.origin, h.device FROM sessions s JOIN history h USING(sid) "
                                             "ORDER BY s.started DESC")]

    def list_devices(self, actor: str, remote: str, user: str) -> list[dict[str, Any]]:
        """利用者が使った端末の一覧。保存期間内の接続履歴から求める。"""
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT device, count(*) n, max(started) last, sum(bytes_in) up, sum(bytes_out) down, "
                "sum(ended IS NULL) active FROM history WHERE user=? GROUP BY device ORDER BY last DESC LIMIT 200", (str(user),))]

    def disconnect(self, actor: str, remote: str, sid: str) -> None:
        with self.lock:
            row = self._row(sid)
            if not row:
                raise UserError("セッションはすでに終了しています")
            self._drop(row, "by_admin")
            self.event("admin.disconnect", actor, remote, user=row["user"], ip=row["ip"])

    @staticmethod
    def _period(since: float | None, until: float | None) -> tuple[float, float]:
        return float(since or 0), float(until or 1e12)

    def _query_events(self, before: int | None, limit: int, kind: str, text: str, level: str, since: float | None,
                      until: float | None, user: str = "") -> list[dict[str, Any]]:
        where = ["id<?", "ts>=?", "ts<?"]
        args: list[object] = [int(before) if before else 1 << 62, *self._period(since, until)]
        if kind:
            where.append("substr(kind,1,?)=?")
            args += [len(str(kind)), str(kind)]
        if user:        # 本人の接続・認証と、本人に対する管理操作
            where.append("((actor=? AND (kind LIKE 'vpn.%' OR kind LIKE 'mfa.%')) OR "
                         "(json_valid(detail) AND json_extract(detail,'$.user')=?))")
            args += [str(user)] * 2
        if text:
            where.append("(instr(actor,?) OR instr(remote,?) OR instr(detail,?))")
            args += [str(text)] * 3
        rows = self.db.execute(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY id DESC", args)
        out = []
        for r in rows:
            item = dict(r) | {"severity": severity(r["kind"])}
            if not level or item["severity"] == level:
                out.append(item)
                if len(out) >= limit:
                    break
        return out

    def list_events(self, actor: str, remote: str, before: int | None = None, limit: int = 100, kind: str = "",
                    text: str = "", level: str = "", since: float | None = None, until: float | None = None,
                    user: str = "") -> list[dict[str, Any]]:
        with self.lock:
            return self._query_events(before, max(1, min(int(limit), 500)), kind, text, level, since, until, user)

    def export_events(self, actor: str, remote: str, kind: str = "", text: str = "", level: str = "",
                      since: float | None = None, until: float | None = None, user: str = "") -> list[dict[str, Any]]:
        with self.lock:
            rows = self._query_events(None, 20000, kind, text, level, since, until, user)
            self.event("log.exported", actor, remote, count=len(rows), **({"target": user} if user else {}))
        return rows

    def verify_log(self, actor: str, remote: str) -> dict[str, Any]:
        result = self.audit.verify()
        self.event("log.verified", actor, remote, ok=result["ok"], bad_id=result["bad_id"])
        return result

    def list_history(self, actor: str, remote: str, text: str = "", since: float | None = None,
                     until: float | None = None, limit: int = 200, user: str = "",
                     device: str = "") -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT sid,user,device,ip,remote,mfa,started,authorized,ended,reason,bytes_in,bytes_out,origin "
                "FROM history WHERE started>=? AND started<? AND (?='' OR user=? OR ip=? OR remote=?) "
                "AND (?='' OR user=?) AND (?='' OR device=?) "
                "ORDER BY started DESC LIMIT ?",
                (*self._period(since, until), *[str(text)] * 4, *[str(user)] * 2, *[str(device)] * 2, max(1, min(int(limit), 5000))))]

    # ---- アドレス割り当て --------------------------------------------------------
    def get_network(self, actor: str, remote: str) -> dict[str, Any]:
        conf = self.network_settings()
        with self.lock:
            conf["in_use"] = self.db.execute("SELECT count(*) FROM sessions").fetchone()[0]
        conf["interfaces"] = self.interfaces()
        conf["error"] = self.net_error
        conf["l2tp_ready"] = os.path.exists("/sys/module/l2tp_ppp")
        conf["capacity"] = sum(1 for _ in self.net.dynamic_ips())
        return conf

    def save_network(self, actor: str, remote: str, values: dict[str, Any], password: str) -> dict[str, Any]:
        self.confirm(actor, password, remote)
        values = dict(values)
        if set(values) - set(network.DEFAULTS):
            raise UserError("不明な設定項目です")
        try:
            net = network.parse(self.network_settings() | values, self.interfaces())
        except ValueError as e:
            raise UserError(str(e)) from None
        if net.dhcp and (not self.net.dhcp or net.lan_iface != self.net.lan_iface):
            try:                        # 使えない設定を保存させない
                self.dhcp_client(net.lan_iface, net.lan_network, net.lan_ip).discover(dhcp.identity("", -1))
            except dhcp.DhcpError as e:
                raise UserError(f"DHCP を確認できませんでした: {e}") from None
        with self.lock:
            for used in (ipaddress.IPv4Interface(i["address"]).network for i in self.interfaces()):
                if used.prefixlen > 0 and used.overlaps(net.pool):
                    raise UserError(f"VPN アドレス帯がサーバーのネットワーク {used} と重なっています")
                if net.public_ip and net.public_ip in used and net.public_ip != self.net.public_ip:
                    raise UserError("ルーターのグローバル IP に、サーバー自身のネットワークのアドレスは使えません。"
                                    "サーバーがグローバル IP を直接持つ場合は空欄にしてください")
            bad = [r["name"] for r in self.db.execute(
                "SELECT name,static_ip FROM users WHERE static_ip IS NOT NULL")
                if not net.usable(r["static_ip"])]
            if bad:
                raise UserError("固定 IP が新しい範囲から外れるユーザーがいます: " + ", ".join(bad[:5]))
            def key(n: Network) -> tuple[object, ...]:
                return n.pool, n.gateway_ip, n.address_mode, n.lan_iface, n.lan_network, n.public_ip
            moved = key(net) != key(self.net)
            if moved:                   # 旧アドレスのセッションは維持できない
                for row in self.db.execute("SELECT * FROM sessions").fetchall():
                    self._drop(row, "network_changed")
                self.reserved = {}
            self._store(values)
            self.event("network.updated", actor, remote, **{k: values[k] for k in sorted(values)})
            renat = net.public_ip != self.net.public_ip
            self.net, self.net_error = net, None
            self.fw.net = net
            self.public_ip(net)
            network.write_l2tp(net, self.cfg)
            self._apply_firewall()
            if renat:
                self.fw.forget_flows()
            self._apply_proxy()
        if moved:
            self.restart_l2tp()
        return {"disconnected": moved}

    # ---- Web プロキシ ------------------------------------------------------------
    def _apply_proxy(self) -> None:
        if self.web["mode"] == "off":
            self.proxy_service("stop")
            return
        proxy.ensure_ca(self.cfg)
        proxy.write(self.web, self.net, self.cfg)
        self.proxy_service("restart")

    def get_proxy(self, actor: str, remote: str) -> dict[str, Any]:
        return self._load(proxy.DEFAULTS)

    def save_proxy(self, actor: str, remote: str, values: dict[str, Any], password: str) -> None:
        self.confirm(actor, password, remote)
        values = dict(values)
        if set(values) - set(proxy.DEFAULTS):
            raise UserError("不明な設定項目です")
        with self.lock:
            try:
                web = proxy.parse(self._load(proxy.DEFAULTS) | values)
            except ValueError as e:
                raise UserError(str(e)) from None
            self._store(values)
            self.event("proxy.updated", actor, remote, **{k: values[k] for k in sorted(values)})
            self.web = self.fw.web = web
            self._apply_firewall()
            # 新しい説明に同意していない利用者は、接続し直して確認してもらう
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                account = self._user(row["user"])
                if not account or self._needs_consent(account):     # 利用者が消えた接続も残さない
                    self._drop(row, "proxy_changed")
            try:
                self._apply_proxy()
            except (OSError, subprocess.SubprocessError) as e:
                self.event("proxy.apply_failed", actor, remote, error=str(e)[:300])
                raise UserError("保存しましたが、プロキシへの反映に失敗しました。サーバーで monban_vpn_proxy の状態を確認してください") from None

    def web_log(self, actor: str, remote: str, user: str = "", text: str = "", device: str = "",
                since: float | None = None, until: float | None = None, before: int | None = None,
                limit: int = 200) -> dict[str, Any]:
        """閲覧記録。誰が誰の記録を見たかも監査ログに残す。"""
        self.event("web.viewed", actor, remote, target=user or "(全員)", text=text, **({"device_name": device} if device else {}))
        return {"rows": self.weblog.search(user, text, device, since, until, before, limit),
                "top": self.weblog.top(user, device, since, until)}

    def traffic_log(self, actor: str, remote: str, user: str = "", text: str = "", device: str = "", proto: str = "",
                    port: int | None = None, since: float | None = None, until: float | None = None,
                    before: int | None = None, limit: int = 200) -> dict[str, Any]:
        """VPN 接続後に通信した IP アドレスとプロトコル。見たことも監査ログに残す。"""
        self.event("traffic.viewed", actor, remote, target=user or "(全員)", text=text, **({"device_name": device} if device else {}))
        return {"on": self.net.log_connections,
                "rows": self.traffic.search(user, text, device, proto, port, since, until, before, limit)}

    def _apply_firewall(self) -> None:
        self._write_rules([r for r in self.db.execute("SELECT * FROM sessions").fetchall() if r["sid"] not in self.gone])

    def _write_rules(self, rows: list[database.Row]) -> None:
        self.fw.apply([(r["ifname"], r["ip"]) for r in rows if r["state"] == "authorized"],
                      [(r["ifname"], r["ip"]) for r in rows],
                      [(r["ifname"], r["ip"]) for r in rows if r["state"] == "authorized" and self.access.console_ok(r["user"])],
                      [(r["ifname"], r["ip"]) for r in rows if r["state"] == "pending" and self._may_wait(r["sid"])])

    def _may_wait(self, sid: str) -> bool:
        state = self.pending.get(sid)
        return state is not None and state.need_code and not state.limited

    # ---- IP アドレスによるアクセス制限 ----------------------------------------------
    def admin_allowed(self, remote: str) -> bool:
        with self.lock:
            return self._admin_from(self.access, remote)

    def _admin_from(self, acc: access.Access, remote: str) -> bool:
        """VPN の端末は、アドレスではなく、認証を終えた利用者で決める。"""
        row = self.db.execute("SELECT user,state FROM sessions WHERE ip=?", (remote,)).fetchone()
        if row:
            return row["state"] == "authorized" and acc.console_ok(row["user"])
        return access.contains(acc.admin, remote)

    def get_access(self, actor: str, remote: str) -> dict[str, Any]:
        with self.lock:
            return self._load(access.DEFAULTS) | {
                "admin_default": " ".join(map(str, self.cfg.admin_networks)), "remote": remote,
                "gateway": str(self.net.gateway_ip), "port": self.cfg.admin_port}

    def save_access(self, actor: str, remote: str, values: dict[str, Any], password: str) -> None:
        self.confirm(actor, password, remote)
        values = {k: str(v).strip() for k, v in dict(values).items()}
        if set(values) - set(access.DEFAULTS):
            raise UserError("不明な設定項目です")
        with self.lock:
            try:
                new = access.parse(self._load(access.DEFAULTS) | values, self.cfg.admin_networks)
            except ValueError as e:
                raise UserError(str(e)) from None
            unknown = sorted(n for n in new.admin_vpn if n != "*" and not self._user(n))
            if unknown:
                raise UserError(f"VPN から管理画面を開ける利用者が登録されていません: {' '.join(unknown)}")
            if not isinstance(actor, Console) and not self._admin_from(new, remote):
                raise UserError(f"管理画面を開ける接続元か利用者に、あなたの今の接続元 {remote} を含めてください")
            self._store(values)
            self.event("access.updated", actor, remote, **{k: values[k] for k in sorted(values)})
            self._apply_access(new)

    def _apply_access(self, new: access.Access) -> None:
        self.access = self.fw.access = new
        self._apply_firewall()
        for row in self.db.execute("SELECT * FROM sessions").fetchall():
            if not new.vpn_ok(row["remote"]):
                self._drop(row, "source_denied")
        self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if self.admin_allowed(s.remote)}

    def cli_access_reset(self) -> None:
        """管理画面から締め出されたときに、サーバーのコンソールから初期状態へ戻す。"""
        with self.lock:
            self._store(access.DEFAULTS)
            self._apply_access(access.parse(access.DEFAULTS, self.cfg.admin_networks))
            # 接続元ごとの失敗の合計は、名前が分からないと解けない。最後の手段なので、ここで全て消す
            self.db.execute("DELETE FROM failures WHERE scope LIKE 'vpn:ip:%' OR scope LIKE 'admin:ip:%' "
                            "OR scope LIKE 'confirm:ip:%'")
            self.event("access.reset", "root")

    def get_settings(self, actor: str, remote: str) -> dict[str, Any]:
        conf = self.settings()
        conf["smtp_password"] = bool(conf["smtp_password"])     # 値は画面に戻さない
        return conf

    def save_settings(self, actor: str, remote: str, values: dict[str, Any], password: str) -> None:
        self.confirm(actor, password, remote)
        clean = {}
        for key, value in dict(values).items():
            if key not in SETTINGS:
                raise UserError("不明な設定項目です")
            if key == "alert_to":
                value = " ".join(dict.fromkeys(re.split(r"[\s,]+", str(value).strip())))
                if value and (len(value.split()) > 10 or not all(EMAIL.match(v) for v in value.split())):
                    raise UserError("通知先は、正しいメールアドレスを 10 件以内で指定してください")
            elif key in SETTING_RANGES:
                low, high = SETTING_RANGES[key]
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    raise UserError(f"{key} は数値で指定してください") from None
                if not low <= value <= high:
                    raise UserError(f"{key} は {low}〜{high} の範囲で指定してください")
            else:
                value = str(value)
                if len(value) > 255 or any(ord(c) < 32 for c in value):
                    raise UserError(f"{key} に使えない文字が含まれています")
            clean[key] = value
        if "site_name" in clean and not re.match(r"^[^\x00-\x1f'\"\u2018-\u201f<>&$`\\\\{}@]{1,40}\Z", clean["site_name"]):
            raise UserError("VPN の名前は 40 文字以内で、記号 ' \" < > & $ ` { } @ を含めないでください")
        if clean.get("smtp_security", "tls") not in ("starttls", "tls"):
            raise UserError("SMTP の暗号化方式が不正です")
        if clean.get("syslog_proto", "tls") not in ("udp", "tcp", "tls"):
            raise UserError("syslog の方式が不正です")
        for key in ("smtp_host", "syslog_host"):
            if key in clean and not HOST.match(clean[key]):
                raise UserError("サーバー名は、半角英数字と . - : _ で指定してください")
        for key, label in (("smtp_from", "送信元"), ("smtp_reply_to", "返信先")):
            if clean.get(key) and not EMAIL.match(clean[key]):
                raise UserError(f"{label}メールアドレスの形式が正しくありません")
        with self.lock:
            # 保存済みの SMTP パスワードを別サーバーへ送らせない
            old = self.settings()
            moved = any(k in clean and clean[k] != old[k] for k in ("smtp_host", "smtp_user"))
            if moved and old["smtp_password"] and "smtp_password" not in clean:
                raise UserError("SMTP サーバーかユーザーを変える場合は SMTP パスワードも入力してください")
            self._store(clean)
            self.audit.write("settings.updated", actor, remote, keys=sorted(clean))
            self._alert("settings.updated", actor, remote, before=old)
            self._configure_syslog()

    def test_mail(self, actor: str, remote: str, to: str = "") -> dict[str, Any]:
        if to and not EMAIL.match(str(to)):
            raise UserError("宛先メールアドレスの形式が正しくありません")
        with self.lock:
            if not self._mail_allowed("test:" + actor):
                raise UserError("テスト送信の回数が多すぎます")
            to = to or self.db.execute("SELECT email FROM admins WHERE name=?", (actor,)).fetchone()["email"]
        self.event("mail.test", actor, remote, to=mask_email(to))
        try:
            self.send_mail(self.settings(), to, "VPN テストメール",
                           "このメールが届いていれば、メール送信の設定は正常です。\n")
        except Exception as e:
            raise UserError(f"送信できませんでした: {str(e)[:200]}") from None
        return {"to": to}

    # ---- 管理者のアカウントとメールアドレス ------------------------------------------
    def list_admins(self, actor: str, remote: str) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT name,email,created FROM admins ORDER BY name")]

    def add_admin(self, actor: str, remote: str, name: str, email: str, new_password: str, password: str) -> None:
        self.confirm(actor, password, remote)
        name = str(name).strip().lower()
        with self.lock:
            if self.db.execute("SELECT 1 FROM admins WHERE name=?", (name,)).fetchone():
                raise UserError("同じ名前の管理者がすでに存在します")
            self._set_admin(name, str(email).strip(), str(new_password))
            self.event("admin.set", actor, remote, admin=name)

    def update_admin_email(self, actor: str, remote: str, name: str, email: str, password: str) -> None:
        self.confirm(actor, password, remote)
        email = str(email).strip()
        if not EMAIL.match(email):
            raise UserError("メールアドレスの形式が正しくありません")
        with self.lock:
            row = self.db.execute("SELECT email FROM admins WHERE name=?", (name,)).fetchone()
            if not row:
                raise UserError("管理者が見つかりません")
            if row["email"] == email:
                return
            self.db.execute("UPDATE admins SET email=? WHERE name=?", (email, name))
            # 古いアドレスに届いたコードでログインを完了させない
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items()
                                   if s.name != name or not s.challenge}
            self.event("admin.updated", actor, remote, admin=name, old=mask_email(row["email"]),
                       new=mask_email(email))
        # 乗っ取りに気付けるよう、変更前のアドレスにも知らせる
        self.spawn(self._deliver, Pending(), {"user": name, "remote": remote}, row["email"],
                   "VPN 管理者のメールアドレスが変更されました",
                   f"管理者 {name} のメールアドレスが {mask_email(email)} に変更されました。\n"
                   f"操作した管理者: {actor}\n接続元: {remote}\n\n"
                   "心当たりがない場合は、すぐに他の管理者へ連絡してください。\n", "admin")

    def delete_admin(self, actor: str, remote: str, name: str, password: str) -> None:
        self.confirm(actor, password, remote)
        if name == actor:
            raise UserError("自分自身は削除できません。別の管理者で操作してください")
        with self.lock:
            if not self.db.execute("DELETE FROM admins WHERE name=?", (name,)).rowcount:
                raise UserError("管理者が見つかりません")
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != name}
            self.event("admin.deleted", actor, remote, admin=name)

    def change_admin_password(self, actor: str, remote: str, password: str, new_password: str) -> None:
        self.confirm(actor, password, remote)
        hashed = crypto.hash_password(valid_password(new_password, actor))
        with self.lock:
            self.db.execute("UPDATE admins SET pwhash=? WHERE name=?", (hashed, actor))
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != actor}
            self.event("admin.password_changed", actor, remote)

    # ---- 共通フレーズ (PSK) -----------------------------------------------------
    def _read_psk(self) -> str | None:
        try:
            with open(self.cfg.psk_file) as f:
                return config.find_psk(f.read())
        except FileNotFoundError:
            return None

    def show_psk(self, actor: str, remote: str, password: str) -> dict[str, Any]:
        self.confirm(actor, password, remote)
        self.event("psk.viewed", actor, remote)
        return {"psk": self._read_psk()}

    def rotate_psk(self, actor: str, remote: str, password: str, psk: str = "", legacy: bool = False) -> dict[str, Any]:
        self.confirm(actor, password, remote)
        psk = psk or crypto.generate_secret(32)
        if legacy:          # 既存の機器と同じフレーズ。設定ファイルの書式を壊す文字だけは使えない
            if not re.match(r'^(?!0[xs])[!#-\[\]-z|~]{6,128}\Z', psk):
                raise UserError('引き継ぐ共通フレーズは半角 6〜128 文字で、空白と " \\ { } を含まず、0x と 0s で始まらないものにしてください')
        elif not re.match(r"^[A-Za-z0-9._+=@%-]{20,64}\Z", psk) or len(set(psk)) < 8:
            raise UserError("共通フレーズは 20〜64 文字の英数字と . _ + = @ % - で、単純すぎないものにしてください")
        try:
            self.set_psk(psk)
            loaded = True
        except OSError:
            loaded = False
        if not loaded and self._read_psk() != psk:
            raise UserError("共通フレーズを保存できませんでした")
        self.event("psk.rotated", actor, remote, **({"legacy": True} if legacy else {}))
        if not loaded:
            self.event("psk.load_failed", actor, remote)
            raise UserError("保存しましたが strongSwan への反映に失敗しました。strongswan を再起動してください")
        return {"psk": psk}

    def create_backup(self, actor: str, remote: str, password: str, passphrase: str) -> dict[str, Any]:
        """鍵と全利用者の情報が入るので、パスワードを確かめ、暗号化してから管理画面へ渡す。"""
        self.confirm(actor, password, remote)
        backup.check_passphrase(passphrase)
        with tempfile.TemporaryDirectory(dir=self.cfg.run_dir) as d:
            with self.lock:
                self.event("backup.created", actor, remote)
                database = backup.snapshot(self.db, d)
        blob = backup.create(self.cfg, database, str(passphrase), self.clock())
        return {"name": time.strftime("monban_vpn_%Y%m%d-%H%M%S.backup", time.localtime(self.clock())),
                "data": base64.b64encode(blob).decode()}

    def client_info(self, actor: str, remote: str) -> dict[str, Any]:
        return {"site": self.settings()["site_name"], "ca": proxy.ca_certificate(self.cfg) if self.web["mode"] == "inspect" else "",
                "server": self.net.server_address, "portal": self.portal_url,
                "gateway": str(self.net.gateway_ip),
                "pac": wpad.url(self.net) if self.web["mode"] != "off" else ""}

    # ---- root の CLI 専用 --------------------------------------------------------
    def cli_admin_set(self, name: str, email: str, password: str) -> None:
        self._set_admin(name.lower(), email, password)
        self.event("admin.set", "root", "", admin=name.lower())

    def _set_admin(self, name: str, email: str, password: str) -> None:
        if not USERNAME.match(name):
            raise UserError("管理者名の形式が正しくありません")
        if not EMAIL.match(email):
            raise UserError("メールアドレスの形式が正しくありません")
        hashed = crypto.hash_password(valid_password(password, name))
        with self.lock:
            self._forget_admin_failures(name)
            self.db.execute("INSERT INTO admins VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                            "email=excluded.email, pwhash=excluded.pwhash",
                            (name, email, hashed, self.clock()))
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != name}

    def _forget_admin_failures(self, name: str) -> None:
        """サーバーの root が操作したら、外からの失敗による制限を解く。"""
        for kind in ("admin", "confirm"):
            self._forget_failures(kind, name)

    def cli_backup_event(self, kind: str, **detail: Any) -> None:
        if kind not in ("created", "restored"):
            raise UserError("不明な操作です")
        self.event("backup." + kind, "root", "", **detail)

    def cli_admin_delete(self, name: str) -> None:
        with self.lock:
            if not self.db.execute("DELETE FROM admins WHERE name=?", (name,)).rowcount:
                raise UserError("管理者が見つかりません")
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != name}
            self.event("admin.deleted", "root", "", admin=name)

    def cli_admin_code(self, name: str) -> dict[str, Any]:
        """メールが使えないときにサーバーのコンソールから発行する非常用コード。"""
        with self.lock:
            if not self.db.execute("SELECT 1 FROM admins WHERE name=?", (name,)).fetchone():
                raise UserError("管理者が見つかりません")
            self._forget_admin_failures(name)
            code = crypto.new_code()
            self._bypass = (name, Challenge(crypto.CodeHash(code), self.clock() + 600))
            self.event("admin.bypass_issued", "root", "", admin=name)
        return {"code": crypto.format_code(code)}
