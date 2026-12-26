"""業務ロジック本体。状態の変更は全てここを通る。

- VPN 認証 (RADIUS から) と失敗回数の制限
- セッションの開始・メールコードによる解放・切断
- 管理画面のログイン (パスワード + メールコード) と各種管理操作
"""
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from dataclasses import dataclass

from . import access, crypto, dhcp, mailer, network, origin, proxy, traffic, wpad
from .audit import Audit, severity
from .errors import UserError

log = logging.getLogger("vpngate.engine")

USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
PPP_IF = re.compile(r"^ppp[0-9]{1,5}$")

FAIL_WINDOW = 15 * 60
FAIL_PER_SOURCE = 5         # 同一ユーザー名 + 接続元
FAIL_PER_USER = 25          # 同一ユーザー名 (接続元を変える攻撃)
FAIL_PER_IP = 100           # 同一接続元 (ユーザー名を変える攻撃)。同じ拠点の多人数が共有するので大きめにする
MAIL_PER_HOUR = 10
CODE_ATTEMPTS = 5
RESEND_WAIT = 60
RESEND_MAX = 3
ADMIN_IDLE = 15 * 60
ADMIN_LIFETIME = 8 * 3600
MAIL_RETRY = (5, 15, 30, 60, 90)       # 送信サーバーが混雑しているときに再送するまでの秒数
USAGE_EVERY = 60            # 通信量を DB に書く間隔 (秒)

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
    "admin.locked": "管理画面のログイン失敗が続き、制限しました",
    "admin.set": "管理者が追加または再設定されました",
    "admin.updated": "管理者のメールアドレスが変更されました",
    "admin.deleted": "管理者が削除されました",
    "admin.password_changed": "管理者パスワードが変更されました",
    "admin.bypass_issued": "非常用ログインコードが発行されました",
    "psk.rotated": "共通フレーズが変更されました",
    "network.updated": "アドレス設定が変更されました",
    "settings.updated": "設定が変更されました",
    "proxy.updated": "プロキシ設定が変更されました",
    "access.updated": "IP アドレスによるアクセス制限が変更されました",
    "access.reset": "IP アドレスによるアクセス制限が解除されました",
    "firewall.restored": "遮断ルールが消えたため復旧しました",
}
ALERT_INTERVAL = 600        # 同じ種類の通知は 10 分に 1 通まで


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
    need_code: bool = True
    need_consent: bool = False
    mail_state: str = "sending"     # sending / sent / failed / limited


@dataclass
class Reservation:
    """認証に成功し、ppp の接続完了を待っている IP。"""
    user: str
    expires: float
    remote: str
    port: int | None        # 接続元の L2TP ポート
    ifname: str
    lease: dict | None = None


@dataclass
class AdminSession:
    name: str
    remote: str
    created: float
    seen: float
    csrf: str
    challenge: Challenge | None     # None ならログイン完了


def mask_email(addr):
    local, _, domain = addr.partition("@")
    return local[:2] + "***@" + domain


def valid_password(password, *forbidden, legacy=False):
    """legacy: 既存の機器から同じパスワードを引き継ぐ場合。利用者に変更を求めずに移行できるようにする。"""
    if legacy:
        if not isinstance(password, str) or not re.match(r"^[!-~]{6,128}$", password):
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
    def __init__(self, cfg, db, vault, fw, audit_path=None, send_mail=mailer.send, clock=time.time, spawn=None,
                 kill=None, alive=None, restart_l2tp=None, interfaces=network.host_interfaces,
                 probe=origin.probe, peer=origin.peer,
                 dhcp_client=dhcp.Client, web_path=":memory:", traffic_path=":memory:", proxy_service=proxy.service,
                 public_ip=network.apply_public_ip, counters=network.counters, sleep=time.sleep):
        self.cfg, self.db, self.vault, self.fw = cfg, db, vault, fw
        self.send_mail, self.clock = send_mail, clock
        self.spawn = spawn or (lambda f, *a: threading.Thread(target=f, args=a, daemon=True).start())
        self.kill = kill or self._kill_pppd
        self.alive = alive or self._pppd_alive
        self.lock = threading.RLock()
        self.pending = {}
        self.admin_sessions = {}
        self.mails = {}
        self.reserved = {}          # 認証済みで接続完了待ちの IP -> Reservation
        self.restart_l2tp = restart_l2tp or self._restart_l2tp
        self.interfaces, self.probe, self.peer = interfaces, probe, peer
        self.dhcp_client, self.proxy_service, self.renewing = dhcp_client, proxy_service, set()
        self.audit = Audit(db, self.lock, vault.key, audit_path, clock)
        self.alerted = {}           # 種類 -> (最後に送った時刻, その後に省いた件数)
        self.net_error, self.public_ip = None, public_ip
        self.counters, self.sleep = counters, sleep
        self.meter, self.metered = {}, 0        # sid -> 最新の通信量と速度、最後に DB へ書いた時刻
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
    def event(self, kind, actor="", remote="", **detail):
        self.audit.write(kind, actor, remote, **detail)
        if kind in ALERTS:
            self._alert(kind, actor, remote)

    def _alert(self, kind, actor, remote):
        conf = self.settings()
        if not conf["alert_to"]:
            return
        with self.lock:
            now, (last, skipped) = self.clock(), self.alerted.get(kind, (0, 0))
            if now < last + ALERT_INTERVAL:
                self.alerted[kind] = (last, skipped + 1)
                return
            self.alerted[kind] = (now, 0)
        clean = re.sub(r"[^\x20-\x7e]", "?", actor)[:64]
        body = (f"{ALERTS[kind]}。\n\n対象: {clean}\n接続元: {remote or '-'}\n"
                f"日時: {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now))}\n"
                + (f"前回の通知から、同じ種類の出来事が他に {skipped} 件ありました。\n" if skipped else "")
                + "\n詳しくは管理画面の「ログ」を確認してください。\n")
        for to in conf["alert_to"].split():
            self.spawn(self._deliver, Pending(), {"user": "alert", "remote": ""}, to,
                       f"[{conf['site_name']}] " + ALERTS[kind], body, "alert")

    @staticmethod
    def _restart_l2tp():
        subprocess.run(["systemctl", "--no-block", "restart", "vpngate-l2tp.service"],
                       check=True, capture_output=True, timeout=15)

    def _configure_syslog(self):
        conf = self.settings()
        self.audit.forwarder.configure(conf["syslog_host"], conf["syslog_port"], conf["syslog_proto"])

    @property
    def portal_url(self):
        return self.cfg.portal_url or f"http://{self.net.gateway_ip}/"

    def _load(self, defaults):
        out = dict(defaults)
        with self.lock:
            for row in self.db.execute("SELECT key,value FROM settings").fetchall():
                if row["key"] in out:
                    out[row["key"]] = json.loads(self.vault.open(row["value"], "setting:" + row["key"]))
        return out

    def _store(self, values):
        for key, value in values.items():
            self.db.execute("REPLACE INTO settings VALUES(?,?)",
                            (key, self.vault.seal(json.dumps(value).encode(), "setting:" + key)))

    def _load_network(self):
        raw = self.network_settings()
        try:
            net, self.net_error = network.parse(raw, self.interfaces()), None
        except ValueError as e:         # 起動時に LAN 側 IF がまだ無い場合など。直るまで接続は拒否する
            net, self.net_error = network.parse(raw | {"address_mode": "local"}), str(e)
        self.net = self.fw.net = net
        self.public_ip(net)

    def _dhcp(self):
        return self.dhcp_client(self.net.lan_iface, self.net.lan_network, self.net.lan_ip)

    def settings(self):
        return self._load(SETTINGS)

    def network_settings(self):
        return self._load(network.DEFAULTS)

    def _user(self, name):
        return self.db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()

    def _need_user(self, name):
        user = self._user(name)
        if not user:
            raise UserError("ユーザーが見つかりません")
        return user

    def _fail(self, *scopes):
        now = self.clock()
        self.db.executemany("INSERT INTO failures VALUES(?,?)", [(now, s) for s in scopes])

    def _fail_count(self, scope):
        return self.db.execute("SELECT count(*) FROM failures WHERE scope=? AND ts>?",
                               (scope, self.clock() - FAIL_WINDOW)).fetchone()[0]

    def _scopes(self, kind, name, remote):
        return {f"{kind}:src:{name}|{remote}": FAIL_PER_SOURCE,
                f"{kind}:user:{name}": FAIL_PER_USER,
                f"{kind}:ip:{remote}": FAIL_PER_IP}

    def _locked(self, scopes):
        return any(self._fail_count(s) >= limit for s, limit in scopes.items())

    def _mail_allowed(self, name, limit=MAIL_PER_HOUR):
        now = self.clock()
        recent = [t for t in self.mails.get(name, []) if t > now - 3600]
        if len(recent) >= limit:
            self.mails[name] = recent
            return False
        self.mails[name] = recent + [now]
        return True

    def _new_challenge(self):
        code = crypto.new_code()
        ttl = self.settings()["code_ttl_min"] * 60
        return code, Challenge(crypto.CodeHash(code), self.clock() + ttl)

    # ---- VPN 認証 (RADIUS) ----------------------------------------------------
    def authenticate_ppp(self, raw_name, auth_challenge, peer_challenge, nt_response, ifname):
        peer = self.peer(ifname) if PPP_IF.match(ifname) else None
        if not peer:            # 接続元が不明だと失敗回数の制限も監査もできないので拒否する
            self.event("vpn.rejected", raw_name[:64], "", reason="unknown origin", ifname=ifname)
            return None
        return self.authenticate(raw_name, auth_challenge, peer_challenge, nt_response, *peer, ifname)

    def authenticate(self, raw_name, auth_challenge, peer_challenge, nt_response, remote, port=None,
                     ifname=""):
        """成功時は (MS-CHAPv2 の authenticator response, 割り当てる IP)、失敗時は None。"""
        plain = raw_name.rpartition("\\")[2]        # Windows の DOMAIN\user
        name = plain.lower()
        if not self.access.vpn_ok(remote):      # 通常は IPsec の入口で遮断済み。二重の確認
            self.event("vpn.rejected", name[:64], remote, reason="source address")
            return None
        with self.lock:
            known = USERNAME.match(name)
            # 存在しない名前は 1 つにまとめ、failures を際限なく増やさせない
            user = self._user(name) if known else None
            scopes = self._scopes("vpn", name if user else "?", remote)
            if self._locked(scopes):
                self.event("vpn.locked", name, remote)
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

    def _allocate(self, user, remote, port, ifname):
        if self.net_error:
            raise dhcp.DhcpError(self.net_error)
        hold = Reservation(user["name"], self.clock() + 90, remote, port, ifname)
        if self.net.dhcp:
            return self._allocate_dhcp(user, hold)
        with self.lock:             # 固定 IP があればそれを、なければ範囲内の空きを割り当てる
            self._expire_reservations()
            ip = user["static_ip"]
            used = {r["ip"] for r in self.db.execute("SELECT ip FROM sessions")} | set(self.reserved)
            # 複数の端末を使うユーザーでは、最初の端末が固定 IP を使い、2 台目からは範囲内から割り当てる
            if not ip or (user["max_sessions"] > 1 and ip in used):
                used |= {r[0] for r in self.db.execute(
                    "SELECT static_ip FROM users WHERE static_ip IS NOT NULL")}
                ip = next((i for i in self.net.dynamic_ips() if i not in used), None)
            if not ip:
                raise dhcp.DhcpError("割り当てられるアドレスがありません")
            self.reserved[ip] = hold
            return ip

    def _allocate_dhcp(self, user, hold):
        with self.lock:
            self._expire_reservations()
            rows = self.db.execute("SELECT lease FROM sessions WHERE user=? ORDER BY started",
                                   (user["name"],)).fetchall()
            slots = [json.loads(r["lease"])["slot"] for r in rows if r["lease"]]
            # 上限に達していれば、交代で切断される最も古い接続の枠 (= 同じ IP) を引き継ぐ
            slot = slots[0] if len(slots) >= user["max_sessions"] else \
                next(i for i in range(len(slots) + 1) if i not in slots)
            client = self._dhcp()
        lease = client.acquire(dhcp.identity(user["name"], slot))
        now = self.clock()
        hold.lease = self._timed(lease, now) | {"slot": slot}
        hold.expires = now + 90
        with self.lock:
            other = self.db.execute("SELECT 1 FROM sessions WHERE ip=? AND user<>?",
                                    (lease["ip"], user["name"])).fetchone()
            held = self.reserved.get(lease["ip"])
            if other or (held and held.user != user["name"]):
                raise dhcp.DhcpError("DHCP サーバーが使用中のアドレスを返しました")
            self.reserved[lease["ip"]] = hold
        return lease["ip"]

    @staticmethod
    def _timed(lease, now):
        return lease | {"renew_at": now + lease["seconds"] / 2, "expires": now + lease["seconds"]}

    def _release(self, ip, lease):
        """借りた IP を返す。同じ IP を引き継ぐ接続があれば返さない。"""
        if lease and ip not in self.reserved and self.net.dhcp:
            self.spawn(self._dhcp().release, lease)

    def _expire_reservations(self):
        now = self.clock()
        for ip, hold in list(self.reserved.items()):
            if hold.expires <= now:
                del self.reserved[ip]
                if not self.db.execute("SELECT 1 FROM sessions WHERE ip=?", (ip,)).fetchone():
                    self._release(ip, hold.lease)

    def _renew(self, sid):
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
    def _pppd_alive(pid, ifname, ifindex):
        try:
            with open(f"/proc/{int(pid)}/comm") as f:
                comm = f.read().strip()
            with open(f"/sys/class/net/{ifname}/ifindex") as f:
                return comm == "pppd" and int(f.read()) == ifindex
        except (OSError, ValueError):
            return False

    def _kill_pppd(self, row):
        if self._pppd_alive(row["pid"], row["ifname"], row["ifindex"]):
            try:
                os.kill(row["pid"], signal.SIGTERM)
            except ProcessLookupError:
                pass

    def _row(self, sid):
        return self.db.execute("SELECT * FROM sessions WHERE sid=?", (sid,)).fetchone()

    def _drop(self, row, reason, terminate=True, release=True):
        """先に通信を止め、その後 pppd を終了させる。"""
        self._measure(row)
        self._save_usage(row)
        self.meter.pop(row["sid"], None)
        self.fw.remove(row["ifname"], row["ip"])
        self.db.execute("DELETE FROM sessions WHERE sid=?", (row["sid"],))
        self.pending.pop(row["sid"], None)
        now = self.clock()
        self.db.execute("UPDATE history SET ended=?, reason=? WHERE sid=?", (now, reason, row["sid"]))
        self.event("vpn.disconnected", row["user"], row["remote"], ip=row["ip"], reason=reason, device_name=self._device(row["sid"]),
                   seconds=int(now - row["started"]))
        if release and row["lease"]:
            self._release(row["ip"], json.loads(row["lease"]))
        if terminate:
            self.kill(row)

    def session_up(self, user, ifname, ip, pid, ifindex):
        ip = str(ipaddress.IPv4Address(ip))
        if not PPP_IF.match(ifname):
            raise UserError("不正なセッション情報")
        name = user.rpartition("\\")[2].lower()
        with self.lock:
            for old in self.db.execute("SELECT * FROM sessions WHERE ifname=? OR ip=?",
                                       (ifname, ip)).fetchall():
                self._drop(old, "replaced", terminate=old["ifname"] != ifname, release=old["ip"] != ip)
            hold = self.reserved.pop(ip, None) or Reservation("", 0, "", None, "")
            remote = hold.remote
            row = {"sid": secrets.token_hex(8), "user": name, "ifname": ifname, "ifindex": int(ifindex),
                   "ip": ip, "remote": remote, "pid": int(pid), "state": "pending",
                   "started": self.clock(), "authorized": None,
                   "lease": json.dumps(hold.lease) if hold.lease else None}
            account = self._user(name)
            if not account or not account["enabled"] or hold.user != name \
                    or hold.ifname not in ("", ifname):
                self.event("vpn.rejected", name, remote, ip=ip, reason="account or address mismatch")
                self._release(ip, hold.lease)
                self.kill(row)
                return
            others = self.db.execute("SELECT * FROM sessions WHERE user=? ORDER BY started",
                                     (name,)).fetchall()
            for old in others[:max(0, len(others) + 1 - account["max_sessions"])]:
                self._drop(old, "max_sessions")
            self.db.execute("INSERT INTO sessions VALUES(:sid,:user,:ifname,:ifindex,:ip,:remote,:pid,"
                            ":state,:started,:authorized,:lease)", row)
            guess = self.names.guess(remote)
            self.ip_user[ip] = name, guess
            self.db.execute("INSERT INTO history(sid,user,ifname,pid,ip,remote,mfa,started,device,origin) VALUES"
                            "(:sid,:user,:ifname,:pid,:ip,:remote,:mfa,:started,:device,:origin)",
                            row | {"mfa": account["mfa"], "device": guess,
                                   "origin": json.dumps({"device_name": guess} if guess else {}, ensure_ascii=False)})
            self.fw.add_session(ifname, ip)
            self.event("vpn.connected", name, remote, ip=ip, mfa=bool(account["mfa"]), **({"device_name": guess} if guess else {}))
            self.spawn(self._record_origin, row, hold.port)
            consent = self._needs_consent(account)
            if account["mfa"] or consent:
                self.pending[row["sid"]] = Pending(need_code=bool(account["mfa"]), need_consent=consent)
                if account["mfa"]:
                    self._send_code(row, account)
            else:
                self._authorize(row)

    def _record_origin(self, row, port):
        info = dict(self.probe(row["remote"], port))
        name = self.names.by_mark(info.pop("mark", 0))
        self._add_origin(row, info | ({"device_name": name} if name else {}))

    def _add_origin(self, row, info):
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

    def _rename_device(self, row, old, device):
        """端末名が確定したら、それまでに書いた記録にも付け直す。"""
        moved = old["bytes_in"] or 0, old["bytes_out"] or 0
        self.db.execute("UPDATE usage SET bytes_in=max(0,bytes_in-?), bytes_out=max(0,bytes_out-?) "
                        "WHERE day=? AND user=? AND device=?", (*moved, self._day(), row["user"], old["device"]))
        self._put_usage(row["user"], device, *moved)
        if self._row(row["sid"]):
            self.ip_user[row["ip"]] = row["user"], device
        for book in (self.traffic, self.weblog):
            book.rename(row["user"], row["ip"], row["started"], device)

    def _device(self, sid):
        row = self.db.execute("SELECT device FROM history WHERE sid=?", (sid,)).fetchone()
        return row["device"] if row else ""

    # ---- Web プロキシの説明と同意 -----------------------------------------------
    def consent_version(self):
        """説明文かモードが変わったら、改めて同意を求める。"""
        return hashlib.sha256(f"{self.web['mode']}:{self.web['notice']}".encode()).hexdigest()[:16]

    def _needs_consent(self, account):
        return self.web["mode"] != "off" and account["consent"] != self.consent_version()

    def portal_ca(self, ip):
        with self.lock:
            if self.web["mode"] != "inspect" or not self._by_ip(ip):
                return None
        return proxy.ca_certificate(self.cfg)

    def portal_pac(self):
        return wpad.pac(self.web, self.net)

    def _proxy_flow(self, *flow):
        if self.net.log_connections:
            self.traffic.add_flow(*flow)

    def _authorize(self, row):
        self.fw.authorize(row["ifname"], row["ip"])
        now = self.clock()
        self.db.execute("UPDATE sessions SET state='authorized', authorized=? WHERE sid=?",
                        (now, row["sid"]))
        self.db.execute("UPDATE history SET authorized=? WHERE sid=?", (now, row["sid"]))
        self.db.execute("UPDATE users SET last_login=?, last_remote=? WHERE name=?",
                        (now, row["remote"], row["user"]))
        self.pending.pop(row["sid"], None)
        self.event("vpn.authorized", row["user"], row["remote"], ip=row["ip"], device_name=self._device(row["sid"]))

    def session_down(self, ifname, pid, bytes_in=None, bytes_out=None):
        with self.lock:
            old = self.db.execute("SELECT sid,user FROM history WHERE ifname=? AND pid=? ORDER BY started DESC LIMIT 1",
                                  (ifname, int(pid))).fetchone()
            if old and bytes_in is not None and bytes_out is not None:
                self._add_usage(old["sid"], old["user"], int(bytes_in), int(bytes_out))
            for row in self.db.execute("SELECT * FROM sessions WHERE ifname=? AND pid=?",
                                       (ifname, int(pid))).fetchall():
                self._drop(row, "closed", terminate=False)

    # ---- 通信量 ----------------------------------------------------------------
    def _measure(self, row):
        """カーネルが数えている値を読むだけなので、通信速度には影響しない。"""
        got = self.counters(row["ifname"], row["ifindex"])
        if got:
            now, old = self.clock(), self.meter.get(row["sid"])
            span = now - old["ts"] if old else 0
            rate = [max(0, n - o) / span for n, o in zip(got, old["total"])] if span > 0 else [0, 0]
            self.meter[row["sid"]] = {"ts": now, "total": got, "rate": rate}

    def _save_usage(self, row):
        if row["sid"] in self.meter:
            self._add_usage(row["sid"], row["user"], *self.meter[row["sid"]]["total"])

    def _add_usage(self, sid, user, up, down):
        """接続ごとの累計を更新し、増えた分を利用者の日別の集計に足す。core が再起動しても二重に数えない。"""
        old = self.db.execute("SELECT bytes_in,bytes_out,device FROM history WHERE sid=?", (sid,)).fetchone()
        if not old:
            return
        was = old["bytes_in"] or 0, old["bytes_out"] or 0
        total = max(up, was[0]), max(down, was[1])
        self.db.execute("UPDATE history SET bytes_in=?, bytes_out=? WHERE sid=?", (*total, sid))
        if total != was:
            self._put_usage(user, old["device"], total[0] - was[0], total[1] - was[1])

    def _put_usage(self, user, device, up, down):
        if up or down:
            self.db.execute("INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT(day,user,device) DO UPDATE SET "
                            "bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out",
                            (self._day(), user, device, up, down))

    def _day(self, ago=0):
        return time.strftime("%Y-%m-%d", time.localtime(self.clock() - ago * 86400))

    def save_usage(self):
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

    def close(self):
        """core の終了時。メモリ上にある記録を失わないように書き出す。"""
        with self.lock:
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                self._measure(row)
            self.save_usage()
            self.weblog.flush()
            self.traffic.flush()

    def list_usage(self, actor, remote, since="", until="", user="", device=""):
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

    def _send_code(self, row, account):
        state = self.pending[row["sid"]]
        # 端末ごとにコードが要るので、使える台数に応じて上限を増やす
        if not self._mail_allowed("vpn:" + row["user"], MAIL_PER_HOUR + 5 * (account["max_sessions"] - 1)):
            state.mail_state = "limited"
            self.event("mfa.mail_limited", row["user"], row["remote"])
            return
        code, state.challenge = self._new_challenge()
        state.sent_at, state.sends, state.mail_state = self.clock(), state.sends + 1, "sending"
        conf = self.settings()
        ttl, site = conf["code_ttl_min"], conf["site_name"]
        when = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(self.clock()))
        body = (f"{site} への接続の確認コードです。\n\n    {crypto.format_code(code)}\n\n"
                f"接続後に開くページ {self.portal_url} に {ttl} 分以内に入力してください。\n\n"
                f"ユーザー: {row['user']}\n" + (f"端末: {device}\n" if (device := self._device(row["sid"])) else "")
                + f"接続元: {row['remote']}\n日時: {when}\n\n"
                "心当たりがない場合、パスワードが漏れている可能性があります。\n"
                "コードを誰にも伝えず、すぐに管理者へ連絡してください。\n")
        self.spawn(self._deliver, state, row, account["email"], f"[{site}] 接続の確認コード", body)

    def _deliver(self, state, row, to, subject, body, kind="mfa"):
        try:
            for wait in (*MAIL_RETRY, None):
                if kind == "mfa" and self.pending.get(row["sid"]) is not state:
                    return              # 待っている間に切断された
                try:
                    with self.mailer:
                        self.send_mail(self.settings(), to, subject, body)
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
    def _by_ip(self, ip):
        return self.db.execute("SELECT * FROM sessions WHERE ip=?", (ip,)).fetchone()

    def portal_status(self, ip):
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

    def portal_verify(self, ip, code, user_agent="", consent=False):
        with self.lock:
            row = self._by_ip(ip)
            if row and row["state"] == "authorized":
                return {"ok": True}
            state = self.pending.get(row["sid"]) if row else None
            if not state:
                raise UserError("VPN セッションが見つかりません。接続し直してください")
            agent = re.sub(r"[^\x20-\x7e]", "?", str(user_agent))[:300]
            if agent and agent != state.agent:
                state.agent = agent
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
            if not ch.hash.matches(code):
                self.event("mfa.failed", row["user"], row["remote"], attempt=ch.attempts)
                # 再接続で試行回数を回復させないよう、パスワード失敗と同じ枠に計上する
                self._fail(*self._scopes("vpn", row["user"], row["remote"]))
                if ch.attempts >= CODE_ATTEMPTS:
                    self._drop(row, "mfa_attempts")
                    raise UserError("失敗が続いたため切断しました。15 分ほど待って接続し直してください")
                raise UserError(f"コードが違います (残り {CODE_ATTEMPTS - ch.attempts} 回)")
            state.challenge = None
            self._consent(row, state)
            self._authorize(row)
            return {"ok": True}

    def _consent(self, row, state):
        if state.need_consent:
            version = self.consent_version()
            self.db.execute("UPDATE users SET consent=? WHERE name=?", (version, row["user"]))
            self.event("proxy.consent", row["user"], row["remote"], mode=self.web["mode"], version=version)

    def portal_resend(self, ip):
        with self.lock:
            row = self._by_ip(ip)
            state = self.pending.get(row["sid"]) if row else None
            if not state or not state.need_code:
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
    def restore(self):
        """core 再起動時: 生きている認証済みセッションだけ引き継ぐ。"""
        with self.lock:
            keep = []
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                if row["state"] == "authorized" and self.alive(row["pid"], row["ifname"], row["ifindex"]):
                    keep.append((row["ifname"], row["ip"]))
                else:           # 認証待ちはコードを失っているので接続し直してもらう
                    self.db.execute("DELETE FROM sessions WHERE sid=?", (row["sid"],))
                    self.db.execute("UPDATE history SET ended=?, reason='core_restart' WHERE sid=?",
                                    (self.clock(), row["sid"]))
                    self.kill(row)
            self.fw.apply(keep, keep)
            if self.web["mode"] != "off":
                proxy.ensure_ca(self.cfg)
                proxy.write(self.web, self.net, self.cfg)
            self.proxy_service("stop" if self.web["mode"] == "off" else "start")
            self.event("system.started", "system", sessions=len(keep))

    def check_firewall(self):
        with self.lock:
            if not self.fw.present():
                self._apply_firewall()
                self.event("firewall.restored", "system")

    def tick(self):
        with self.lock:
            now, conf = self.clock(), self.settings()
            if self.net_error:
                self._load_network()
                if not self.net_error:
                    self._apply_firewall()
            self._expire_reservations()
            self.weblog.flush()
            self.weblog.prune(self.web["days"])
            self.traffic.flush()
            self.traffic.prune(conf["traffic_retention_days"])
            lost, self.traffic.lost = self.traffic.lost, 0
            if lost:
                self.event("traffic.lost", "system", count=lost)
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                self._measure(row)
                if not self.alive(row["pid"], row["ifname"], row["ifindex"]):
                    self._drop(row, "gone", terminate=False)
                elif row["state"] == "pending" and now > row["started"] + conf["pending_timeout_min"] * 60:
                    self._drop(row, "mfa_timeout")
                elif row["state"] == "authorized" and now > row["authorized"] + conf["session_max_hours"] * 3600:
                    self._drop(row, "max_lifetime")
                elif row["lease"] and now >= json.loads(row["lease"])["renew_at"] \
                        and row["sid"] not in self.renewing:
                    self.renewing.add(row["sid"])
                    self.spawn(self._renew, row["sid"])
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
    def _key(token):
        return hashlib.sha256(str(token).encode()).hexdigest()

    def _open_admin(self, name, remote, challenge):
        token = secrets.token_urlsafe(32)
        now = self.clock()
        self.admin_sessions[self._key(token)] = AdminSession(
            name, remote, now, now, secrets.token_urlsafe(32), challenge)
        return token

    def admin_login(self, name, password, remote):
        name = str(name).lower()[:64]
        scopes = None
        with self.lock:
            row = self.db.execute("SELECT * FROM admins WHERE name=?", (name,)).fetchone()
            scopes = self._scopes("admin", name if row else "?", remote)
            if self._locked(scopes):
                self.event("admin.locked", name, remote)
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

    def _unfail(self, scopes):
        for s in scopes:
            self.db.execute("DELETE FROM failures WHERE rowid=(SELECT max(rowid) FROM failures "
                            "WHERE scope=?)", (s,))

    def admin_verify(self, token, code, remote):
        with self.lock:
            s = self.admin_sessions.get(self._key(token))
            if not s or not s.challenge or s.remote != remote:
                raise UserError("ログインし直してください")
            if self.clock() > s.challenge.expires:
                del self.admin_sessions[self._key(token)]
                raise UserError("コードの有効期限が切れました。ログインし直してください")
            s.challenge.attempts += 1
            if not s.challenge.hash.matches(code) and not self._bypass_ok(s.name, code):
                self._fail(*self._scopes("admin", s.name, remote))
                self.event("admin.code_failed", s.name, remote)
                if s.challenge.attempts >= CODE_ATTEMPTS:
                    del self.admin_sessions[self._key(token)]
                raise UserError("コードが違います")
            del self.admin_sessions[self._key(token)]       # 認証後は別トークンに替える
            self.event("admin.login", s.name, remote)
            return {"token": self._open_admin(s.name, remote, None)}

    _bypass = None

    def _bypass_ok(self, name, code):
        if not self._bypass or self._bypass[0] != name or self.clock() > self._bypass[1].expires:
            return False
        if self._bypass[1].hash.matches(code):
            self._bypass = None
            self.event("admin.bypass_used", name)
            return True
        return False

    def admin_session(self, token, remote):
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

    def admin_logout(self, token):
        with self.lock:
            self.admin_sessions.pop(self._key(token), None)

    def _confirm(self, actor, password, remote):
        """重要操作の前にパスワードを再確認する。"""
        with self.lock:
            scopes = self._scopes("admin", actor, remote)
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
    def list_users(self, actor, remote):
        with self.lock:
            return [{k: r[k] for k in r.keys() if k != "nthash"} | {
                        "dhcp_mac": dhcp.identity(r["name"]).hex(":"),
                        "locked": self._fail_count("vpn:user:" + r["name"]) >= FAIL_PER_SOURCE}
                    for r in self.db.execute("SELECT * FROM users ORDER BY name")]

    def _user_fields(self, name, email, mfa, enabled, max_sessions, note, static_ip, department):
        if not EMAIL.match(str(email)):
            raise UserError("メールアドレスの形式が正しくありません")
        try:
            count = int(max_sessions)
        except (TypeError, ValueError):
            count = 0
        if not 1 <= count <= 10:
            raise UserError("同時に使える端末の数は 1〜10 にしてください")
        static_ip = str(static_ip or "").strip() or None
        if static_ip:
            try:
                usable = self.net.usable(static_ip)
            except ValueError:
                usable = False
            if not usable:
                raise UserError(f"固定 IP は {self.net.pool} の中から選んでください")
            static_ip = str(ipaddress.IPv4Address(static_ip))
            if self.db.execute("SELECT 1 FROM users WHERE static_ip=? AND name<>?",
                               (static_ip, name)).fetchone():
                raise UserError("その固定 IP は他のユーザーが使っています")
            if self.db.execute("SELECT 1 FROM sessions WHERE ip=? AND user<>?",
                               (static_ip, name)).fetchone():
                raise UserError("その IP は接続中の別ユーザーが使っています")
        return email, int(bool(mfa)), int(bool(enabled)), count, str(note)[:200], static_ip, \
            str(department).strip()[:100]

    def create_user(self, actor, remote, name, email, mfa=True, enabled=True, max_sessions=5,
                    note="", static_ip="", department="", password="", legacy=False, notify="none"):
        name = str(name).strip().lower()
        if not USERNAME.match(name):
            raise UserError("ユーザー名は英小文字・数字・. _ - の 32 文字以内にしてください")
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
        out = {"password": generated, "email": email, "mail": "none"}
        if notify != "none":
            out |= self._welcome(actor, remote, name, email, bool(mfa), password or generated if notify == "password" else "")
        return out

    def _welcome(self, actor, remote, name, email, mfa, password):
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

    def update_user(self, actor, remote, name, email, mfa, enabled, max_sessions, note="",
                    static_ip="", department=""):
        with self.lock:
            old = self._need_user(name)
            fields = self._user_fields(name, email, mfa, enabled, max_sessions, note, static_ip,
                                       department)
            self.db.execute("UPDATE users SET email=?,mfa=?,enabled=?,max_sessions=?,note=?,static_ip=?,department=? "
                            "WHERE name=?",
                            (*fields, name))
            self.event("user.updated", actor, remote, user=name, mfa=bool(mfa), enabled=bool(enabled),
                       email_changed=old["email"] != email)
            tightened = (fields[1] and not old["mfa"]) or old["email"] != email \
                or old["static_ip"] != fields[5]
            if not fields[2] or tightened:
                self._drop_user(name, "user_changed")

    def _drop_user(self, name, reason):
        for row in self.db.execute("SELECT * FROM sessions WHERE user=?", (name,)).fetchall():
            self._drop(row, reason)

    def reset_password(self, actor, remote, name, password="", legacy=False):
        generated = "" if password else crypto.generate_secret(16)
        valid_password(password or generated, "" if generated else name, legacy=legacy and not generated)
        with self.lock:
            self._need_user(name)
            blob = self.vault.seal(crypto.nt_hash(password or generated), "nt:" + name)
            self.db.execute("UPDATE users SET nthash=? WHERE name=?", (blob, name))
            self._drop_user(name, "password_reset")
            self.event("user.password_reset", actor, remote, user=name, **({"legacy": True} if legacy else {}))
        return {"password": generated}

    def unlock_user(self, actor, remote, name):
        with self.lock:
            self._need_user(name)
            prefix = f"vpn:src:{name}|"
            self.db.execute("DELETE FROM failures WHERE scope=? OR substr(scope,1,?)=?",
                            ("vpn:user:" + name, len(prefix), prefix))
            self.event("user.unlocked", actor, remote, user=name)

    def delete_user(self, actor, remote, name):
        with self.lock:
            self._need_user(name)
            self._drop_user(name, "user_deleted")
            self.db.execute("DELETE FROM users WHERE name=?", (name,))
            self.event("user.deleted", actor, remote, user=name)

    def list_sessions(self, actor, remote):
        with self.lock:
            none = {"total": (0, 0), "rate": (0, 0)}
            return [{k: r[k] for k in ("sid", "user", "ip", "remote", "state", "started", "authorized", "origin", "device")}
                    | {k: self.meter.get(r["sid"], none)[k] for k in ("total", "rate")}
                    for r in self.db.execute("SELECT s.*, h.origin, h.device FROM sessions s JOIN history h USING(sid) "
                                             "ORDER BY s.started DESC")]

    def list_devices(self, actor, remote, user):
        """利用者が使った端末の一覧。保存期間内の接続履歴から求める。"""
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT device, count(*) n, max(started) last, sum(bytes_in) up, sum(bytes_out) down, "
                "sum(ended IS NULL) active FROM history WHERE user=? GROUP BY device ORDER BY last DESC LIMIT 200", (str(user),))]

    def disconnect(self, actor, remote, sid):
        with self.lock:
            row = self._row(sid)
            if not row:
                raise UserError("セッションはすでに終了しています")
            self.event("admin.disconnect", actor, remote, user=row["user"], ip=row["ip"])
            self._drop(row, "by_admin")

    @staticmethod
    def _period(since, until):
        return float(since or 0), float(until or 1e12)

    def _query_events(self, before, limit, kind, text, level, since, until, user=""):
        where, args = ["id<?", "ts>=?", "ts<?"], [int(before) if before else 1 << 62,
                                                   *self._period(since, until)]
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

    def list_events(self, actor, remote, before=None, limit=100, kind="", text="", level="",
                    since=None, until=None, user=""):
        with self.lock:
            return self._query_events(before, min(int(limit), 500), kind, text, level, since, until, user)

    def export_events(self, actor, remote, kind="", text="", level="", since=None, until=None,
                      user=""):
        with self.lock:
            rows = self._query_events(None, 20000, kind, text, level, since, until, user)
            self.event("log.exported", actor, remote, count=len(rows), **({"target": user} if user else {}))
        return rows

    def verify_log(self, actor, remote):
        result = self.audit.verify()
        self.event("log.verified", actor, remote, ok=result["ok"], bad_id=result["bad_id"])
        return result

    def list_history(self, actor, remote, text="", since=None, until=None, limit=200, user="", device=""):
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT sid,user,device,ip,remote,mfa,started,authorized,ended,reason,bytes_in,bytes_out,origin "
                "FROM history WHERE started>=? AND started<? AND (?='' OR user=? OR ip=? OR remote=?) "
                "AND (?='' OR user=?) AND (?='' OR device=?) "
                "ORDER BY started DESC LIMIT ?",
                (*self._period(since, until), *[str(text)] * 4, *[str(user)] * 2, *[str(device)] * 2, min(int(limit), 5000)))]

    # ---- アドレス割り当て --------------------------------------------------------
    def get_network(self, actor, remote):
        conf = self.network_settings()
        with self.lock:
            conf["in_use"] = self.db.execute("SELECT count(*) FROM sessions").fetchone()[0]
        conf["interfaces"] = self.interfaces()
        conf["error"] = self.net_error
        conf["l2tp_ready"] = os.path.exists("/sys/module/l2tp_ppp")
        conf["capacity"] = sum(1 for _ in self.net.dynamic_ips())
        return conf

    def save_network(self, actor, remote, values, password):
        self._confirm(actor, password, remote)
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
            def key(n):
                return n.pool, n.gateway_ip, n.address_mode, n.lan_iface, n.lan_network, n.public_ip
            moved = key(net) != key(self.net)
            if moved:                   # 旧アドレスのセッションは維持できない
                for row in self.db.execute("SELECT * FROM sessions").fetchall():
                    self._drop(row, "network_changed")
                self.reserved = {}
            self._store(values)
            renat = net.public_ip != self.net.public_ip
            self.net, self.net_error = net, None
            self.fw.net = net
            self.public_ip(net)
            network.write_l2tp(net, self.cfg)
            self._apply_firewall()
            if renat:
                self.fw.forget_flows()
            self._apply_proxy()
            self.event("network.updated", actor, remote, **{k: values[k] for k in sorted(values)})
        if moved:
            self.restart_l2tp()
        return {"disconnected": moved}

    # ---- Web プロキシ ------------------------------------------------------------
    def _apply_proxy(self):
        if self.web["mode"] == "off":
            self.proxy_service("stop")
            return
        proxy.ensure_ca(self.cfg)
        proxy.write(self.web, self.net, self.cfg)
        self.proxy_service("restart")

    def get_proxy(self, actor, remote):
        return self._load(proxy.DEFAULTS)

    def save_proxy(self, actor, remote, values, password):
        self._confirm(actor, password, remote)
        values = dict(values)
        if set(values) - set(proxy.DEFAULTS):
            raise UserError("不明な設定項目です")
        with self.lock:
            try:
                web = proxy.parse(self._load(proxy.DEFAULTS) | values)
            except ValueError as e:
                raise UserError(str(e)) from None
            self._store(values)
            self.web = self.fw.web = web
            self._apply_firewall()
            self._apply_proxy()
            self.event("proxy.updated", actor, remote, **{k: values[k] for k in sorted(values)})
            # 新しい説明に同意していない利用者は、接続し直して確認してもらう
            for row in self.db.execute("SELECT * FROM sessions").fetchall():
                if self._needs_consent(self._user(row["user"])):
                    self._drop(row, "proxy_changed")

    def web_log(self, actor, remote, user="", text="", device="", since=None, until=None, before=None, limit=200):
        """閲覧記録。誰が誰の記録を見たかも監査ログに残す。"""
        self.event("web.viewed", actor, remote, target=user or "(全員)", text=text, **({"device_name": device} if device else {}))
        return {"rows": self.weblog.search(user, text, device, since, until, before, limit),
                "top": self.weblog.top(user, device, since, until)}

    def traffic_log(self, actor, remote, user="", text="", device="", proto="", port=None, since=None, until=None,
                    before=None, limit=200):
        """VPN 接続後に通信した IP アドレスとプロトコル。見たことも監査ログに残す。"""
        self.event("traffic.viewed", actor, remote, target=user or "(全員)", text=text, **({"device_name": device} if device else {}))
        return {"on": self.net.log_connections,
                "rows": self.traffic.search(user, text, device, proto, port, since, until, before, limit)}

    def _apply_firewall(self):
        rows = self.db.execute("SELECT * FROM sessions").fetchall()
        self.fw.apply([(r["ifname"], r["ip"]) for r in rows if r["state"] == "authorized"],
                      [(r["ifname"], r["ip"]) for r in rows])

    # ---- IP アドレスによるアクセス制限 ----------------------------------------------
    def admin_allowed(self, remote):
        return access.contains(self.access.admin, remote)

    def get_access(self, actor, remote):
        with self.lock:
            return self._load(access.DEFAULTS) | {
                "admin_default": " ".join(map(str, self.cfg.admin_networks)), "remote": remote}

    def save_access(self, actor, remote, values, password):
        self._confirm(actor, password, remote)
        values = {k: str(v).strip() for k, v in dict(values).items()}
        if set(values) - set(access.DEFAULTS):
            raise UserError("不明な設定項目です")
        with self.lock:
            try:
                new = access.parse(self._load(access.DEFAULTS) | values, self.cfg.admin_networks)
            except ValueError as e:
                raise UserError(str(e)) from None
            if not access.contains(new.admin, remote):
                raise UserError(f"管理画面を開ける接続元に、あなたの今の接続元 {remote} を含めてください")
            self._store(values)
            self._apply_access(new)
            self.event("access.updated", actor, remote, **{k: values[k] for k in sorted(values)})

    def _apply_access(self, new):
        self.access = self.fw.access = new
        self._apply_firewall()
        for row in self.db.execute("SELECT * FROM sessions").fetchall():
            if not new.vpn_ok(row["remote"]):
                self._drop(row, "source_denied")
        self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if self.admin_allowed(s.remote)}

    def cli_access_reset(self):
        """管理画面から締め出されたときに、サーバーのコンソールから初期状態へ戻す。"""
        with self.lock:
            self._store(access.DEFAULTS)
            self._apply_access(access.parse(access.DEFAULTS, self.cfg.admin_networks))
            self.event("access.reset", "root")

    def get_settings(self, actor, remote):
        conf = self.settings()
        conf["smtp_password"] = bool(conf["smtp_password"])     # 値は画面に戻さない
        return conf

    def save_settings(self, actor, remote, values, password):
        self._confirm(actor, password, remote)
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
        if "site_name" in clean and not re.match(r"^[^\x00-\x1f'\"<>&$`\\\\{}@]{1,40}$", clean["site_name"]):
            raise UserError("VPN の名前は 40 文字以内で、記号 ' \" < > & $ ` { } @ を含めないでください")
        if clean.get("smtp_security", "tls") not in ("starttls", "tls"):
            raise UserError("SMTP の暗号化方式が不正です")
        if clean.get("syslog_proto", "tls") not in ("udp", "tcp", "tls"):
            raise UserError("syslog の方式が不正です")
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
            self._configure_syslog()
            self.event("settings.updated", actor, remote, keys=sorted(clean))

    def test_mail(self, actor, remote, to=""):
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
    def list_admins(self, actor, remote):
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT name,email,created FROM admins ORDER BY name")]

    def add_admin(self, actor, remote, name, email, new_password, password):
        self._confirm(actor, password, remote)
        name = str(name).strip().lower()
        with self.lock:
            if self.db.execute("SELECT 1 FROM admins WHERE name=?", (name,)).fetchone():
                raise UserError("同じ名前の管理者がすでに存在します")
            self._set_admin(name, str(email).strip(), str(new_password))
            self.event("admin.set", actor, remote, admin=name)

    def update_admin_email(self, actor, remote, name, email, password):
        self._confirm(actor, password, remote)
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

    def delete_admin(self, actor, remote, name, password):
        self._confirm(actor, password, remote)
        if name == actor:
            raise UserError("自分自身は削除できません。別の管理者で操作してください")
        with self.lock:
            if not self.db.execute("DELETE FROM admins WHERE name=?", (name,)).rowcount:
                raise UserError("管理者が見つかりません")
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != name}
            self.event("admin.deleted", actor, remote, admin=name)

    def change_admin_password(self, actor, remote, password, new_password):
        self._confirm(actor, password, remote)
        hashed = crypto.hash_password(valid_password(new_password, actor))
        with self.lock:
            self.db.execute("UPDATE admins SET pwhash=? WHERE name=?", (hashed, actor))
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != actor}
            self.event("admin.password_changed", actor, remote)

    # ---- 共通フレーズ (PSK) -----------------------------------------------------
    def _read_psk(self):
        try:
            with open(self.cfg.psk_file) as f:
                found = re.search(r'^\s*secret = "([^"]+)"', f.read(), re.M)
        except FileNotFoundError:
            return None
        return found and found[1]

    def show_psk(self, actor, remote, password):
        self._confirm(actor, password, remote)
        self.event("psk.viewed", actor, remote)
        return {"psk": self._read_psk()}

    def write_psk(self, psk):
        text = ("# vpngate が管理しています。手で編集しないでください\n"
                f'secrets {{\n  ike-vpngate {{\n    secret = "{psk}"\n  }}\n}}\n')
        tmp = self.cfg.psk_file + ".tmp"
        if os.path.exists(tmp):
            os.unlink(tmp)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(text)
        os.replace(tmp, self.cfg.psk_file)

    def rotate_psk(self, actor, remote, password, psk="", legacy=False):
        self._confirm(actor, password, remote)
        psk = psk or crypto.generate_secret(32)
        if legacy:          # 既存の機器と同じフレーズ。設定ファイルの書式を壊す文字だけは使えない
            if not re.match(r'^(?!0[xs])[!#-\[\]-z|~]{6,128}$', psk):
                raise UserError('引き継ぐ共通フレーズは半角 6〜128 文字で、空白と " \\ { } を含まず、0x と 0s で始まらないものにしてください')
        elif not re.match(r"^[A-Za-z0-9._+=@%-]{20,64}$", psk) or len(set(psk)) < 8:
            raise UserError("共通フレーズは 20〜64 文字の英数字と . _ + = @ % - で、単純すぎないものにしてください")
        self.write_psk(psk)
        done = subprocess.run(["swanctl", "--load-creds", "--clear", "--noprompt"],
                              capture_output=True, text=True, timeout=15)
        self.event("psk.rotated", actor, remote, loaded=done.returncode == 0, **({"legacy": True} if legacy else {}))
        if done.returncode:
            raise UserError("保存しましたが strongSwan への反映に失敗しました。strongswan を再起動してください")
        return {"psk": psk}

    def client_info(self, actor, remote):
        return {"site": self.settings()["site_name"], "ca": proxy.ca_certificate(self.cfg) if self.web["mode"] == "inspect" else "",
                "server": self.net.server_address, "portal": self.portal_url,
                "gateway": str(self.net.gateway_ip),
                "pac": wpad.url(self.net) if self.web["mode"] != "off" else ""}

    # ---- root の CLI 専用 --------------------------------------------------------
    def cli_admin_set(self, name, email, password):
        self._set_admin(name.lower(), email, password)
        self.event("admin.set", "root", "", admin=name.lower())

    def _set_admin(self, name, email, password):
        if not USERNAME.match(name):
            raise UserError("管理者名の形式が正しくありません")
        if not EMAIL.match(email):
            raise UserError("メールアドレスの形式が正しくありません")
        hashed = crypto.hash_password(valid_password(password, name))
        with self.lock:
            self.db.execute("INSERT INTO admins VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                            "email=excluded.email, pwhash=excluded.pwhash",
                            (name, email, hashed, self.clock()))
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != name}

    def cli_admin_delete(self, name):
        with self.lock:
            if not self.db.execute("DELETE FROM admins WHERE name=?", (name,)).rowcount:
                raise UserError("管理者が見つかりません")
            self.admin_sessions = {k: s for k, s in self.admin_sessions.items() if s.name != name}
            self.event("admin.deleted", "root", "", admin=name)

    def cli_admin_code(self, name):
        """メールが使えないときにサーバーのコンソールから発行する非常用コード。"""
        with self.lock:
            if not self.db.execute("SELECT 1 FROM admins WHERE name=?", (name,)).fetchone():
                raise UserError("管理者が見つかりません")
            code = crypto.new_code()
            self._bypass = (name, Challenge(crypto.CodeHash(code), self.clock() + 600))
            self.event("admin.bypass_issued", "root", "", admin=name)
        return {"code": crypto.format_code(code)}
