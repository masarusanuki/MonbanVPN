"""強制 Web プロキシ (Squid) の設定生成と、閲覧記録の受信・検索。

モード: off = 使わない / log = 接続先を記録 (HTTPS は復号しない) / inspect = HTTPS も復号して URL まで記録
本文・フォームの入力値・Cookie・URL の ? 以降は、どのモードでも記録しない。
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import logging
import os
import re
import socketserver
import sqlite3
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import distro, traffic
from .network import parse_nets
from .config import Config
from .network import Network

log = logging.getLogger("monban_vpn.proxy")
HTTP_PORT, HTTPS_PORT, LOG_PORT, FORWARD_PORT, EXPLICIT_PORT = 575, 576, 574, 577, 578
MODES = ("off", "log", "inspect")
DEFAULTS: dict[str, Any] = {
    "proxy_mode": "off",
    "proxy_no_decrypt": ".go.jp .mufg.jp .smbc.co.jp .mizuhobank.co.jp .jp-bank.japanpost.jp .resonabank.co.jp "
                        ".rakuten-bank.co.jp .apple.com .icloud.com .windowsupdate.com .update.microsoft.com",
    "proxy_block": "", "proxy_bypass": "", "proxy_retention_days": 90,
    "proxy_notice": "この VPN を通る Web 通信は、セキュリティ確保のため管理者が記録・確認します。",
}
FORMAT = ('{"ts":%ts.%03tu,"ip":"%>a","method":"%"rm","url":"%"ru","sni":"%"ssl::>sni","status":%>Hs,'
          '"bytes":%<st,"up":%>st,"ms":%tr,"type":"%"mt","action":"%Ss","bump":"%ssl::bump_mode",'
          '"dst":"%<a","dport":"%<p","lport":"%>lp"}')


def domains(text: object) -> list[str]:
    out = []
    for d in re.split(r"[\s,]+", str(text).strip().lower()):
        if d:
            if len(d) > 253 or not re.match(r"^\.?([a-z0-9_-]+\.)+[a-z0-9-]+\Z", d):
                raise ValueError(f"ドメイン {d[:60]} の形式が正しくありません")
            out.append(d)
    if len(out) > 5000:
        raise ValueError("ドメインが多すぎます")
    # Squid は .example.jp と www.example.jp の重複をエラーにするので、広い方だけを残す
    wide = {d for d in out if d.startswith(".")}

    def covered(d: str) -> bool:
        labels = d.lstrip(".").split(".")
        return any("." + ".".join(labels[i:]) in wide - {d} for i in range(len(labels)))
    return sorted({d for d in out if not covered(d)})


def parse(raw: dict[str, Any]) -> dict[str, Any]:
    conf = DEFAULTS | raw
    if conf["proxy_mode"] not in MODES:
        raise ValueError("プロキシのモードが不正です")
    try:
        days = int(conf["proxy_retention_days"])
    except (TypeError, ValueError):
        days = 0
    if not 1 <= days <= 3650:
        raise ValueError("閲覧記録の保存期間は 1〜3650 日で指定してください")
    notice = str(conf["proxy_notice"]).strip()
    if conf["proxy_mode"] != "off" and not 10 <= len(notice) <= 2000:
        raise ValueError("利用者への説明文は 10〜2000 文字で入力してください")
    return {"mode": conf["proxy_mode"], "no_decrypt": domains(conf["proxy_no_decrypt"]),
            "block": domains(conf["proxy_block"]), "bypass": parse_nets(conf["proxy_bypass"], "プロキシを通さない宛先"),
            "days": days, "notice": notice}


def squid_conf(p: Mapping[str, Any], net: Network, cfg: Config) -> str:
    d = os.path.join(cfg.run_dir, "proxy")
    ca = os.path.join(cfg.etc_dir, "proxy", "ca.pem")
    tls = f"generate-host-certificates=on dynamic_cert_mem_cache_size=16MB tls-cert={ca}"
    denied = f"acl denied dst {' '.join(map(str, net.denied_networks))}\nhttp_access deny denied\n" \
        if net.denied_networks else ""
    block = (f'acl blocked dstdomain "{d}/block"\nacl blocked_sni ssl::server_name "{d}/block"\n'
             "http_access deny blocked\nssl_bump terminate step2 blocked_sni\n") if p["block"] else ""
    # 端末と同じ DNS で引き、社内の名前も同じ宛先になるようにする
    dns = f"dns_nameservers {' '.join(map(str, net.dns))}\n" if net.dns else ""
    if p["mode"] == "inspect":
        bump = (f'acl private ssl::server_name "{d}/no_decrypt"\nssl_bump splice step2 private\n'
                if p["no_decrypt"] else "") + "ssl_bump bump step2\n"
    else:
        bump = "ssl_bump splice step2\n"
    return f"""# monban_vpn が生成しています。手で編集しないでください
http_port 0.0.0.0:{HTTP_PORT} intercept
https_port 0.0.0.0:{HTTPS_PORT} intercept ssl-bump {tls}
http_port 127.0.0.1:{FORWARD_PORT}
# 自動設定 (PAC) を使う端末用
http_port 0.0.0.0:{EXPLICIT_PORT} ssl-bump {tls}
sslcrtd_program {distro.SQUID_LIB}/security_file_certgen -s /run/monban_vpn_proxy/ssl_db -M 16MB
sslcrtd_children 8 startup=1 idle=1
tls_outgoing_options min-version=1.2
visible_hostname monban_vpn
pid_filename /run/monban_vpn_proxy/squid.pid
coredump_dir none
# 速度のため、キャッシュもディスク書き込みもしない
{dns}cache deny all
cache_mem 16 MB
cache_log stdio:/dev/stderr
logfile_rotate 0
pipeline_prefetch 2
client_persistent_connections on
server_persistent_connections on
workers 1
forwarded_for delete
request_header_access X-Forwarded-For deny all
strip_query_terms on
httpd_suppress_version_string on
shutdown_lifetime 2 seconds
{distro.SQUID_CONF}logformat monban_vpn {FORMAT}
access_log tcp://127.0.0.1:{LOG_PORT} logformat=monban_vpn on-error=drop
acl vpn src {net.client_network()}
acl server src {" ".join(sorted({str(i) for i in (net.gateway_ip, net.lan_ip) if i}))}
# 他の利用者が開いている URL を見られないよう、管理用の照会は最初に断る
http_access deny manager
http_access deny server
acl local dst 127.0.0.0/8 169.254.0.0/16
acl step1 at_step SslBump1
acl step2 at_step SslBump2
http_access deny local
acl explicit localport {EXPLICIT_PORT}
acl http_only port 80
acl https_only port 443
http_access deny explicit CONNECT !https_only
http_access deny explicit !CONNECT !http_only !https_only
{denied}ssl_bump peek step1
{block}{bump}http_access allow vpn
http_access deny all
"""


def ensure_ca(cfg: Config) -> None:
    """HTTPS 復号用の CA。サーバーごとに作り、秘密鍵は Squid だけが読める。"""
    path = os.path.join(cfg.etc_dir, "proxy", "ca.pem")
    import shutil
    if os.path.exists(path):
        shutil.chown(path, group=distro.PROXY_USER)     # 0.3.0 までは squid (proxy) グループだった
        return
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VPN Web Inspection CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    data = pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())
    with os.fdopen(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
    shutil.chown(path + ".tmp", group=distro.PROXY_USER)
    os.chmod(path + ".tmp", 0o640)
    os.replace(path + ".tmp", path)


def ca_certificate(cfg: Config) -> str:
    """配布用に証明書だけを返す (秘密鍵は決して含めない)。"""
    with open(os.path.join(cfg.etc_dir, "proxy", "ca.pem"), "rb") as f:
        return x509.load_pem_x509_certificate(f.read()).public_bytes(serialization.Encoding.PEM).decode()


def write(p: Mapping[str, Any], net: Network, cfg: Config) -> None:
    d = os.path.join(cfg.run_dir, "proxy")
    os.makedirs(d, mode=0o755, exist_ok=True)
    os.chmod(d, 0o755)
    files = {"squid.conf": squid_conf(p, net, cfg), "block": "\n".join(p["block"]) + "\n",
             "no_decrypt": "\n".join(p["no_decrypt"]) + "\n"}
    for name, text in files.items():
        with open(os.path.join(d, name + ".tmp"), "w") as f:
            os.fchmod(f.fileno(), 0o644)
            f.write(text)
        os.replace(os.path.join(d, name + ".tmp"), os.path.join(d, name))


def service(action: str) -> None:
    subprocess.run(["systemctl", "--no-block", action, "monban_vpn_proxy.service"], check=True,
                   capture_output=True, timeout=15)


class WebLog:
    """閲覧記録。件数が多いので監査ログとは別の DB に、数秒ごとにまとめて書く。"""

    def __init__(self, path: str, who: Callable[[str], tuple[str, str]], clock: Callable[[], float] = time.time,
                 on_flow: Callable[..., object] = lambda *a: None) -> None:
        if path != ":memory:":
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS web(id INTEGER PRIMARY KEY, ts REAL, user TEXT, ip TEXT, method TEXT,
              host TEXT, url TEXT, status INTEGER, bytes INTEGER, up INTEGER, ms INTEGER, type TEXT,
              action TEXT, decrypted INTEGER, device TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS web_ts ON web(ts);
            CREATE INDEX IF NOT EXISTS web_user ON web(user, ts);""")
        traffic.add_device(self.db, "web")
        self.lock, self.who, self.clock = threading.Lock(), who, clock
        self.buffer: list[tuple[Any, ...]] = []
        self.on_flow, self.path, self.lost = on_flow, path, 0
        # 大きな検索や CSV 出力の間も記録を止めないよう、読み取りは別の接続で行う
        self.reader, self.read_lock = self.db, self.lock
        if path != ":memory:":
            self.reader, self.read_lock = sqlite3.connect(path, check_same_thread=False, isolation_level=None), threading.Lock()
            self.reader.row_factory = sqlite3.Row
            self.reader.execute("PRAGMA query_only=ON")

    def add(self, line: str) -> None:
        try:
            r = json.loads(line)
            ip = str(ipaddress.IPv4Address(r["ip"]))
            if r.get("lport") == str(EXPLICIT_PORT) and r["dst"] != "-":    # 宛先が nftables からは見えない
                self.on_flow(float(r["ts"]) - int(r["ms"]) / 1000, ip, str(ipaddress.IPv4Address(r["dst"])), "TCP",
                             int(r["dport"]))
            url = str(r["url"]).split("?")[0][:2000]
            sni = "" if r["sni"] in ("-", "") else str(r["sni"])[:255]
            m = re.match(r"^(?:[a-z]+://)?(\[[^\]]+\]|[^:/]+)", url)
            host = sni or (m[1] if m else "")
            if r["method"] == "CONNECT":
                if r["bump"] in ("bump", "peek", "stare") and not r["bytes"]:
                    return          # 復号する場合、この後の実リクエストが別に届く
                url = f"https://{host}"
            row = (float(r["ts"]), *self.who(ip), ip, str(r["method"])[:16], host[:255], url, int(r["status"]),
                   int(r["bytes"]), int(r["up"]), int(r["ms"]), str(r["type"])[:100], str(r["action"])[:60],
                   int(r["method"] != "CONNECT" and url.startswith("https:")))
        except (ValueError, KeyError, TypeError):
            # 壊れた行も捨てない。細工した通信で記録から消えることを防ぐ
            m = re.search(r'"ip":"([0-9.]{7,15})"', line)
            ip = m[1] if m else ""
            row = (self.clock(), *self.who(ip), ip, "?", "(解釈できない記録)", line[:1000], 0, 0, 0, 0, "", "", 0)
        with self.lock:
            # DB に書けない文字 (単独のサロゲート) で、まとめて書く分を全て失わないようにする
            self.buffer.append(tuple(v.encode("utf-8", "replace").decode() if isinstance(v, str) else v for v in row))

    def flush(self) -> None:
        with self.lock:
            rows, self.buffer = self.buffer, []
            if rows and not traffic.has_room(self.path):
                self.lost += len(rows)
            elif rows:
                self.db.execute("BEGIN")
                try:
                    self.db.executemany("INSERT INTO web(ts,user,device,ip,method,host,url,status,bytes,up,ms,type,action,"
                                        "decrypted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
                    self.db.execute("COMMIT")
                except sqlite3.Error as e:
                    traffic.log.error("記録を書けません: %s", e)
                    self.lost += len(rows)
                    if self.db.in_transaction:
                        self.db.execute("ROLLBACK")

    def rename(self, user: str, ip: str, since: float, device: str) -> None:
        self.flush()
        with self.lock:
            self.db.execute("UPDATE web SET device=? WHERE user=? AND ts>=? AND ip=?", (device, user, since, ip))

    def prune(self, days: int) -> None:
        with self.lock:
            self.db.execute("DELETE FROM web WHERE ts<?", (self.clock() - days * 86400,))

    def search(self, user: str = "", text: str = "", device: str = "", since: float | None = None,
               until: float | None = None, before: int | None = None, limit: int = 200) -> list[dict[str, Any]]:
        self.flush()
        with self.read_lock:
            return [dict(r) for r in self.reader.execute(
                "SELECT * FROM web WHERE id<? AND ts>=? AND ts<? AND (?='' OR user=?) AND "
                "(?='' OR instr(url,?) OR ip=?) AND (?='' OR device=?) ORDER BY id DESC LIMIT ?",
                (int(before) if before else 1 << 62, float(since or 0), float(until or 1e12), user, user,
                 text, text, text, device, device, max(1, min(int(limit), 20000))))]

    def top(self, user: str = "", device: str = "", since: float | None = None,
            until: float | None = None) -> list[dict[str, Any]]:
        self.flush()
        with self.read_lock:
            return [dict(r) for r in self.reader.execute(
                "SELECT host, count(*) n, sum(bytes) bytes, max(ts) last FROM web WHERE ts>=? AND ts<? AND "
                "(?='' OR user=?) AND (?='' OR device=?) GROUP BY host ORDER BY n DESC LIMIT 20",
                (float(since or 0), float(until or 1e12), user, user, device, device))]

    def server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                for line in self.rfile:
                    outer.add(line.decode("utf-8", "replace"))

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        return Server(("127.0.0.1", LOG_PORT), Handler)
