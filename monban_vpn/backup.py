"""設定、利用者、鍵、ログのバックアップと復元。

鍵を含むので、必ずパスフレーズで暗号化する。通信記録と Web 記録は大きくなるため含めない。
"""
from __future__ import annotations

import grp
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Callable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__, config, db, distro
from .config import Config
from .errors import UserError

MAGIC = b"VPNGATE-BACKUP-1\n"
MIN_PASSPHRASE = 12
DATABASE = "monban_vpn.db"
MAX_MEMBER = 256 * 1024 * 1024      # バックアップ 1 ファイルの上限
MAX_TOTAL = 512 * 1024 * 1024       # 合計の上限
OLD_DATABASES = ("secure_gate.db", "vpngate_secure.db", "vpngate.db")      # 0.5.0、0.4.0、0.3.1 までのバックアップの中での名前
SERVICES = ["monban_vpn_l2tp", "monban_vpn_portal", "monban_vpn_admin", "monban_vpn_core"]


def _files(cfg: Config) -> dict[str, tuple[str, int, str | None]]:
    """バックアップ内の名前 -> (場所, 権限, グループ)。復元で書くのは、ここにある場所だけ。"""
    return {
        "master.key": (f"{cfg.etc_dir}/master.key", 0o600, None),
        "config.toml": (f"{cfg.etc_dir}/config.toml", 0o644, None),
        "radius/secret": (f"{cfg.etc_dir}/radius/secret", 0o600, None),
        "radius/servers": (f"{cfg.etc_dir}/radius/servers", 0o600, None),
        "tls/admin.crt": (f"{cfg.etc_dir}/tls/admin.crt", 0o644, None),
        "tls/admin.key": (f"{cfg.etc_dir}/tls/admin.key", 0o640, "monban_vpn_admin"),
        "proxy/ca.pem": (f"{cfg.etc_dir}/proxy/ca.pem", 0o640, distro.PROXY_USER),
        "psk.conf": (cfg.psk_file, 0o600, None),
    }


def _key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=1 << 16, r=8, p=1, maxmem=128 << 20, dklen=32)


def check_passphrase(passphrase: str) -> None:
    if len(str(passphrase)) < MIN_PASSPHRASE or len(set(str(passphrase))) < 6:
        raise UserError(f"バックアップのパスフレーズは {MIN_PASSPHRASE} 文字以上で、同じ文字の繰り返しでないものにしてください")


def snapshot(source: sqlite3.Connection, folder: str) -> bytes:
    """動いている DB から、途中の書き込みを含まない写しを作る。"""
    path = os.path.join(folder, DATABASE)
    copy = sqlite3.connect(path)
    try:
        source.backup(copy)
        copy.execute("PRAGMA journal_mode=DELETE")
    finally:
        copy.close()
    with open(path, "rb") as f:
        return f.read()


def create(cfg: Config, database: bytes, passphrase: str, now: float | None = None) -> bytes:
    """暗号化したバックアップの中身を返す。database は snapshot() の結果。"""
    check_passphrase(passphrase)
    now = now or time.time()
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        def add(name: str, body: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(body), 0o600, int(now)
            tar.addfile(info, io.BytesIO(body))
        add("manifest.json", json.dumps({"version": __version__, "created": now}).encode())
        add(DATABASE, database)
        for name, (path, _, _) in _files(cfg).items():
            try:
                with open(path, "rb") as f:
                    add(name, f.read())
            except FileNotFoundError:       # プロキシの CA など、使っていなければない
                pass
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_key(passphrase, salt)).encrypt(nonce, data.getvalue(), MAGIC)


def read(blob: bytes, passphrase: str, cfg: Config) -> dict[str, bytes]:
    """復号して検査し、{名前: 中身} を返す。知らない名前は捨てる。"""
    if not blob.startswith(MAGIC):
        raise UserError("MonbanVPN のバックアップではありません")
    body = blob[len(MAGIC):]
    try:
        plain = AESGCM(_key(passphrase, body[:16])).decrypt(body[16:28], body[28:], MAGIC)
    except (InvalidTag, ValueError):
        raise UserError("パスフレーズが違うか、ファイルが壊れています") from None
    names = {"manifest.json", DATABASE, *OLD_DATABASES, *_files(cfg)}
    out, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
        for m in tar:
            if not (m.isreg() and m.name in names):
                continue
            total += m.size                     # 展開するとメモリーを使い切るファイルを、先に断る
            if m.size > MAX_MEMBER or total > MAX_TOTAL:
                raise UserError("バックアップの中身が大きすぎます")
            if (f := tar.extractfile(m)) is not None:
                out[m.name] = f.read()
    for old in OLD_DATABASES:
        if old in out:
            out.setdefault(DATABASE, out.pop(old))
    if not {"manifest.json", DATABASE, "master.key", "psk.conf"} <= out.keys():
        raise UserError("バックアップに必要なファイルが入っていません")
    _check_secrets(out)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, DATABASE)
        with open(path, "wb") as f:
            f.write(out[DATABASE])
        con = sqlite3.connect(path)
        try:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise UserError("バックアップの中のデータベースが壊れています")
            if con.execute("PRAGMA user_version").fetchone()[0] > db.VERSION:
                raise UserError("このバックアップは、今より新しい版で作られています。先に MonbanVPN を更新してください")
        except sqlite3.DatabaseError:
            raise UserError("バックアップの中のデータベースが壊れています") from None
        finally:
            con.close()
    return out


def _check_secrets(out: dict[str, bytes]) -> None:
    """root の設定として読まれるものは、値だけを取り出して作り直す。細工したファイルから設定や命令を入れさせない。"""
    psk = config.find_psk(out["psk.conf"].decode("utf-8", "replace"))
    if not psk or not re.fullmatch(r"(?!0[xs])[!#-\[\]-z|~]{6,128}", psk) or len(out["master.key"]) != 32:
        raise UserError("バックアップの中の鍵か共通フレーズが不正です")
    out["psk.conf"] = config.psk_text(psk).encode()
    secret = out.pop("radius/secret", b"").strip()
    out.pop("radius/servers", None)
    if re.fullmatch(rb"[A-Za-z0-9]{32,128}", secret):       # なければ、このサーバーのものを使い続ける
        out["radius/secret"], out["radius/servers"] = secret, b"127.0.0.1 " + secret + b"\n"


def _stage(path: str, body: bytes, mode: int, group: str | None = None) -> tuple[str, str]:
    """横に書いておき、名前の付け替えだけで反映できるようにする。"""
    temp = path + ".restore"
    if os.path.lexists(temp):
        os.unlink(temp)
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(body)
    if group:
        try:
            grp.getgrnam(group)
            shutil.chown(temp, group=group)
        except KeyError:
            mode &= 0o600
    os.chmod(temp, mode)
    return temp, path


def systemctl(*args: str) -> None:
    subprocess.run(["systemctl", *args], check=True, timeout=120)


def restore(cfg: Config, parts: Mapping[str, bytes], service: Callable[..., None] = systemctl,
            now: float | None = None) -> tuple[str, list[str]]:
    """サービスを止め、今の状態を別の場所に残してから書き戻す。戻り値は、残した場所と知らせること。"""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    keep = os.path.join(cfg.state_dir, f"before-restore-{stamp}")
    notes, ready, files = [], [], _files(cfg)
    service("stop", *SERVICES)
    try:
        os.makedirs(keep, mode=0o700)
        for name, (path, _, _) in files.items():
            if os.path.exists(path):
                # copy2 は SELinux のラベルまで写すので使わない (置き場所に合ったラベルを付ける)
                shutil.copyfile(path, f"{keep}/{name.replace('/', '-')}")
                os.chmod(f"{keep}/{name.replace('/', '-')}", 0o600)
        for name, (path, mode, group) in files.items():
            if name not in parts:
                continue
            if name == "config.toml":       # インターフェース名などはサーバーごとに違うので、上書きしない
                with open(path, "rb") as f:
                    if f.read() != parts[name]:
                        os.replace(*_stage(path + ".backup", parts[name], mode))
                        notes.append(f"config.toml は今のものを使います。バックアップのものは {path}.backup に置きました")
                continue
            ready.append(_stage(path, parts[name], mode, group))
        ready.append(_stage(f"{cfg.state_dir}/{DATABASE}", parts[DATABASE], 0o600))
        # ここまでで失敗したら (ディスク不足など)、元のまま動き続ける
        for name in (DATABASE, DATABASE + "-wal", DATABASE + "-shm"):
            if os.path.exists(f"{cfg.state_dir}/{name}"):
                os.replace(f"{cfg.state_dir}/{name}", f"{keep}/{name}")
        for temp, path in ready:
            os.replace(temp, path)
    finally:
        service("restart", "strongswan", "monban_vpn_core")
        service("restart", "monban_vpn_l2tp", "monban_vpn_portal", "monban_vpn_admin")
    return keep, notes
