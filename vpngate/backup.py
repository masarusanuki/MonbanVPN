"""設定、利用者、鍵、ログのバックアップと復元。

鍵を含むので、必ずパスフレーズで暗号化する。通信記録と Web 記録は大きくなるため含めない。
"""
import grp
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__, db, distro
from .errors import UserError

MAGIC = b"VPNGATE-BACKUP-1\n"
MIN_PASSPHRASE = 12
DATABASE = "vpngate.db"
SERVICES = ["vpngate-l2tp", "vpngate-portal", "vpngate-admin", "vpngate-core"]


def _files(cfg):
    """バックアップ内の名前 -> (場所, 権限, グループ)。復元で書くのは、ここにある場所だけ。"""
    return {
        "master.key": (f"{cfg.etc_dir}/master.key", 0o600, None),
        "config.toml": (f"{cfg.etc_dir}/config.toml", 0o644, None),
        "radius/secret": (f"{cfg.etc_dir}/radius/secret", 0o600, None),
        "radius/servers": (f"{cfg.etc_dir}/radius/servers", 0o600, None),
        "tls/admin.crt": (f"{cfg.etc_dir}/tls/admin.crt", 0o644, None),
        "tls/admin.key": (f"{cfg.etc_dir}/tls/admin.key", 0o640, "vpngate-admin"),
        "proxy/ca.pem": (f"{cfg.etc_dir}/proxy/ca.pem", 0o640, distro.SQUID_USER),
        "psk.conf": (cfg.psk_file, 0o600, None),
    }


def _key(passphrase, salt):
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=1 << 16, r=8, p=1, maxmem=128 << 20, dklen=32)


def check_passphrase(passphrase):
    if len(str(passphrase)) < MIN_PASSPHRASE:
        raise UserError(f"バックアップのパスフレーズは {MIN_PASSPHRASE} 文字以上にしてください")


def snapshot(source, folder):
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


def create(cfg, database, passphrase, now=None):
    """暗号化したバックアップの中身を返す。database は snapshot() の結果。"""
    check_passphrase(passphrase)
    now = now or time.time()
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        def add(name, body):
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


def read(blob, passphrase, cfg):
    """復号して検査し、{名前: 中身} を返す。知らない名前は捨てる。"""
    if not blob.startswith(MAGIC):
        raise UserError("vpngate のバックアップではありません")
    body = blob[len(MAGIC):]
    try:
        plain = AESGCM(_key(passphrase, body[:16])).decrypt(body[16:28], body[28:], MAGIC)
    except (InvalidTag, ValueError):
        raise UserError("パスフレーズが違うか、ファイルが壊れています") from None
    names = {"manifest.json", DATABASE, *_files(cfg)}
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
        out = {m.name: tar.extractfile(m).read() for m in tar if m.isreg() and m.name in names}
    if not {"manifest.json", DATABASE, "master.key", "psk.conf"} <= out.keys():
        raise UserError("バックアップに必要なファイルが入っていません")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, DATABASE)
        with open(path, "wb") as f:
            f.write(out[DATABASE])
        con = sqlite3.connect(path)
        try:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise UserError("バックアップの中のデータベースが壊れています")
            if con.execute("PRAGMA user_version").fetchone()[0] > db.VERSION:
                raise UserError("このバックアップは、今より新しい版で作られています。先に vpngate_secure を更新してください")
        except sqlite3.DatabaseError:
            raise UserError("バックアップの中のデータベースが壊れています") from None
        finally:
            con.close()
    return out


def _write(path, body, mode, group=None):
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
    os.replace(temp, path)


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=120)


def restore(cfg, parts, service=systemctl, now=None):
    """サービスを止め、今の状態を別の場所に残してから書き戻す。戻り値は、残した場所と知らせること。"""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    keep = os.path.join(cfg.state_dir, f"before-restore-{stamp}")
    notes, files = [], _files(cfg)
    service("stop", *SERVICES)
    try:
        os.makedirs(keep, mode=0o700)
        for name in (DATABASE, DATABASE + "-wal", DATABASE + "-shm"):
            if os.path.exists(f"{cfg.state_dir}/{name}"):
                os.replace(f"{cfg.state_dir}/{name}", f"{keep}/{name}")
        for name, (path, _, _) in files.items():
            if os.path.exists(path):
                shutil.copy2(path, f"{keep}/{name.replace('/', '-')}")
                os.chmod(f"{keep}/{name.replace('/', '-')}", 0o600)
        for name, (path, mode, group) in files.items():
            if name not in parts:
                continue
            if name == "config.toml":       # インターフェース名などはサーバーごとに違うので、上書きしない
                with open(path, "rb") as f:
                    if f.read() != parts[name]:
                        _write(path + ".backup", parts[name], mode)
                        notes.append(f"config.toml は今のものを使います。バックアップのものは {path}.backup に置きました")
                continue
            _write(path, parts[name], mode, group)
        _write(f"{cfg.state_dir}/{DATABASE}", parts[DATABASE], 0o600)
    finally:
        service("restart", "strongswan", "vpngate-core")
        service("restart", "vpngate-l2tp", "vpngate-portal", "vpngate-admin")
    return keep, notes
