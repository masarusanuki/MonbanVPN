"""暗号まわり: MS-CHAPv2 (RFC 2759)、保存データの暗号化、管理者パスワード、ワンタイムコード。"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import struct

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # 古い cryptography
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

# 見間違えやすい 0/O, 1/I/L を除いた 31 文字
CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
CODE_LENGTH = 8


def md4(data: bytes) -> bytes:
    """RFC 1320。OpenSSL 3 では MD4 が無効なので MS-CHAPv2 専用に実装する。"""
    mask = 0xFFFFFFFF

    def rol(x: int, n: int) -> int:
        x &= mask
        return ((x << n) | (x >> (32 - n))) & mask

    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    rounds = (
        (lambda x, y, z: (x & y) | (~x & z), 0, range(16), (3, 7, 11, 19)),
        (lambda x, y, z: (x & y) | (x & z) | (y & z), 0x5A827999,
         (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13)),
        (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1,
         (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15)),
    )
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        aa, bb, cc, dd = a, b, c, d
        for func, const, order, shifts in rounds:
            for i, k in enumerate(order):
                a = rol(a + (func(b, c, d) & mask) + x[k] + const, shifts[i % 4])
                a, b, c, d = d, a, b, c
        a, b, c, d = (a + aa) & mask, (b + bb) & mask, (c + cc) & mask, (d + dd) & mask
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def _des(key7: bytes, block: bytes) -> bytes:
    bits = int.from_bytes(key7, "big")
    key = bytes(((bits >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))
    enc = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def mschapv2_challenge(peer_challenge: bytes, auth_challenge: bytes, username: str) -> bytes:
    return hashlib.sha1(peer_challenge + auth_challenge + username.encode()).digest()[:8]


def mschapv2_nt_response(nthash: bytes, peer_challenge: bytes, auth_challenge: bytes, username: str) -> bytes:
    challenge = mschapv2_challenge(peer_challenge, auth_challenge, username)
    key = nthash + b"\x00" * 5
    return b"".join(_des(key[i:i + 7], challenge) for i in (0, 7, 14))


def mschapv2_authenticator(nthash: bytes, nt_response: bytes, peer_challenge: bytes, auth_challenge: bytes,
                           username: str) -> str:
    digest = hashlib.sha1(md4(nthash) + nt_response
                          + b"Magic server to client signing constant").digest()
    challenge = mschapv2_challenge(peer_challenge, auth_challenge, username)
    digest = hashlib.sha1(digest + challenge
                          + b"Pad to make it do more than one iteration").digest()
    return "S=" + digest.hex().upper()


class Vault:
    """NT ハッシュや SMTP パスワードを DB に置く前に AES-256-GCM で暗号化する。"""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("master key は 32 バイトである必要があります")
        self.key = key
        self._aead = AESGCM(key)

    @classmethod
    def from_file(cls, path: str) -> Vault:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(32))
        # リンクをたどらない。他人のファイルに差し替えられていたら使わない
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            raise PermissionError(f"{path} を読めません ({e.strerror})。リンクではなく、本体のファイルを置いてください") from None
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_mode & 0o077 or st.st_uid != os.geteuid():
                raise PermissionError(f"{path} の権限か持ち主が正しくありません (自分のものにして 0600 にしてください)")
            return cls(f.read())

    def seal(self, data: bytes, context: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, data, context.encode())

    def open(self, blob: bytes, context: str) -> bytes:
        try:
            return self._aead.decrypt(blob[:12], blob[12:], context.encode())
        except InvalidTag:
            raise ValueError("保存データを復号できません (master.key の不一致または改ざん)") from None


_hasher = PasswordHasher()  # argon2id
_DUMMY = _hasher.hash(secrets.token_hex(16))
_hashing = threading.BoundedSemaphore(4)    # 1 回に 64 MB を使う。同時に何十も走らせてメモリーを使い切らせない


def hash_password(password: str) -> str:
    with _hashing:
        return _hasher.hash(password)


def check_password(stored: str | None, password: str) -> bool:
    """stored が None でも同じ時間をかけ、アカウントの有無を漏らさない。"""
    try:
        with _hashing:
            ok = _hasher.verify(stored or _DUMMY, password)
    except (VerificationError, InvalidHash):
        return False
    return ok and stored is not None


def new_code() -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


def format_code(code: str) -> str:
    return code[:4] + "-" + code[4:]


def normalize_code(text: object) -> str:
    return "".join(ch for ch in str(text).upper() if ch.isalnum())[:32]


class CodeHash:
    """コードの平文を保持しないための、使い捨て鍵つきハッシュ。"""

    def __init__(self, code: str) -> None:
        self._key = os.urandom(32)
        self._mac = self._digest(code)

    def _digest(self, code: str) -> bytes:
        return hmac.digest(self._key, code.encode(), "sha256")

    def matches(self, text: object) -> bool:
        return hmac.compare_digest(self._mac, self._digest(normalize_code(text)))


def generate_secret(length: int = 20) -> str:
    alphabet = "23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
    return "".join(secrets.choice(alphabet) for _ in range(length))
