"""systemd と strongSwan への依頼。core からは直接つなげないので、決まった操作だけを行う monban_vpn_ops に頼む。"""
from __future__ import annotations

import socket

SOCKET = "/run/monban_vpn_ops.sock"
NAMES = ("l2tp-restart", "proxy-start", "proxy-stop", "proxy-restart", "psk-load", "sas")


def request(name: str, path: str = SOCKET) -> str:
    """操作を頼み、出力を返す。できなければ OSError。"""
    if name not in NAMES:
        raise ValueError(f"不明な操作です: {name}")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(30)
        s.connect(path)
        s.sendall(name.encode() + b"\n")
        with s.makefile("rb") as f:
            out = f.read().decode("utf-8", "replace")
    body, _, result = out.rstrip("\n").rpartition("\n")
    if result != "ok":
        raise OSError(f"{name} を行えませんでした")
    return body
