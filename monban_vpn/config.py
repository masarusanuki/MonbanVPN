"""/etc/monban_vpn/config.toml。

ここに置くのは管理画面から変えると自分を締め出しかねない項目だけ。
アドレス割り当てなどの設定は管理画面 (network.py) で扱う。
"""
from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass

from . import distro

DEFAULT_PATH = os.environ.get("MONBAN_VPN_CONFIG", "/etc/monban_vpn/config.toml")

# 内部ポート (ほかに proxy.py の 574〜578 と radius.py の 572、573)。1024 未満は、サーバーの一般ユーザーが先に
# 使って偽の認証ページなどを出すことができない。600 以上は NFS などが自動で使うので避ける。
# 外からは nftables で遮断し、VPN 内の 80/443/53 から転送する
PORTAL_HTTP, CAPTIVE_DNS = 570, 571


@dataclass(frozen=True)
class Config:
    wan_iface: str
    admin_port: int
    admin_networks: tuple[ipaddress.IPv4Network, ...]
    route_others: bool = False  # VPN と関係のない、WAN 側から来た通信も転送する
    portal_url: str = ""        # 空なら http://<ゲートウェイ IP>/
    state_dir: str = "/var/lib/monban_vpn"
    etc_dir: str = "/etc/monban_vpn"
    run_dir: str = "/run/monban_vpn"
    log_dir: str = "/var/log/monban_vpn"
    psk_file: str = distro.SWANCTL + "/conf.d/monban_vpn_secrets.conf"


def load(path: str | None = None) -> Config:
    with open(path or DEFAULT_PATH, "rb") as f:
        raw = tomllib.load(f)
    wan, port = raw["wan_iface"], int(raw.get("admin_port", 8443))
    if not re.match(r"^[A-Za-z0-9_.-]{1,15}\Z", wan):
        raise ValueError("wan_iface が不正です")
    if re.match(r"^ppp", wan):          # VPN の端末と見分けられず、認証前の遮断が効かなくなる
        raise ValueError("wan_iface に ppp で始まる名前は使えません。PPPoE の終端はルーターで行ってください")
    if not 1 <= port <= 65535:
        raise ValueError("admin_port が不正です")
    nets = tuple(ipaddress.IPv4Network(n) for n in raw["admin_networks"])
    if not nets:
        raise ValueError("admin_networks を 1 つ以上指定してください")
    url = raw.get("portal_url", "")
    if url and not re.match(r"^http://[A-Za-z0-9.-]+/\Z", url):
        raise ValueError("portal_url は http://ホスト名/ の形式で指定してください")
    others = raw.get("route_others", False)
    if not isinstance(others, bool):
        raise ValueError("route_others は true か false で指定してください")
    return Config(wan, port, nets, others, url)


def psk_text(psk: str) -> str:
    """swanctl の設定ファイルの中身。"""
    return ("# monban_vpn が管理しています。手で編集しないでください\n"
            f'secrets {{\n  ike-monban_vpn {{\n    secret = "{psk}"\n  }}\n}}\n')


def find_psk(text: str) -> str | None:
    found = re.search(r'^\s*secret = "([^"\n]+)', text, re.M)
    return found and found[1]


def write_psk(path: str, psk: str) -> None:
    """初期設定で使う。動いている間の変更は monban_vpn_ops が書く。"""
    if os.path.exists(path + ".tmp"):
        os.unlink(path + ".tmp")
    with os.fdopen(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(psk_text(psk))
    os.replace(path + ".tmp", path)
