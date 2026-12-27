"""/etc/vpngate/config.toml。

ここに置くのは管理画面から変えると自分を締め出しかねない項目だけ。
アドレス割り当てなどの設定は管理画面 (network.py) で扱う。
"""
import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass

from . import distro

DEFAULT_PATH = os.environ.get("VPNGATE_CONFIG", "/etc/vpngate/config.toml")

# 内部ポート。外からは nftables で遮断し、VPN 内の 80/443/53 から転送する
PORTAL_HTTP, CAPTIVE_DNS = 10080, 10053


@dataclass(frozen=True)
class Config:
    wan_iface: str
    admin_port: int
    admin_networks: tuple
    portal_url: str = ""        # 空なら http://<ゲートウェイ IP>/
    state_dir: str = "/var/lib/vpngate"
    etc_dir: str = "/etc/vpngate"
    run_dir: str = "/run/vpngate"
    log_dir: str = "/var/log/vpngate"
    psk_file: str = distro.SWANCTL + "/conf.d/vpngate-secrets.conf"


def load(path=None):
    with open(path or DEFAULT_PATH, "rb") as f:
        raw = tomllib.load(f)
    wan, port = raw["wan_iface"], int(raw.get("admin_port", 8443))
    if not re.match(r"^[A-Za-z0-9_.-]{1,15}$", wan):
        raise ValueError("wan_iface が不正です")
    if re.match(r"^ppp\d*$", wan):          # VPN の端末と見分けられず、認証前の遮断が効かなくなる
        raise ValueError("wan_iface に ppp で始まる名前は使えません。PPPoE の終端はルーターで行ってください")
    if not 1 <= port <= 65535:
        raise ValueError("admin_port が不正です")
    nets = tuple(ipaddress.IPv4Network(n) for n in raw["admin_networks"])
    if not nets:
        raise ValueError("admin_networks を 1 つ以上指定してください")
    url = raw.get("portal_url", "")
    if url and not re.match(r"^http://[A-Za-z0-9.-]+/$", url):
        raise ValueError("portal_url は http://ホスト名/ の形式で指定してください")
    return Config(wan, port, nets, url)
