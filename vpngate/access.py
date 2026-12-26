"""IP アドレスによるアクセス制限。

- vpn_allow / vpn_deny: VPN に接続できる接続元 (拒否が優先、許可が空なら全て可)
- admin_allow: 管理画面を開ける接続元 (空なら config.toml の admin_networks)
ユーザーごとの接続元と宛先は users テーブルに持つ。
"""
import ipaddress
from dataclasses import dataclass

from .network import parse_nets

DEFAULTS = {"vpn_allow": "", "vpn_deny": "", "admin_allow": ""}


def contains(nets, ip):
    try:
        ip = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(ip in n for n in nets)


@dataclass(frozen=True)
class Access:
    vpn_allow: tuple
    vpn_deny: tuple
    admin: tuple

    def vpn_ok(self, ip):
        return not contains(self.vpn_deny, ip) and (not self.vpn_allow or contains(self.vpn_allow, ip))


def parse(raw, admin_default):
    return Access(parse_nets(raw["vpn_allow"], "VPN の接続を許可する接続元"),
                  parse_nets(raw["vpn_deny"], "VPN の接続を拒否する接続元"),
                  parse_nets(raw["admin_allow"], "管理画面を開ける接続元") or tuple(admin_default))


def text(value, label):
    """ユーザーごとの制限を検証し、保存用の文字列にそろえる。"""
    return " ".join(map(str, parse_nets(value or "", label)))
