"""IP アドレスによるアクセス制限。

- vpn_allow / vpn_deny: VPN に接続できる接続元 (拒否が優先、許可が空なら全て可)
- admin_allow: 管理画面を開ける接続元 (空なら config.toml の admin_networks)
- admin_vpn: VPN で接続したまま管理画面を開ける利用者 (* なら全員、空なら誰も開けない)
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .network import parse_nets

DEFAULTS = {"vpn_allow": "", "vpn_deny": "", "admin_allow": "", "admin_vpn": "*"}


def contains(nets: Iterable[ipaddress.IPv4Network], ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


@dataclass(frozen=True)
class Access:
    vpn_allow: tuple[ipaddress.IPv4Network, ...]
    vpn_deny: tuple[ipaddress.IPv4Network, ...]
    admin: tuple[ipaddress.IPv4Network, ...]
    admin_vpn: frozenset[str] = frozenset()

    def console_ok(self, user: str) -> bool:
        return "*" in self.admin_vpn or user in self.admin_vpn

    def vpn_ok(self, ip: str) -> bool:
        return not contains(self.vpn_deny, ip) and (not self.vpn_allow or contains(self.vpn_allow, ip))


def parse(raw: Mapping[str, Any], admin_default: Iterable[ipaddress.IPv4Network]) -> Access:
    return Access(parse_nets(raw["vpn_allow"], "VPN の接続を許可する接続元"),
                  parse_nets(raw["vpn_deny"], "VPN の接続を拒否する接続元"),
                  parse_nets(raw["admin_allow"], "管理画面を開ける接続元") or tuple(admin_default),
                  frozenset(re.split(r"[\s,]+", str(raw["admin_vpn"]).strip().lower())) - {""})
