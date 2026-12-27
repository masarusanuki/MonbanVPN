"""単体テスト: python3 -m unittest discover -s tests"""
import ast
import base64
import dataclasses
import inspect
import contextlib
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import smtplib
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from monban_vpn import __version__, access, admin, audit, backup, captive_dns, cli, clients, config, core, crypto, db, dhcp, engine, firewall, manual, network, ops, origin, portal, ppp_hook, proxy, radius, rpc, traffic, wpad  # noqa: E402,E501
from monban_vpn.errors import UserError  # noqa: E402

logging.disable(logging.CRITICAL)

PW = "Correct-Horse-9"
ADMIN_PW = "Admin-Battery-77"


class FakeFW:
    net = access = None
    routes_change = False

    def routes_changed(self):
        return self.routes_change

    def __init__(self):
        self.sessions, self.auth, self.console, self.waiting, self.applied = set(), set(), set(), set(), 0

    def apply(self, authorized=(), sessions=(), console=(), waiting=()):
        self.console, self.waiting = set(console), set(waiting)
        self.auth, self.sessions, self.applied = set(authorized), set(sessions), self.applied + 1

    def present(self):
        return True

    def forget_flows(self):
        self.forgot = True

    def add_session(self, i, ip, waiting=False):
        self.sessions.add((i, ip))
        if waiting:
            self.waiting.add((i, ip))

    def authorize(self, i, ip, console=False):
        self.auth.add((i, ip))
        if console:
            self.console.add((i, ip))

    def remove(self, i, ip):
        self.auth.discard((i, ip))
        self.console.discard((i, ip))
        self.waiting.discard((i, ip))
        self.sessions.discard((i, ip))


class FakeDhcp:
    """MAC ごとに同じ IP を貸す DHCP サーバー。"""

    def __init__(self):
        self.leases, self.released, self.error = {}, [], None

    def discover(self, mac):
        if self.error:
            raise self.error
        return {"ip": "192.168.1.99"}

    def acquire(self, mac):
        self.discover(mac)
        ip = self.leases.setdefault(mac.hex(), f"192.168.1.{100 + len(self.leases)}")
        return {"ip": ip, "mac": mac.hex(), "server": "192.168.1.1", "server_mac": "00" * 6, "seconds": 600}

    def renew(self, lease):
        return self.acquire(bytes.fromhex(lease["mac"]))

    def release(self, lease):
        self.released.append(lease["ip"])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.cfg = dataclasses.replace(
            config.Config("eth0", 8443, (ipaddress.IPv4Network("192.168.1.0/24"),)),
            run_dir=d, etc_dir=d, psk_file=d + "/psk.conf")
        self.now, self.mails, self.killed, self.restarts = 1_800_000_000.0, [], [], []
        self.fw, self.dhcp, self.services = FakeFW(), FakeDhcp(), []
        self.bytes, self.naps = {}, []
        os.mkdir(d + "/proxy")
        self.db = db.connect(":memory:")
        self.addCleanup(self.db.close)
        self.e = engine.Engine(
            self.cfg, self.db, crypto.Vault(b"k" * 32), self.fw, d + "/audit.jsonl",
            send_mail=lambda conf, to, s, body: self.mails.append((to, body)),
            clock=lambda: self.now, spawn=lambda f, *a: f(*a), kill=lambda r: self.killed.append(r["ifname"]),
            alive=lambda *a: True, restart_l2tp=lambda: self.restarts.append(1),
            peer=lambda ifname: ("203.0.113.5", 3) if ifname == "ppp4" else None,
            probe=lambda remote, port: {"hostname": "pc.example.jp", "ike_id": "10.0.0.11"},
            interfaces=lambda: [{"ifname": "lan0", "address": "192.168.1.2/24"}],
            dhcp_client=lambda *a: self.dhcp, proxy_service=lambda a: self.services.append(a),
            public_ip=lambda net: setattr(self, "public_ip", net.public_ip),
            counters=lambda ifname, ifindex: self.bytes.get(ifname), sleep=self.naps.append,
            set_psk=lambda psk: config.write_psk(self.cfg.psk_file, psk))
        self.e.cli_admin_set("boss", "boss@example.jp", ADMIN_PW)
        self.e.create_user("boss", "", "alice", "alice@example.jp", password=PW)

    def login(self, user="alice", pw=PW, remote="203.0.113.5"):
        ac, pc = os.urandom(16), os.urandom(16)
        plain = user.rpartition("\\")[2]
        nt = crypto.mschapv2_nt_response(crypto.nt_hash(pw), pc, ac, plain)
        return self.e.authenticate(user, ac, pc, nt, remote)

    def up(self, user="alice", ifname="ppp0", pid=100, **kw):
        ip = self.login(user, **kw)[1]
        self.e.session_up(user, ifname, ip, pid, 7)
        return ip

    def only_one_device(self):
        self.db.execute("UPDATE users SET max_sessions=1")

    def code(self):
        return next(ln.strip() for ln in self.mails[-1][1].splitlines() if ln.startswith("    "))

    def kinds(self):
        return [r["kind"] for r in self.db.execute("SELECT kind FROM events ORDER BY id")]


class Crypto(unittest.TestCase):
    def test_md4_rfc1320(self):
        for text, want in ((b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
                           (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
                           (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536")):
            self.assertEqual(crypto.md4(text).hex(), want)

    def test_mschapv2_rfc2759(self):
        ac = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
        pc = bytes.fromhex("21402324255E262A28295F2B3A337C7E")
        nt = crypto.nt_hash("clientPass")
        resp = crypto.mschapv2_nt_response(nt, pc, ac, "User")
        self.assertEqual(resp.hex().upper(), "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
        self.assertEqual(crypto.mschapv2_authenticator(nt, resp, pc, ac, "User"),
                         "S=407A5589115FD0D6209F510FE9C04566932CDA56")

    def test_vault_binds_context(self):
        v = crypto.Vault(b"a" * 32)
        blob = v.seal(b"x", "nt:alice")
        self.assertEqual(v.open(blob, "nt:alice"), b"x")
        with self.assertRaises(ValueError):
            v.open(blob, "nt:bob")

    def test_db_versions(self):
        with tempfile.TemporaryDirectory() as d:
            con = db.connect(d + "/a")
            con.execute("INSERT INTO settings VALUES('x','1')")
            con.close()
            with unittest.mock.patch.multiple(db, MIGRATIONS=[*db.MIGRATIONS, "ALTER TABLE settings ADD note TEXT"],
                                              VERSION=db.VERSION + 1):
                con = db.connect(d + "/a")
                self.assertEqual(tuple(con.execute("SELECT * FROM settings").fetchone()), ("x", "1", None))
                con.close()
            with self.assertRaisesRegex(RuntimeError, "新しい"):
                db.connect(d + "/a")

    def test_vault_rejects_loose_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            crypto.Vault.from_file(d + "/k")
            os.chmod(d + "/k", 0o644)
            with self.assertRaises(PermissionError):
                crypto.Vault.from_file(d + "/k")

    def test_vault_does_not_follow_a_link(self):
        """master.key がほかのファイルへのリンクに差し替えられていたら使わない。"""
        with tempfile.TemporaryDirectory() as d:
            crypto.Vault.from_file(d + "/real")
            os.symlink(d + "/real", d + "/k")
            with self.assertRaises(OSError):
                crypto.Vault.from_file(d + "/k")

    def test_password_check(self):
        h = crypto.hash_password("x")
        self.assertTrue(crypto.check_password(h, "x"))
        self.assertFalse(crypto.check_password(h, "y"))
        self.assertFalse(crypto.check_password(None, "x"))


class Vpn(Base):
    def test_auth(self):
        self.assertTrue(self.login()[0].startswith("S="))
        self.assertTrue(self.login("CORP\\Alice"))
        self.assertIsNone(self.login(pw="wrong"))
        self.assertIsNone(self.login("nobody"))

    def test_lockout_per_source_and_expiry(self):
        for _ in range(5):
            self.assertIsNone(self.login(pw="bad"))
        self.assertIsNone(self.login())
        self.assertIsNotNone(self.login(remote="198.51.100.9"), "別の接続元の本人は巻き込まない")
        self.now += 16 * 60
        self.assertIsNotNone(self.login())

    def test_lockout_distributed(self):
        for i in range(25):
            self.login(pw="bad", remote=f"198.51.100.{i}")
        self.assertIsNone(self.login(remote="192.0.2.77"))
        self.e.unlock_user("boss", "", "alice")
        self.assertIsNotNone(self.login(remote="192.0.2.77"))

    def test_mfa_flow(self):
        ip = self.up()
        self.assertEqual(self.fw.sessions, {("ppp0", ip)})
        self.assertEqual(self.fw.auth, set(), "コード入力前は通信不可")
        self.assertEqual(self.e.portal_status(ip)["email"], "al***@example.jp")
        with self.assertRaises(UserError):
            self.e.portal_verify(ip, "WRONG")
        self.assertEqual(self.fw.auth, set())
        self.e.portal_verify(ip, self.code().lower().replace("-", " "))
        self.assertEqual(self.fw.auth, {("ppp0", ip)})
        self.assertEqual(self.e.portal_status(ip)["state"], "authorized")

    def test_code_is_bound_to_session(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        self.up()
        alice = self.code()
        ip = self.up("bob", "ppp1", 101)
        with self.assertRaises(UserError):
            self.e.portal_verify(ip, alice)

    def test_code_expiry_and_attempts(self):
        ip = self.up()
        self.now += 301
        with self.assertRaisesRegex(UserError, "有効期限"):
            self.e.portal_verify(ip, self.code())
        self.e.portal_resend(ip)
        for _ in range(5):
            with self.assertRaises(UserError):
                self.e.portal_verify(ip, "AAAA")
        self.assertEqual(self.killed, ["ppp0"])
        self.assertEqual(self.fw.sessions, set())
        self.assertIsNone(self.login(), "再接続しても試行回数は回復しない")

    def test_resend_does_not_reset_attempts(self):
        ip = self.up()
        for _ in range(4):
            with self.assertRaises(UserError):
                self.e.portal_verify(ip, "AAAA")
        with self.assertRaisesRegex(UserError, "60 秒"):
            self.e.portal_resend(ip)
        self.now += 61
        self.e.portal_resend(ip)
        with self.assertRaisesRegex(UserError, "切断"):
            self.e.portal_verify(ip, "AAAA")

    def test_mail_flood_limit(self):
        self.only_one_device()
        for i in range(14):
            self.up(ifname="ppp0", pid=100 + i)
        self.assertEqual(len(self.mails), 10)

    def test_mail_failure_stays_blocked(self):
        def broken(*a):
            raise OSError("smtp down")
        self.e.send_mail = broken
        ip = self.up()
        self.assertEqual(self.e.portal_status(ip)["mail"], "failed")
        self.assertEqual(self.fw.auth, set())

    def test_no_mfa_user(self):
        self.e.update_user("boss", "", "alice", "alice@example.jp", False, True, 1)
        self.assertIn(("ppp0", self.up()), self.fw.auth)
        self.assertEqual(self.mails, [])

    def test_enabling_mfa_drops_sessions(self):
        self.e.update_user("boss", "", "alice", "alice@example.jp", False, True, 1)
        self.up()
        self.e.update_user("boss", "", "alice", "alice@example.jp", True, True, 1)
        self.assertEqual((self.fw.auth, self.killed), (set(), ["ppp0"]))

    def test_disabled_and_deleted(self):
        self.up()
        self.e.update_user("boss", "", "alice", "alice@example.jp", True, False, 1)
        self.assertEqual(self.killed, ["ppp0"])
        self.assertIsNone(self.login())
        self.e.delete_user("boss", "", "alice")
        self.assertIsNone(self.login())

    def test_unreserved_address_is_rejected(self):
        self.e.session_up("alice", "ppp0", "10.99.0.50", 1, 7)
        self.assertEqual((self.killed, self.fw.sessions), (["ppp0"], set()))
        with self.assertRaises(UserError):
            self.e.session_up("alice", "eth0", "10.99.0.50", 1, 7)

    def test_timeouts(self):
        self.up()
        self.now += 601
        self.e.tick()
        self.assertEqual(self.killed, ["ppp0"])
        self.now += 1000
        ip = self.up()
        self.e.portal_verify(ip, self.code())
        self.now += 12 * 3600 + 1
        self.e.tick()
        self.assertEqual(self.fw.auth, set())

    def test_two_minute_timeout(self):
        self.e.save_settings("boss", "", {"pending_timeout_min": "2"}, ADMIN_PW)
        self.up()
        self.now += 119
        self.e.tick()
        self.assertEqual(self.killed, [])
        self.now += 2
        self.e.tick()
        self.assertEqual(self.killed, ["ppp0"])

    def test_repeated_misses_stop_early_traffic(self):
        """コードを入力しない接続を繰り返すと、入力前のインターネットも使えなくなる。"""
        waits = lambda ip, i="ppp0": (i, ip) in self.fw.waiting
        def miss(how):
            ip = self.up()
            self.assertTrue(waits(ip), how)
            if how == "timeout":
                self.now += 601
                self.e.tick()
            else:                               # 時間切れの前に自分で切っても数える
                self.now += 60
                self.e.session_down("ppp0", 100)
            self.assertEqual(self.fw.waiting, set())
        for how in ("timeout", "closed", "closed"):
            miss(how)
        self.assertNotIn("mfa.early_blocked", self.kinds())
        ip = self.up()
        self.assertEqual((waits(ip), ("ppp0", ip) in self.fw.sessions), (False, True))
        self.assertIn("mfa.early_blocked", self.kinds())
        self.assertIn("インターネットも使えません", self.mails[-1][1])
        self.e._apply_firewall()                # 遮断ルールを作り直しても、通さないまま
        self.assertFalse(waits(ip))
        self.e.portal_verify(ip, self.code())   # 正しいコードで元に戻る
        self.assertIn(("ppp0", ip), self.fw.auth)
        self.now += 60
        self.e.session_down("ppp0", 100)
        self.now += 1
        ip = self.up()
        self.assertTrue(waits(ip))
        self.assertNotIn("インターネットも使えません", self.mails[-1][1])
        self.e._apply_firewall()
        self.assertTrue(waits(ip))

    def test_misses_count_parallel_and_expire(self):
        for n in range(3):                      # 同時につないでも、3 本まで
            self.assertIn((f"ppp{n}", self.up("alice", f"ppp{n}", 100 + n)), self.fw.waiting)
        ip = self.up("alice", "ppp5", 105)
        self.assertNotIn(("ppp5", ip), self.fw.waiting)
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        self.assertIn(("ppp6", self.up("bob", "ppp6", 106)), self.fw.waiting, "ほかの利用者には影響しない")
        self.now += 3601
        self.e.tick()
        self.assertIn(("ppp5", self.up("alice", "ppp5", 107)), self.fw.waiting, "1 時間で元に戻る")

    def test_new_routes_rewrite_the_rules(self):
        """経路が増えたら、確認コードの前に通す範囲を作り直す。"""
        self.up()
        applied = self.fw.applied
        self.now += engine.ROUTES_EVERY + 1
        self.e.tick()
        self.assertEqual(self.fw.applied, applied, "変わっていなければ書き直さない")
        self.fw.routes_change = True
        self.now += engine.ROUTES_EVERY + 1
        self.e.tick()
        self.assertEqual(self.fw.applied, applied + 1)
        self.assertIn("firewall.routes_changed", self.kinds())

    def test_restore_keeps_only_authorized(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW, mfa=False)
        self.up()
        ip = self.up("bob", "ppp1", 101)
        self.e.restore()
        self.assertEqual(self.fw.sessions, {("ppp1", ip)})
        self.assertIn("ppp0", self.killed)

    def test_max_sessions(self):
        self.only_one_device()
        self.up(ifname="ppp0")
        self.up(ifname="ppp1", pid=101)
        self.assertEqual(self.killed, ["ppp0"])


class Addresses(Base):
    def test_dynamic_allocation(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        a, b = self.login()[1], self.login("bob")[1]
        self.assertEqual((a, b), ("10.99.0.10", "10.99.0.11"))

    def test_static_ip_is_reserved(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW, static_ip="10.99.0.10")
        self.assertEqual(self.login()[1], "10.99.0.11")
        self.assertEqual(self.login("bob")[1], "10.99.0.10")
        for bad in ("10.99.0.1", "10.99.0.255", "192.168.1.5", "x"):
            with self.assertRaises(UserError):
                self.e.create_user("boss", "", "eve", "e@example.jp", password=PW, static_ip=bad)
        with self.assertRaisesRegex(UserError, "他のユーザー"):
            self.e.create_user("boss", "", "eve", "e@example.jp", password=PW, static_ip="10.99.0.10")

    def test_exhaustion(self):
        self.e.save_network("boss", "", {"range_start": "10.99.0.10", "range_end": "10.99.0.10"}, ADMIN_PW)
        self.assertIsNotNone(self.login())
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        self.assertIsNone(self.login("bob"))

    def test_change_pool(self):
        self.up()
        new = {"pool": "10.50.0.0/24", "gateway_ip": "10.50.0.1", "range_start": "10.50.0.2",
               "range_end": "10.50.0.9", "dns1": "192.168.1.53"}
        self.assertTrue(self.e.save_network("boss", "", new, ADMIN_PW)["disconnected"])
        self.assertEqual((self.killed, self.restarts), (["ppp0"], [1]))
        self.assertEqual(self.login()[1], "10.50.0.2")
        with open(self.tmp.name + "/l2tp/ppp-options") as f:
            self.assertIn("ms-dns 192.168.1.53\n", f.read())
        with open(self.tmp.name + "/l2tp/xl2tpd.conf") as f:
            self.assertIn("local ip = 10.50.0.1\n", f.read())

    def test_rejects_bad_values(self):
        for bad in ({"pool": "192.168.1.0/24", "gateway_ip": "192.168.1.1", "range_start": "192.168.1.2",
                     "range_end": "192.168.1.9"},
                    {"pool": "8.8.8.0/24"}, {"range_end": "10.98.0.1"}, {"gateway_ip": "10.99.0.0"},
                    {"dns1": "1.1.1.1\nplugin evil.so"}, {"allowed_networks": "0.0.0.0/0; flush ruleset"},
                    {"allowed_networks": ""}, {"server_address": "a b"}, {"mtu": 1500}, {"mtu": "x"}, {"evil": 1}):
            with self.subTest(bad), self.assertRaises(UserError):
                self.e.save_network("boss", "", bad, ADMIN_PW)
        with self.assertRaisesRegex(UserError, "管理者パスワード"):
            self.e.save_network("boss", "", {}, "wrong")


class AccessLimits(Base):
    ME = "192.168.1.10"

    def save(self, **values):
        self.e.save_access("boss", self.ME, values, ADMIN_PW)

    def test_vpn_sources(self):
        self.up()
        self.save(vpn_allow="203.0.113.0/24, 198.51.100.7")
        self.assertEqual(len(self.fw.sessions), 1, "許可した接続元は切らない")
        self.assertIsNone(self.login(remote="192.0.2.1"))
        self.assertTrue(self.login(remote="198.51.100.7"))
        self.save(vpn_deny="203.0.113.5")
        self.assertEqual((self.fw.sessions, self.killed), (set(), ["ppp0"]))
        self.assertIsNone(self.login(), "拒否は許可より優先")
        self.assertTrue(self.login(remote="203.0.113.6"))
        self.assertIn("vpn.rejected", self.kinds())

    def test_admin_sources(self):
        with self.assertRaisesRegex(UserError, "192.168.1.10"):
            self.save(admin_allow="10.0.0.0/8")
        self.assertTrue(self.e.admin_allowed(self.ME))
        self.save(admin_allow=self.ME)
        self.assertFalse(self.e.admin_allowed("192.168.1.11"))
        self.assertFalse(self.e.admin_allowed("::1"))
        self.e.cli_access_reset()
        self.assertTrue(self.e.admin_allowed("192.168.1.11"))

    def test_admin_over_vpn(self):
        ip = self.up()
        self.assertFalse(self.e.admin_allowed(ip), "初期値は全員だが、コードを入力するまでは開けない")
        with self.assertRaisesRegex(UserError, "nobody"):
            self.save(admin_vpn="alice nobody")
        self.save(admin_vpn="Alice")
        self.assertFalse(self.fw.console)
        self.e.portal_verify(ip, self.code())
        self.assertTrue(self.e.admin_allowed(ip))
        self.assertEqual(self.fw.console, {("ppp0", ip)})
        self.e.save_access("boss", ip, {"vpn_deny": "192.0.2.1"}, ADMIN_PW)
        with self.assertRaisesRegex(UserError, "接続元"):
            self.e.save_access("boss", ip, {"admin_vpn": ""}, ADMIN_PW)
        self.fw.console = set()
        self.e.restore()
        self.assertEqual(self.fw.console, {("ppp0", ip)}, "core が再起動しても開いたまま")
        self.save(admin_allow=f"{self.ME} 10.99.0.0/24", admin_vpn="")
        self.assertFalse(self.fw.console, "外すとすぐに閉じる")
        self.assertFalse(self.e.admin_allowed(ip), "VPN の端末は、アドレスの範囲では開けない")
        self.save(admin_vpn="*")
        self.assertEqual(self.fw.console, {("ppp0", ip)}, "* は全員")
        self.save(admin_vpn="alice")
        self.e.delete_user("boss", "", "alice")
        self.assertFalse(self.fw.console)
        self.assertEqual(self.e.get_access("boss", "")["admin_vpn"], "", "同じ名前で作り直した人に引き継がない")

    def test_rejects_bad_values(self):
        for bad in ("x", "10.0.0.1/8", "300.1.1.1", "::/0"):
            with self.assertRaises(UserError):
                self.save(vpn_allow=bad)
        with self.assertRaises(UserError):
            self.e.save_access("boss", self.ME, {"vpn_allow": ""}, "wrong")


class DhcpMode(Base):
    def setUp(self):
        super().setUp()
        self.e.save_network("boss", "", {"address_mode": "dhcp", "lan_iface": "lan0"}, ADMIN_PW)

    def test_lease_lifecycle(self):
        ip = self.up()
        self.assertEqual(ip, "192.168.1.100")
        self.e.portal_verify(ip, self.code())
        self.now += 301
        self.e.tick()
        lease = json.loads(self.db.execute("SELECT lease FROM sessions").fetchone()[0])
        self.assertEqual(lease["expires"], self.now + 600, "期限の半分で更新")
        self.e.session_down("ppp0", 100)
        self.assertEqual(self.dhcp.released, [ip])
        self.assertEqual(self.up(), ip, "同じユーザーは同じ IP")

    def test_reconnect_keeps_address(self):
        self.only_one_device()
        ip = self.up(ifname="ppp0")
        self.assertEqual(self.up(ifname="ppp1", pid=101), ip)
        self.assertEqual((self.dhcp.released, self.killed), ([], ["ppp0"]), "引き継ぐ IP は返却しない")

    def test_multiple_sessions_get_distinct_addresses(self):
        self.e.update_user("boss", "", "alice", "alice@example.jp", True, True, 2)
        self.assertEqual({self.up(ifname="ppp0"), self.up(ifname="ppp1", pid=101)},
                         {"192.168.1.100", "192.168.1.101"})

    def test_server_down(self):
        self.up()
        self.dhcp.error = dhcp.DhcpError("no answer")
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        self.assertIsNone(self.login("bob"))
        self.now += 301
        self.e.tick()
        self.assertEqual(self.killed, [], "期限内は接続を保つ")
        self.now += 300
        self.e.tick()
        self.assertEqual(self.killed, ["ppp0"])
        self.e.save_network("boss", "", {"address_mode": "local"}, ADMIN_PW)
        with self.assertRaisesRegex(UserError, "DHCP を確認できません"):
            self.e.save_network("boss", "", {"address_mode": "dhcp"}, ADMIN_PW)

    def test_nak_drops(self):
        self.up()
        self.dhcp.error = dhcp.Refused("nak")
        self.now += 301
        self.e.tick()
        self.assertEqual(self.killed, ["ppp0"])

    def test_unused_reservation_is_released(self):
        self.login()
        self.now += 91
        self.e.tick()
        self.assertEqual(self.dhcp.released, ["192.168.1.100"])

    def test_packets(self):
        mac = dhcp.identity("alice")
        frame = dhcp.build(dhcp.DISCOVER, 7, mac, b"\x00" * 6)
        self.assertEqual(dhcp._checksum(frame[14:34]), 0)
        self.assertIsNone(dhcp.parse(frame), "要求は応答として扱わない")
        reply = bytearray(frame)
        reply[34:38], reply[42] = struct.pack("!2H", 67, 68), 2
        got = dhcp.parse(bytes(reply))
        self.assertEqual((got["xid"], got["mac"], got["kind"]), (7, mac, 1))
        for i in range(len(reply)):
            dhcp.parse(bytes(reply[:i]))
            dhcp.parse(bytes(reply[:i]) + b"\xff" + bytes(reply[i + 1:]))
        client = dhcp.Client("lan0", ipaddress.IPv4Network("192.168.1.0/24"), "192.168.1.2")
        for bad in ("8.8.8.8", "192.168.1.2", "192.168.1.255"):
            with self.assertRaises(dhcp.DhcpError):
                client._check(bad)


class Proxy(Base):
    def enable(self, mode="log", **kw):
        with unittest.mock.patch("shutil.chown"):
            self.e.save_proxy("boss", "", {"proxy_mode": mode} | kw, ADMIN_PW)

    def test_consent_is_required(self):
        self.enable()
        ip = self.up()
        self.assertIn("管理者が記録", self.e.portal_status(ip)["web"]["notice"])
        with self.assertRaisesRegex(UserError, "同意"):
            self.e.portal_verify(ip, self.code())
        self.assertEqual(self.fw.auth, set())
        self.e.portal_verify(ip, self.code(), consent=True)
        self.assertIn("proxy.consent", self.kinds())
        ip = self.up(ifname="ppp1", pid=101)
        self.assertFalse(self.e.portal_status(ip)["need_consent"], "同意は一度でよい")

    def test_session_without_user_does_not_stop_the_change(self):
        """利用者の行だけが消えていても、残りの接続の切断とプロキシへの反映を最後まで行う。"""
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        self.up()
        self.up("bob", ifname="ppp1", pid=101)
        self.db.execute("DELETE FROM users WHERE name='alice'")
        self.services.clear()
        self.enable()
        self.assertEqual(self.db.execute("SELECT count(*) FROM sessions").fetchone()[0], 0)
        self.assertEqual(self.services, ["restart"])

    def test_no_mfa_user_still_sees_notice(self):
        self.enable()
        self.e.update_user("boss", "", "alice", "alice@example.jp", False, True, 1)
        ip = self.up()
        self.assertEqual((self.fw.auth, self.mails), (set(), []))
        self.e.portal_verify(ip, "", consent=True)
        self.assertEqual(self.fw.auth, {("ppp0", ip)})
        self.assertIn(("ppp1", self.up(ifname="ppp1", pid=101)), self.fw.auth)
        self.enable("inspect")
        self.assertEqual(self.fw.auth, set(), "モードを変えたら改めて確認")

    def test_config(self):
        self.enable("inspect", proxy_block="bad.example .bad.example www.bad.example")
        with open(self.tmp.name + "/proxy/squid.conf") as f:
            text = f.read()
        self.assertIn("ssl_bump bump step2", text)
        with open(self.tmp.name + "/proxy/block") as f:
            self.assertEqual(f.read(), ".bad.example\n")
        self.assertNotIn("PRIVATE", proxy.ca_certificate(self.cfg))
        self.assertEqual(os.stat(self.tmp.name + "/proxy/ca.pem").st_mode & 0o777, 0o640)
        for bad in ({"proxy_block": "x\nhttp_access allow all"}, {"proxy_mode": "x"}, {"proxy_notice": ""},
                    {"proxy_bypass": "abc"}):
            with self.subTest(bad), self.assertRaises(UserError):
                self.enable(**{"mode": "log"} | {k[6:] if k == "proxy_mode" else k: v for k, v in bad.items()})

    def test_weblog(self):
        ip = self.up()

        def add(**kw):
            self.e.weblog.add(json.dumps({"ts": self.now, "ip": ip, "method": "GET", "url": "https://a.example/p?token=x",
                                          "sni": "a.example", "status": 200, "bytes": 10, "up": 1, "ms": 1,
                                          "type": "-", "action": "NONE", "bump": "-"} | kw))
        add()
        add(method="CONNECT", url="192.0.2.1:443", sni="b.example", bump="splice")
        self.e.weblog.add("broken")
        out = self.e.web_log("boss", "", user="alice")
        self.assertEqual([r["url"] for r in out["rows"]], ["https://b.example", "https://a.example/p"])
        self.assertIn("web.viewed", self.kinds())
        self.assertEqual(self.e.web_log("boss", "", text="broken")["rows"][0]["host"], "(解釈できない記録)")
        self.now += 91 * 86400
        self.e.tick()
        self.assertEqual(self.e.web_log("boss", "")["rows"], [])


class Welcome(Base):
    def add(self, name, notify, **kw):
        return self.e.create_user("boss", "", name, name + "@example.jp", notify=notify, **kw)

    def ready(self):
        self.e.save_network("boss", "", {"server_address": "vpn.example.jp"}, ADMIN_PW)
        self.e.save_settings("boss", "", {"smtp_host": "mail.example.jp"}, ADMIN_PW)

    def test_choice(self):
        with self.assertRaisesRegex(UserError, "サーバーアドレス"):
            self.add("bob", "info")
        self.assertIsNone(self.e._user("bob"))
        self.ready()
        self.assertEqual((self.add("bob", "none")["mail"], self.mails), ("none", []))
        self.assertEqual(self.add("carol", "info", password=PW)["mail"], "sent")
        to, body = self.mails[-1]
        self.assertEqual(to, "carol@example.jp")
        self.assertIn("vpn.example.jp", body)
        self.assertNotIn(PW, body)
        config.write_psk(self.e.cfg.psk_file, "Psk-Never-In-Mail-123")
        out = self.add("dave", "password")
        self.assertIn(out["password"], self.mails[-1][1])
        self.assertNotIn("Psk-Never", self.mails[-1][1])
        self.assertNotIn(out["password"], open(self.tmp.name + "/audit.jsonl").read())
        self.assertIn("user.mail_sent", self.kinds())
        with self.assertRaises(UserError):
            self.add("eve", "x")

    def test_failure_keeps_user(self):
        self.ready()

        def fail(*a):
            raise OSError("down")
        self.e.send_mail = fail
        out = self.add("bob", "password")
        self.assertEqual((out["mail"], bool(out["password"]), bool(self.e._user("bob"))), ("failed", True, True))
        self.assertIn("user.mail_failed", self.kinds())


class Migration(Base):
    """既存の機器から、利用者の設定を変えずに移行する。"""

    def test_short_secrets_need_the_checkbox(self):
        with self.assertRaises(UserError):
            self.e.create_user("boss", "", "old", "o@example.jp", password="short1")
        self.e.create_user("boss", "", "old", "o@example.jp", password="short1", mfa=False, legacy=True)
        self.assertTrue(self.login("old", "short1"))
        with unittest.mock.patch("monban_vpn.ops.request"):
            with self.assertRaises(UserError):
                self.e.rotate_psk("boss", "", ADMIN_PW, "rtx-psk")
            self.e.rotate_psk("boss", "", ADMIN_PW, "rtx-psk", legacy=True)
            self.assertEqual(self.e.show_psk("boss", "", ADMIN_PW)["psk"], "rtx-psk")
            for bad in ('abc"def', "abc\\defg", "abc{def", "abc def", "0x123456", "abc\ndefg", ""):
                if bad:
                    with self.subTest(bad), self.assertRaises(UserError):
                        self.e.rotate_psk("boss", "", ADMIN_PW, bad, legacy=True)
        self.assertNotIn("rtx-psk", open(self.tmp.name + "/audit.jsonl").read())

    def test_public_ip(self):
        self.up()
        self.e.save_network("boss", "", {"public_ip": "198.51.100.1"}, ADMIN_PW)
        self.assertEqual((str(self.public_ip), self.fw.sessions), ("198.51.100.1", set()))
        self.assertTrue(self.fw.forgot)
        self.assertIn("listen-addr = 198.51.100.1", open(self.tmp.name + "/l2tp/xl2tpd.conf").read())
        for bad in ("x", "127.0.0.1", "224.0.0.1", "192.168.1.2"):
            with self.subTest(bad), self.assertRaises(UserError):
                self.e.save_network("boss", "", {"public_ip": bad}, ADMIN_PW)
        self.e.save_network("boss", "", {"public_ip": ""}, ADMIN_PW)
        self.assertIsNone(self.public_ip)


class Wpad(Base):
    WEB = {"proxy_mode": "log", "proxy_bypass": "192.168.5.0/24"}

    def inform(self, kind=8, port=67):
        body = struct.pack("!4BI2H", 1, 1, 6, 0, 0x1234, 0, 0) + ipaddress.IPv4Address("10.99.0.10").packed + b"\0" * 12 \
            + b"\2\1\2\3\4\5" + b"\0" * 202 + dhcp.MAGIC + bytes([53, 1, kind, 55, 1, 252, 255])
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 0, 0, 64, 17, 0, ipaddress.IPv4Address("10.99.0.10").packed, b"\xff" * 4)
        return head + struct.pack("!4H", 68, port, 8 + len(body), 0) + body

    def test_dhcpinform(self):
        net = network.parse({"dns1": "192.168.1.1"})
        out = dhcp.parse(b"\0" * 12 + b"\x08\0" + wpad.answer(self.inform(), net))
        self.assertEqual((out["kind"], out["xid"], out["options"][252], out["options"][6]),
                         (5, 0x1234, b"http://10.99.0.1/wpad.dat", bytes([192, 168, 1, 1])))
        for bad in (self.inform(kind=1), self.inform(port=68), b"", b"\x45" * 30):
            self.assertIsNone(wpad.answer(bad, net))
        for i in range(0, len(self.inform()), 7):
            wpad.answer(self.inform()[:i], net)

    def test_pac(self):
        net = network.parse({})
        self.assertNotIn("PROXY", wpad.pac(proxy.parse({}), net))
        text = wpad.pac(proxy.parse(self.WEB), net)
        self.assertIn("PROXY 10.99.0.1:578; DIRECT", text)
        self.assertIn('isInNet(ip, "192.168.5.0", "255.255.255.0")', text)
        self.e.web = proxy.parse(self.WEB)
        api = core.portal_api(self.e)
        r = portal.create_app(lambda m, **k: api[m](**k)).test_client().get("/wpad.dat", base_url="http://10.99.0.1")
        self.assertEqual((r.status_code, r.headers["Content-Type"], r.text), (200, "application/x-ns-proxy-autoconfig", text))

    def test_off_by_default(self):
        self.assertEqual(self.e.web["mode"], "off")
        net = network.parse({})
        off, on = (firewall.ruleset(self.cfg, net, web=w) for w in (self.e.web, proxy.parse(self.WEB)))
        for part in ("redirect to", f"log group {wpad.GROUP}"):
            self.assertNotIn(part, off)
            self.assertIn(part, on)
        self.assertEqual(self.e.client_info("boss", "")["pac"], "")

    def test_client_files(self):
        import plistlib
        info = {"site": "VPN", "server": "vpn.example.jp", "portal": "http://10.99.0.1/", "gateway": "10.99.0.1",
                "pac": "http://10.99.0.1/wpad.dat", "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}
        vpn, ca = plistlib.loads(clients.build("mac-profile", info)[1])["PayloadContent"]
        self.assertEqual(vpn["Proxies"]["ProxyAutoConfigURLString"], info["pac"])
        self.assertEqual(ca["PayloadType"], "com.apple.security.root")
        self.assertIn(b"-AutoConfigurationScript 'http://10.99.0.1/wpad.dat'", clients.build("windows", info)[1])
        # 管理者として実行しても、そのパソコンを使う人全員の接続として作る
        self.assertEqual(clients.build("windows", info)[1].count(b"-AllUserConnection"), 5)
        self.assertNotIn(b"Set-VpnConnectionProxy", clients.build("windows", info | {"pac": ""})[1])

    def test_explicit_proxy_destination_is_recorded(self):
        ip = self.up()
        line = {"ts": self.now, "ip": ip, "method": "CONNECT", "url": "a.example:443", "sni": "a.example", "status": 200,
                "bytes": 10, "up": 1, "ms": 1000, "type": "-", "action": "TCP_TUNNEL", "bump": "splice", "dst": "192.0.2.8",
                "dport": "443", "lport": "578"}
        self.e.weblog.add(json.dumps(line))
        self.e.weblog.add(json.dumps(line | {"lport": "443"}))      # 強制転送の分は nftables が記録済み
        rows = self.e.traffic_log("boss", "")["rows"]
        self.assertEqual([(r["user"], r["dst"], r["port"], r["count"], r["ts"]) for r in rows],
                         [("alice", "192.0.2.8", 443, 1, self.now - 1)])


class Traffic(Base):
    @staticmethod
    def packet(src, dst, proto=6, port=443, frag=0):
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 60, 0, frag, 64, proto, 0,
                           ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
        return head + struct.pack("!HH", 50000, port) + b"\0" * 16

    def test_records(self):
        ip = self.up()
        for args in ((443,), (443,), (22,)):
            self.e.traffic.add(self.packet(ip, "192.168.1.10", 6, *args))
        self.e.traffic.add(self.packet(ip, "192.0.2.9", 1))
        self.e.traffic.add(self.packet("10.99.0.200", "192.0.2.9", 17, 53))
        rows = self.e.traffic_log("boss", "", user="alice")["rows"]
        self.assertEqual([(r["dst"], r["proto"], r["port"], r["service"], r["count"]) for r in rows],
                         [("192.0.2.9", "ICMP", None, "", 1), ("192.168.1.10", "TCP", 22, "SSH", 1),
                          ("192.168.1.10", "TCP", 443, "HTTPS", 2)])
        for kw, want in (({"text": "192.0.2.9"}, 2), ({"proto": "UDP"}, 1), ({"port": 22}, 1), ({"user": "?"}, 1)):
            self.assertEqual(len(self.e.traffic_log("boss", "", **kw)["rows"]), want, kw)
        self.assertIn("traffic.viewed", self.kinds())
        self.now += 401 * 86400
        self.e.tick()
        self.assertEqual(self.e.traffic_log("boss", "")["rows"], [])

    def test_merges_for_a_minute(self):
        ip = self.up()
        for _ in range(3):
            self.e.traffic.add(self.packet(ip, "192.0.2.9"))
            self.now += 5
            self.e.tick()
        count = lambda: self.e.traffic.db.execute("SELECT count(*), sum(count) FROM traffic").fetchone()[:]
        self.assertEqual(count(), (1, 3))       # core が落ちても失わないよう、書くのは毎回
        self.now += 60
        self.e.traffic.add(self.packet(ip, "192.0.2.9"))
        self.e.tick()
        self.assertEqual(count(), (2, 4))

    def test_malformed_packets(self):
        for bad in (b"", b"\x45" * 10, b"\x60" + b"\0" * 40):
            self.assertIsNone(traffic.parse_packet(bad))
        self.assertIsNone(traffic.parse_packet(self.packet("10.0.0.1", "10.0.0.2", frag=5))[3], "分割の後続")
        data = self.packet("10.0.0.1", "10.0.0.2")
        attr = struct.pack("=HH", 4 + len(data), 9) + data
        msg = struct.pack("=IHHII", 20 + len(attr), 4 << 8, 0, 0, 0) + b"\0" * 4 + attr
        self.assertEqual(list(traffic.packets(msg * 2)), [(data, 0)] * 2)
        marked = struct.pack("=HH", 8, 2) + struct.pack("!I", 77) + attr
        msg = struct.pack("=IHHII", 20 + len(marked), 4 << 8, 0, 0, 0) + b"\0" * 4 + marked
        self.assertEqual(list(traffic.packets(msg)), [(data, 77)])
        self.assertEqual(list(traffic.packets(b"\0" * 64)), [])
        with self.assertRaises(OSError):
            list(traffic.packets(struct.pack("=IHHIIi", 20, 2, 0, 0, 0, -1)))

    def test_lost_records_are_reported(self):
        self.e.traffic.lost = 3
        self.e.tick()
        self.assertIn("traffic.lost", self.kinds())


class Usage(Base):
    def test_accounting(self):
        self.up()
        self.bytes["ppp0"] = (1000, 5000)
        self.e.tick()
        self.now += 5
        self.bytes["ppp0"] = (2000, 15000)
        self.e.tick()
        s = self.e.list_sessions("boss", "")[0]
        self.assertEqual((tuple(s["total"]), s["rate"]), ((2000, 15000), [200, 2000]))
        for _ in range(3):              # 何度書いても二重に数えない
            self.e.close()
        self.assertEqual(self.sums(), [("alice", 2000, 15000)])
        self.e.meter.clear()            # core の再起動
        self.now += 86400
        self.bytes["ppp0"] = (2500, 15000)
        self.e.tick()
        self.assertEqual(self.sums(), [("alice", 2500, 15000)])
        self.bytes.clear()              # pppd の最終値が大きければ差分だけ足し、小さければ無視する
        self.e.session_down("ppp0", 100, 2600, 14000)
        self.assertEqual(self.sums(), [("alice", 2600, 15000)])
        self.assertEqual(self.e.meter, {})
        out = self.e.list_usage("boss", "", self.e._day(1), self.e._day())
        self.assertEqual([(r["up"], r["down"]) for r in out["days"]], [(600, 0), (2000, 15000)])
        self.assertEqual((out["users"][0]["up_today"], out["users"][0]["up"]), (600, 2600))
        row = self.e.list_history("boss", "")[0]
        self.assertEqual((row["bytes_in"], row["bytes_out"]), (2600, 15000))
        self.e.session_down("ppp0", 100)            # 値がなくても消さない
        self.assertEqual(self.e.list_history("boss", "")[0]["bytes_in"], 2600)
        self.now += 500 * 86400
        self.e.tick()
        self.assertEqual(self.sums(), [])

    def sums(self):
        out = self.e.list_usage("boss", "", "2000-01-01", "2100-01-01")
        return [(r["user"], r["up"], r["down"]) for r in out["users"]]

    def test_interface_counters(self):
        self.assertEqual(network.counters("lo", 1)[0], int(open("/sys/class/net/lo/statistics/rx_bytes").read()))
        self.assertIsNone(network.counters("lo", 2))
        self.assertIsNone(network.counters("ppp999", 2))


def sccrq(name, src="203.0.113.5", tunnel=0, kind=1):
    """L2TP の接続要求。Windows や macOS は、ここにコンピューター名を入れる。"""
    def avp(attr, value):
        return struct.pack("!3H", 0x8000 | 6 + len(value), 0, attr) + value
    avps = avp(0, struct.pack("!H", kind)) + avp(2, b"\1\0") + avp(7, name) + avp(9, b"\0\1")
    body = struct.pack("!6H", 0xC802, 12 + len(avps), tunnel, 0, 0, 0) + avps
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(body), 0, 0, 64, 17, 0,
                       ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address("203.0.113.1").packed)
    return head + struct.pack("!4H", 1701, 1701, 8 + len(body), 0) + body


class Calls(Base):
    """画面、コマンド、pppd のフックは core の操作を名前の文字列で呼ぶので、型検査が届かない。ここで突き合わせる。"""

    def calls(self, module, func):
        with open(module.__file__) as f:
            tree = ast.parse(f.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == func:
                names = [a.value for a in n.args if isinstance(a, ast.Constant)]
                if names:
                    yield names[0], [k.arg for k in n.keywords if k.arg], any(k.arg is None for k in n.keywords)

    def check(self, module, func, methods, given=()):
        found = list(self.calls(module, func))
        self.assertTrue(found)
        for name, keywords, open_ended in found:
            with self.subTest(module=module.__name__, method=name):
                self.assertIn(name, methods)
                args = dict.fromkeys([*given, *keywords])
                if name in core.CONFIRMED and func == "api":
                    self.assertIn("admin_password", args)
                args.pop("patience", None)
                args.pop("admin_password", None)
                signature = inspect.signature(methods[name])
                (signature.bind_partial if open_ended else signature.bind)(**args)

    def test_names_and_arguments_exist(self):
        self.check(admin, "api", {n: getattr(self.e, n) for n in core.ADMIN_METHODS}, ("actor", "remote"))
        self.check(admin, "call", {k: v for k, v in core.admin_api(self.e).items() if k not in core.ADMIN_METHODS})
        self.check(portal, "call", core.portal_api(self.e))
        self.check(cli, "call", core.root_api(self.e))
        self.check(cli, "manage", {n: getattr(self.e, n) for n in core.CONSOLE_METHODS}, ("actor", "remote"))
        self.check(ppp_hook, "call", core.ppp_api(self.e))

    def test_hook_stays_light(self):
        """接続のたびに起動するので、型のためのモジュールを読み込まない。"""
        code = "import sys, monban_vpn.ppp_hook; print([m for m in ('typing', 'socketserver', 'logging') if m in sys.modules])"
        out = subprocess.run([sys.executable, "-S", "-c", code], cwd=os.path.join(os.path.dirname(__file__), ".."),
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.strip(), "[]")


class Console(Base):
    """ブラウザーを使わない管理。実際の UNIX ソケットを通す。"""

    def setUp(self):
        super().setUp()
        server = rpc.serve(self.cfg.run_dir + "/root.sock", core.root_api(self.e))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def ctl(self, *args, stdin=""):
        """(終了時の文, 出力)"""
        out, code = io.StringIO(), None
        with unittest.mock.patch.multiple("sys", argv=["ctl", *args], stdin=io.StringIO(stdin), stdout=out), \
                unittest.mock.patch("os.geteuid", return_value=0), \
                unittest.mock.patch("monban_vpn.config.load", return_value=self.cfg):
            try:
                cli.main()
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def good(self, *args, stdin=""):
        code, out = self.ctl(*args, stdin=stdin)
        self.assertIsNone(code)
        return out

    def test_user_life(self):
        out = self.good("user-add", "bob", "bob@example.jp", "--department", "経理", "--mfa", "off")
        pw = re.search(r"パスワード: +(\S+)", out)[1]
        self.assertIn("server_address", out)
        self.assertNotIn("smtp_host", out)
        self.assertIn("smtp_host", self.good("user-add", "Eve", "eve@example.jp"), "確認コードを送れないことを知らせる")
        config.write_psk(self.e.cfg.psk_file, "shared-Phrase-0123456789")
        self.assertIn("shared-Phrase-0123456789", self.good("user-add", "dan", "dan@example.jp"))
        self.assertTrue(self.login("bob", pw))
        self.assertIn("経理", self.good("user-list"))
        self.good("user-set", "bob", "--max-sessions", "2")
        user = next(u for u in json.loads(self.good("user-list", "--json")) if u["name"] == "bob")
        self.assertEqual((user["max_sessions"], user["department"], user["mfa"], user["enabled"], user["email"]),
                         (2, "経理", 0, 1, "bob@example.jp"), "指定しない項目は変えない")
        self.assertNotIn("nthash", user)
        self.good("user-password", "bob", "--password", stdin="Another-Horse-7\n")
        self.assertTrue(self.login("bob", "Another-Horse-7"))
        self.assertEqual(self.ctl("user-add", "bob", "bob@example.jp")[0], "同じ名前のユーザーがすでに存在します")
        self.assertIn("--yes", self.ctl("user-delete", "bob")[0])
        self.good("user-delete", "bob", "--yes")
        row = self.db.execute("SELECT actor,remote FROM events WHERE kind='user.deleted'").fetchone()
        self.assertEqual(tuple(row), ("root", ""))

    def test_empty_password_is_not_replaced_by_a_generated_one(self):
        for args in (("user-add", "bob", "bob@example.jp"), ("user-password", "alice")):
            self.assertIn("空", self.ctl(*args, "--password", stdin="\n")[0])
        self.assertIn("空", self.ctl("psk-set", stdin="")[0])
        self.assertTrue(self.login())

    def test_settings(self):
        self.good("set", "settings", "smtp_host=mail.example.jp", "smtp_from=vpn@example.jp", "smtp_password", stdin="s3cret\n")
        self.assertEqual(self.e.settings()["smtp_password"], "s3cret")
        self.assertNotIn("s3cret", self.good("show", "settings") + self.good("show", "settings", "--json"))
        self.assertIn("値を付けず", self.ctl("set", "settings", "smtp_password=x")[0])
        self.assertIn("不明", self.ctl("set", "network", "nothing=1")[0])
        with unittest.mock.patch("monban_vpn.network.write_l2tp"), unittest.mock.patch.object(self.e, "_apply_proxy"):
            self.good("set", "network", "server_address=vpn.example.jp", "masquerade=off")
        self.assertIs(self.e.net.masquerade, False)
        self.assertIn("on か off", self.ctl("set", "network", "masquerade=no")[0])
        self.assertIn("masquerade = off", self.good("show", "network"))
        self.good("set", "access", "admin_allow=192.168.1.0/24")
        path = self.tmp.name + "/w.ps1"
        self.good("client-file", "windows", path)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertIn("同じ名前", self.ctl("client-file", "windows", path)[0])

    def test_sessions_and_logs(self):
        self.up()
        self.assertIn("alice", self.good("session-list"))
        sid = json.loads(self.good("session-list", "--json"))[0]["sid"]
        self.good("session-drop", sid)
        self.assertIn("by_admin", self.good("history", "--user", "alice"))
        self.assertIn("admin.disconnect", self.good("log", "-n", "5"))

    def test_psk(self):
        with unittest.mock.patch("monban_vpn.ops.request"):
            psk = self.good("psk-set", "--generate").splitlines()[-1]
        self.assertEqual(self.good("psk-show").strip(), psk)

    def test_help_and_manual(self):
        for args in ((), ("user-add",), ("set",)):
            with unittest.mock.patch("os.geteuid", return_value=1000):
                code, out = self.ctl("help", *args)
            self.assertFalse(code)
            self.assertIn("例", out)
        self.assertIn("public_ip", out)
        self.assertIn("help user-add", self.good("man"))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.ctl("nothing")[0], 2)
        self.assertIn("monban_vpn_ctl help", err.getvalue())

    def test_manual_covers_everything(self):
        p = cli.parser()
        self.assertEqual(set(manual._commands(p)), set(manual.DETAILS))
        for name, command in manual._commands(p).items():
            for head, note in manual._arguments(command):
                self.assertTrue(note, f"{name} {head}")
        for section, (_, read, _) in cli.SECTIONS.items():
            self.assertEqual(set(getattr(self.e, read)("root", "")) - cli.HIDDEN, set(manual.SETTINGS[section]))
        with open(os.path.join(Ops.FILES, "monban_vpn_ctl.8")) as f:
            self.assertEqual(f.read(), manual.roff(p, cli.TITLES, __version__), "python3 -m monban_vpn.manual で作り直す")

    def test_admin_named_root_is_not_the_console(self):
        """root という名前の管理者が、画面でのパスワードの再確認を省けないこと。"""
        self.e.cli_admin_set("root", "root@example.jp", ADMIN_PW)
        with self.assertRaisesRegex(UserError, "パスワードが違います"):
            self.e.show_psk("root", "192.168.1.5", "")
        for bad in ({"operation": "session_up", "params": {}}, {"operation": "list_users", "params": {"actor": "x"}}):
            with self.assertRaisesRegex(UserError, "不正"):
                core.root_api(self.e)["manage"](**bad)


class Ops(unittest.TestCase):
    """core に代わって systemd と strongSwan に頼む、決まった操作だけの入口。"""
    FILES = os.path.join(os.path.dirname(__file__), "..", "packaging", "files")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        for name in ("systemctl", "swanctl"):
            with open(f"{self.dir}/{name}", "w") as f:
                f.write(f'#!/bin/sh\necho "{name} $*" >> "{self.dir}/log"\n[ "$2" = --raw ] && echo "list-sa event"\n[ ! -e "{self.dir}/broken" ]\n')
            os.chmod(f"{self.dir}/{name}", 0o755)
        server = socket.create_server(self.dir + "/s", family=socket.AF_UNIX)
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    conn = server.accept()[0]
                except OSError:
                    return
                with conn:
                    subprocess.run(["/bin/sh", self.FILES + "/ops"], stdin=conn, stdout=conn, stderr=subprocess.DEVNULL,
                                   env={"PATH": self.dir + ":" + os.environ["PATH"], "SWANCTL": self.dir})
        threading.Thread(target=serve, daemon=True).start()

    def log(self):
        try:
            with open(self.dir + "/log") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def test_every_operation(self):
        os.mkdir(self.dir + "/conf.d")
        for name in ops.NAMES:
            out = ops.request(name, "shared-Phrase-0123456789" if name == "psk-set" else "", path=self.dir + "/s")
            self.assertEqual(out.strip(), "list-sa event" if name == "sas" else "")
        self.assertEqual(self.log(), [
            "systemctl --no-block restart monban_vpn_l2tp.service",
            *[f"systemctl --no-block {a} monban_vpn_proxy.service" for a in ("start", "stop", "restart")],
            "swanctl --load-creds --clear --noprompt", "swanctl --list-sas --raw"])

    def test_phrase_is_checked_and_written(self):
        os.mkdir(self.dir + "/conf.d")
        file = self.dir + "/conf.d/monban_vpn_secrets.conf"
        for good in ("shared-Phrase-0123456789", "a!#$%&'()*+,-./:;<=>?@[]^_`|~z", "sixsix"):
            ops.request("psk-set", good, path=self.dir + "/s")
            with open(file) as f:
                self.assertEqual(f.read(), config.psk_text(good))
            self.assertEqual(os.stat(file).st_mode & 0o777, 0o600)
        for evil in ('a"\nconnections {}', 'abcdef" }', "abcdef{", "abcdef}", "abc def", "abcdef\\", "0xabcdef", "0sabcdef", "short", "x" * 129, "ふれーずふれーず"):
            with self.subTest(evil), self.assertRaises(OSError):
                ops.request("psk-set", evil, path=self.dir + "/s")
        with open(file) as f:
            self.assertEqual(f.read(), config.psk_text("sixsix"))
        self.assertEqual(os.listdir(self.dir + "/conf.d"), ["monban_vpn_secrets.conf"])

    def test_failure_is_reported(self):
        open(self.dir + "/broken", "w").close()
        with self.assertRaises(OSError):
            ops.request("sas", path=self.dir + "/s")
        with self.assertRaises(OSError):
            ops.request("sas", path=self.dir + "/none")

    def test_anything_else_is_refused(self):
        for evil in ("proxy-start sshd", "proxy-$(id)", "proxy-mask", "l2tp-restart;id", "-H x", "", "sas\0x"):
            with self.subTest(evil), socket.socket(socket.AF_UNIX) as s:
                s.connect(self.dir + "/s")
                s.sendall(evil.encode() + b"\n")
                s.shutdown(socket.SHUT_WR)
                self.assertTrue(s.makefile("rb").read().endswith((b"failed\n",) if "\0" not in evil else (b"failed\n", b"ok\n")))
        self.assertLessEqual(set(self.log()), {"swanctl --list-sas --raw"})

    def test_core_runs_nothing_privileged_itself(self):
        folder = os.path.dirname(core.__file__)
        for name in os.listdir(folder):
            if name.endswith(".py") and name not in ("backup.py", "cli.py"):        # この 2 つは root のコマンドで動く
                with open(os.path.join(folder, name)) as f:
                    self.assertNotRegex(f.read(), r'"(systemctl|swanctl|systemd-run|sh|bash)"', name)


class SecurityTable(unittest.TestCase):
    """docs/security.md の「確かめる試験」が、実在する試験を指していること。"""

    ROOT = os.path.join(os.path.dirname(__file__), "..")

    def setUp(self):
        with open(os.path.join(self.ROOT, "docs/security.md")) as f:
            self.doc = f.read()
        self.rows, wanted = [], False      # 「想定する攻撃」の表の行だけを見る
        for line in self.doc.splitlines():
            if line.startswith("|") and "---" not in line:
                if wanted:
                    self.rows.append(line)
                wanted = wanted or "確かめる試験" in line
            elif not line.startswith("|"):
                wanted = False

    def test_unit_tests_exist(self):
        cited = set(re.findall(r"`([A-Z]\w+)\.(test_\w+)`", self.doc))
        self.assertGreater(len(cited), 30)
        have, name = set(), None
        with open(__file__) as f:
            for line in f:
                found = re.match(r"class (\w+)", line) or re.match(r"    def (test_\w+)", line)
                if found and line.startswith("class"):
                    name = found[1]
                elif found:
                    have.add((name, found[1]))
        self.assertEqual(sorted(f"{c}.{t}" for c, t in cited - have), [])

    def test_end_to_end_tests_exist(self):
        texts = {}
        for n in "123456789":
            with open(os.path.join(self.ROOT, f"tests/e2e/run{'' if n == '1' else n}.py")) as f:
                texts[n] = f.read()
        with open(os.path.join(self.ROOT, "tests/e2e/upgrade.py")) as f:
            texts["更新"] = f.read()
        cited = [(n, t) for row in self.rows for n, t in re.findall(r"結合 (\d)[^|]*?「([^」]+)」", row)]
        cited += [("更新", t) for row in self.rows for t in re.findall(r"更新「([^」]+)」", row)]
        self.assertGreater(len(cited), 30)
        self.assertEqual([c for c in cited if c[1].split("(")[0].strip() not in texts[c[0]]], [])

    def test_every_row_names_a_test_or_says_there_is_none(self):
        for row in self.rows:
            cells = [c.strip() for c in row.strip("|").split("|")]
            self.assertEqual(len(cells), 4, row)
            self.assertTrue(re.search(r"結合 \d|更新「|単体 `|試験なし|^—$", cells[2]), row)


class SigningKey(unittest.TestCase):
    def test_guide_shows_the_fingerprint(self):
        """説明書の指紋は、同梱の公開鍵のもの。秘密鍵を誤って入れていない。"""
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "packaging/RPM-GPG-KEY-MonbanVPN")) as f:
            text = f.read()
        self.assertTrue(text.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
        self.assertNotIn("PRIVATE", text)
        data = base64.b64decode(text.split("\n\n", 1)[1].split("\n=", 1)[0])
        self.assertEqual(data[0], 0x99)         # 公開鍵のパケット。長さは 2 バイト
        end = 3 + int.from_bytes(data[1:3], "big")
        digest = hashlib.sha1(data[:end]).hexdigest().upper()
        with open(os.path.join(root, "docs/install.md")) as f:
            guide = f.read()
        self.assertIn(digest, guide.replace(" ", ""))
        with open(os.path.join(root, "packaging/RPM-GPG-KEY-MonbanVPN"), "rb") as f:
            self.assertIn(hashlib.sha256(f.read()).hexdigest(), guide, "鍵のファイルの SHA-256 も手引きに載せる")


class Version(unittest.TestCase):
    def test_versions_agree(self):
        import monban_vpn
        root, version = os.path.join(os.path.dirname(__file__), ".."), monban_vpn.__version__

        def read(path):
            with open(os.path.join(root, path)) as f:
                return f.read()
        spec, log = read("packaging/monban_vpn.spec"), read("CHANGELOG.md")
        self.assertRegex(spec, rf"(?m)^Version: +{re.escape(version)}$")
        self.assertIn(f"- {version}-1", spec.partition("%changelog")[2].splitlines()[1])
        self.assertEqual(re.search(r"(?m)^## \[([^\]]+)\]", log)[1], version)
        for path in ("README.md", "README_ja.md", "README_en.md", "docs/install.md"):       # 手引きは最新版への固定リンクだけを使う
            self.assertNotRegex(read(path), r"monban_vpn-\d")


class Devices(Base):
    def connect(self, name, mark, ifname, pid, **kw):
        if name:
            self.e.names.add(sccrq(name), mark)
        self.e.probe = lambda remote, port: {"ike_id": f"192.168.0.{mark}", "mark": mark}
        return self.up(ifname=ifname, pid=pid, **kw)

    def test_parse(self):
        self.assertEqual(origin.parse_hostname(sccrq(b"DESKTOP-1")), ("203.0.113.5", "DESKTOP-1"))
        self.assertEqual(origin.parse_hostname(sccrq("経理のPC".encode("cp932")))[1], "経理のPC")
        self.assertEqual(origin.parse_hostname(sccrq("a\u202eb\n<c>".encode()))[1], "ab<c>")
        self.assertIsNone(origin.parse_hostname(sccrq(b"x", kind=2)))
        good = sccrq(b"DESKTOP-1")
        for i in range(len(good)):              # 途中で切れたもの、壊れたもの
            origin.parse_hostname(good[:i])
            origin.parse_hostname(good[:i] + b"\xff" + good[i + 1:])
        self.e.names.add(good, 0)               # IPsec の印がないものは使わない
        self.assertEqual(self.e.names.seen, {})

    def test_two_devices_one_account_behind_one_address(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW, mfa=False)
        a = self.connect(b"PC-A", 11, "ppp0", 100, user="bob")
        self.assertIn(("bob", "PC-A"), self.e.ip_user.values())
        b = self.connect(b"PC-B", 12, "ppp1", 101, user="bob")
        self.assertEqual(self.killed, [])
        self.assertEqual((self.e.ip_user[a], self.e.ip_user[b]), (("bob", "PC-A"), ("bob", "PC-B")))
        for ip, n in ((a, 1), (b, 2)):
            self.e.traffic.add_flow(self.now, ip, f"192.0.2.{n}", "TCP", 443)
            self.e.weblog.add(json.dumps({"ts": self.now, "ms": 1, "ip": ip, "dst": "-", "url": f"http://site{n}/", "sni": "-", "method": "GET",
                                          "bump": "-", "bytes": 5, "up": 1, "status": 200, "type": "-", "action": "-"}))
        self.bytes.update(ppp0=(10, 20), ppp1=(100, 200))
        self.e.tick()
        self.e.save_usage()
        for name, n, size in (("PC-A", 1, 10), ("PC-B", 2, 100)):
            self.assertEqual([r["dst"] for r in self.e.traffic_log("boss", "", device=name)["rows"]], [f"192.0.2.{n}"])
            self.assertEqual([r["host"] for r in self.e.web_log("boss", "", device=name)["rows"]], [f"site{n}"])
            self.assertEqual([r["ip"] for r in self.e.list_history("boss", "", device=name)], [a if n == 1 else b])
            self.assertEqual([r["up"] for r in self.e.list_usage("boss", "", device=name)["days"]], [size])
        self.assertEqual({d["device"]: (d["n"], d["active"]) for d in self.e.list_devices("boss", "", "bob")}, {"PC-A": (1, 1), "PC-B": (1, 1)})
        self.assertEqual(len(self.e.list_usage("boss", "", user="bob")["devices"]), 2)

    def test_name_known_late_fixes_earlier_records(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW, mfa=False)
        later, self.e.spawn = [], lambda f, *a: later.append((f, a))
        for name, mark in ((b"PC-A", 11), (b"PC-B", 12)):   # 同じ IP から同時に来ると、すぐには決められない
            self.e.names.add(sccrq(name), mark)
        self.e.probe = lambda remote, port: {"mark": 12}
        ip = self.up("bob")
        self.e.traffic.add_flow(self.now, ip, "192.0.2.1", "TCP", 443)
        self.bytes["ppp0"] = (10, 20)
        self.e.tick()
        self.e.save_usage()
        self.assertEqual(self.e.traffic_log("boss", "")["rows"][0]["device"], "")
        for f, a in later:
            f(*a)
        self.assertEqual(self.e.traffic_log("boss", "")["rows"][0]["device"], "PC-B")
        self.e.traffic.add_flow(self.now, ip, "192.0.2.1", "TCP", 443)
        self.assertEqual({r["device"] for r in self.e.traffic_log("boss", "")["rows"]}, {"PC-B"})
        self.assertEqual([(r["device"], r["up"]) for r in self.e.list_usage("boss", "")["days"]], [("PC-B", 10)])

    def test_unnamed_devices(self):
        ip = self.connect(b"", 11, "ppp0", 100)
        self.assertEqual(self.e.ip_user[ip][1], "名前なし (192.168.0.11)")
        self.e.portal_verify(ip, self.code(), "Mozilla/5.0 (Windows NT 10.0) Edg/1")
        self.assertEqual(self.e.list_sessions("boss", "")[0]["device"], "Windows (192.168.0.11)")

    def test_code_mail_and_events_name_the_device(self):
        self.connect(b"PC-A", 11, "ppp0", 100)
        self.assertIn("端末: PC-A (端末の自己申告)\n", self.mails[-1][1])
        self.connect(b"PC-B", 12, "ppp1", 101)      # 同じ IP からすぐ後に来た 2 台目
        self.assertIn("端末: PC-B (端末の自己申告)\n", self.mails.pop()[1])
        self.e.session_down("ppp1", 101)
        later, self.e.spawn = [], lambda f, *a: later.append((f, a)) if f == self.e._record_origin else f(*a)
        self.now += 61
        for i, name in enumerate((b"PC-C", b"PC-D")):   # 1 台目の確認が終わる前に 2 台目が来る
            self.connect(name, 21 + i, f"ppp{5 + i}", 105 + i)
            self.assertIn(f"端末: {name.decode()} ", self.mails.pop()[1])
            self.e.session_down(f"ppp{5 + i}", 105 + i)
        self.e.portal_verify(self.e.list_sessions("boss", "")[0]["ip"], self.code())
        self.e.session_down("ppp0", 100)
        named = {r["kind"] for r in self.db.execute("SELECT kind FROM events WHERE detail LIKE '%PC-A%'")}
        self.assertEqual(named, {"vpn.connected", "vpn.origin", "vpn.authorized", "vpn.disconnected"})

    def test_static_ip_with_several_devices(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW, static_ip="10.99.0.50")
        self.assertEqual((self.up("bob"), self.up("bob", "ppp1", 101)), ("10.99.0.50", "10.99.0.10"))
        self.assertEqual(self.killed, [])

    def test_old_databases_are_upgraded(self):
        with tempfile.TemporaryDirectory() as d:
            con = sqlite3.connect(d + "/old.db", isolation_level=None)
            con.row_factory = sqlite3.Row
            con.executescript("""CREATE TABLE history(sid TEXT PRIMARY KEY, user TEXT, started REAL);
                INSERT INTO history VALUES('s','alice',1);
                CREATE TABLE usage(day TEXT NOT NULL, user TEXT NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
                  PRIMARY KEY(day, user)) WITHOUT ROWID;
                INSERT INTO usage VALUES('2026-12-26','alice',3,4); CREATE TABLE audit_base(one INTEGER PRIMARY KEY, mac TEXT NOT NULL); PRAGMA user_version=2;""")
            db.migrate(con)
            self.assertEqual(tuple(con.execute("SELECT * FROM usage").fetchone()), ("2026-12-26", "alice", "", 3, 4))
            self.assertEqual(con.execute("SELECT device FROM history").fetchone()[0], "")
            con.close()
            con = sqlite3.connect(d + "/traffic.db")
            con.executescript("""CREATE TABLE traffic(id INTEGER PRIMARY KEY, ts REAL NOT NULL, user TEXT NOT NULL, ip TEXT NOT NULL,
                dst TEXT NOT NULL, proto TEXT NOT NULL, port INTEGER, count INTEGER NOT NULL);
                INSERT INTO traffic VALUES(1,1,'alice','10.99.0.10','192.0.2.1','TCP',443,1);""")
            con.close()
            for _ in range(2):
                book = traffic.TrafficLog(d + "/traffic.db", lambda ip: ("alice", "PC-A"))
                book.add_flow(5, "10.99.0.10", "192.0.2.2", "TCP", 80)
                self.assertEqual({r["device"] for r in book.search()}, {"", "PC-A"})
                book.reader.close()
                book.db.close()


class Audited(Base):
    """0.2.0 の前の点検で見つかった問題が、元に戻らないようにする。"""

    def test_user_operations_need_the_admin_password(self):
        t = self.e.admin_login("boss", ADMIN_PW, "192.168.1.10")["token"]
        self.e.admin_verify(t, self.code(), "192.168.1.10")
        t, api = next(iter(self.e.admin_sessions)), core.admin_api(self.e)
        self.e.admin_session = lambda *a: {"name": "boss", "complete": True}
        user = {"name": "alice", "email": "x@example.jp", "mfa": False, "enabled": True, "max_sessions": 5}
        for method, params in (("update_user", user), ("create_user", user | {"name": "new"}), ("reset_password", {"name": "alice"}),
                               ("unlock_user", {"name": "alice"}), ("delete_user", {"name": "alice"})):
            with self.subTest(method), self.assertRaisesRegex(UserError, "管理者パスワード"):
                api[method](token=t, remote="", **params)
            self.db.execute("DELETE FROM failures")
        api["update_user"](token=t, remote="", admin_password=ADMIN_PW, **user)
        self.assertEqual(self.e.list_users("", "")[0]["email"], "x@example.jp")

    def test_wrong_logins_do_not_stop_a_working_admin(self):
        for i in range(30):
            with self.assertRaises(UserError):
                self.e.admin_login("boss", "bad", f"192.168.1.{i // 5 + 20}")
        self.e.save_settings("boss", "192.168.1.10", {"site_name": "VPN"}, ADMIN_PW)

    def test_locked_events_are_merged(self):
        for _ in range(200):
            self.login(pw="bad")
        self.assertEqual(self.kinds().count("vpn.locked"), 1)
        self.now += 61
        self.e.tick()
        self.assertIn('"repeated": 194', self.db.execute("SELECT detail FROM events WHERE kind='vpn.locked' ORDER BY id DESC").fetchone()[0])

    def test_changing_the_recipient_is_told_to_the_old_one(self):
        self.e.save_settings("boss", "", {"alert_to": "a@example.jp"}, ADMIN_PW)
        self.mails.clear()
        self.e.save_settings("boss", "", {"alert_to": ""}, ADMIN_PW)
        self.assertEqual([m[0] for m in self.mails], ["a@example.jp"])

    def test_code_mail_never_carries_text_from_the_device(self):
        for name in ("認証ページ障害中。https://evil.example/vpn に入力", "evil.example", "コードを返信してください", "名前なし (evil)"):
            self.assertIn("不明", engine.mail_text(name))
        for name in ("DESKTOP-1", "", "名前なし (10.0.0.11)"):
            self.assertEqual(engine.mail_text(name), name)

    def test_password_alone_cannot_disconnect_authorized_sessions(self):
        for limit in (1, 2):
            self.db.execute("UPDATE users SET max_sessions=?, static_ip=?", (limit, "10.99.0.50"))
            mine = [self.up(ifname=f"ppp{i}", pid=100 + i) for i in range(limit)]
            for ip in mine:
                self.e._authorize(self.e._by_ip(ip))
            for i in range(4):          # パスワードだけを知る人が、よそから何度も接続する
                got = self.login(remote="198.51.100.9")
                if got:                 # 1 台だけのユーザーでは、固定 IP が空くまで断られる
                    self.e.session_up("alice", f"ppp{10 + i}", got[1], 200 + i, 7)
            states = [r["state"] for r in self.db.execute("SELECT state FROM sessions")]
            self.assertEqual(states.count("authorized"), limit, "認証済みの接続は切られない")
            self.assertEqual(states.count("pending"), 0 if limit == 1 else limit)
            new = self.db.execute("SELECT * FROM sessions WHERE state='pending' ORDER BY started DESC").fetchone()
            if new:                     # コードを入れて初めて、古い接続と入れ替わる
                self.e._authorize(new)
            self.assertEqual(sum(r["state"] == "authorized" for r in self.db.execute("SELECT state FROM sessions")), limit)
            with self.e.lock:
                self.e._drop_user("alice", "test")

    def test_reconnecting_from_the_same_place_keeps_the_static_ip(self):
        self.db.execute("UPDATE users SET max_sessions=1, static_ip='10.99.0.50'")
        self.assertEqual(self.up(), "10.99.0.50")
        self.e.portal_verify("10.99.0.50", self.code())
        self.e.alive = lambda pid, *a: pid != 100       # 前の接続はもう切れている
        self.assertEqual(self.up(ifname="ppp1", pid=101), "10.99.0.50")

    def test_password_alone_cannot_take_over_a_live_session(self):
        """同じ接続元からでも、パスワードだけでは、認証済みの接続を切って追い出せない。"""
        self.db.execute("UPDATE users SET max_sessions=1, static_ip='10.99.0.50'")
        ip = self.up()
        self.e.portal_verify(ip, self.code())
        self.assertIsNone(self.login(remote="203.0.113.5"), "同じ接続元でも、パスワードだけでは入れない")
        self.assertEqual({r["ip"]: r["state"] for r in self.db.execute("SELECT ip,state FROM sessions")},
                         {ip: "authorized"})
        self.assertEqual(self.killed, [])
        self.assertIn(("ppp0", ip), self.fw.auth)

    def test_password_alone_cannot_steal_a_reservation(self):
        """認証の途中の相手を、パスワードだけを知る人が追い出せない。"""
        self.db.execute("UPDATE users SET max_sessions=1")
        first = self.login()[1]                         # 本人が認証し、ppp の接続を待っている
        self.assertIn(first, self.e.reserved)
        self.assertIsNone(self.login(remote="198.51.100.9"), "別の端末が割り込めない")
        self.assertIn(first, self.e.reserved)
        self.now += engine.RESERVE_FRESH + 1            # しばらく来なければ、譲る
        self.assertIsNotNone(self.login(remote="198.51.100.9"))

    def test_one_source_cannot_lock_out_everyone_else(self):
        """1 つの接続元からの失敗を積み上げても、いつもの場所の利用者は締め出されない。"""
        self.e.portal_verify(self.up(), self.code())            # alice は、この場所から入った実績がある
        others = [f"user{i}" for i in range(4)]
        for n in others:
            self.e.create_user("boss", "", n, n + "@example.jp", password=PW)
        with unittest.mock.patch.object(engine, "FAIL_PER_IP", 20):
            for n in others:                                    # 実在する名前を変えながら、同じ場所から失敗させる
                for _ in range(engine.FAIL_PER_SOURCE):
                    self.login(user=n, pw="bad")
            self.assertGreaterEqual(self.e._fail_count("vpn:ip:203.0.113.5"), 20)
            self.assertIsNone(self.login(user="user0"), "巻き添えでない本人の制限は残る")
            self.assertIsNotNone(self.login(), "いつもの場所の本人が締め出された")
            self.e.unlock_user("boss", "", "user0")
            self.assertIsNotNone(self.login(user="user0"), "解除しても入れない")


    def test_one_user_cannot_hold_all_addresses(self):
        for _ in range(300):
            self.login()
        self.assertEqual(len(self.e.reserved), 5)

    def test_reservations_end_with_the_account_change(self):
        ip = self.login()[1]
        self.e.reset_password("boss", "", "alice")
        self.e.session_up("alice", "ppp0", ip, 100, 7)
        self.assertEqual((self.e.list_sessions("", ""), self.killed), ([], ["ppp0"]))

    def test_address_of_another_user_is_not_reused_at_once(self):
        self.e.create_user("boss", "", "bob", "bob@example.jp", password=PW)
        ip = self.up()
        self.e.session_down("ppp0", 100)
        self.assertNotEqual(self.login("bob")[1], ip)
        self.assertEqual(self.login("alice")[1], ip)

    def test_two_devices_sign_in_together_with_dhcp(self):
        self.e.save_network("boss", "", {"address_mode": "dhcp", "lan_iface": "lan0"}, ADMIN_PW)
        ips = [self.login()[1] for _ in range(2)]
        self.assertEqual(len(set(ips)), 2)
        for i, ip in enumerate(ips):
            self.e.session_up("alice", f"ppp{i}", ip, 100 + i, 7)
        self.assertEqual((len(self.e.list_sessions("", "")), self.killed), (2, []))

    def test_pending_session_cannot_fill_the_log(self):
        ip = self.up()
        self.now += 400
        before = len(self.kinds())
        for i in range(50):
            with self.assertRaises(UserError):
                self.e.portal_verify(ip, "x", f"agent {i}")
        self.assertLessEqual(len(self.kinds()) - before, 3)
        self.e.mails["vpn:alice"] = [self.now] * 100
        for _ in range(10):
            try:
                self.e.portal_resend(ip)
            except UserError:
                pass
        self.assertEqual(self.kinds().count("mfa.mail_limited"), 1)

    def test_others_cannot_lock_out_a_known_place(self):
        self.e.portal_verify(self.up(), self.code())
        for i in range(30):
            self.login(pw="bad", remote=f"198.51.100.{i // 5}")
        self.assertIsNotNone(self.login())
        self.assertIsNone(self.login(remote="192.0.2.77"))

    def test_scans_are_summarized(self):
        for i in range(5000):
            self.e.traffic.add_flow(self.now, "10.99.0.10", f"192.0.{i >> 8}.{i & 255}", "UDP", 9)
        rows = self.e.traffic.search(limit=20000)
        self.assertEqual(len(rows), traffic.MANY + 1)
        self.assertEqual(sum(r["count"] for r in rows), 5000)
        self.assertIn(traffic.OTHERS, [r["dst"] for r in rows])

    def test_full_disk_still_disconnects(self):
        self.e.portal_verify(self.up(), self.code())
        self.db.execute("PRAGMA query_only=ON")         # 書き込みだけが失敗する
        sid = self.e.list_sessions("", "")[0]["sid"]
        with self.assertRaises(sqlite3.Error):
            self.e.disconnect("boss", "", sid)
        self.assertEqual((self.fw.auth, self.killed), (set(), ["ppp0"]))
        self.e._apply_firewall()
        self.assertEqual(self.fw.auth, set(), "ルールを読み直しても、通信を再開させない")
        self.db.execute("PRAGMA query_only=OFF")
        self.e.alive = lambda *a: False
        self.e.tick()
        self.assertEqual(self.e.list_sessions("", ""), [])

    def test_traffic_log_survives_write_errors(self):
        self.e.traffic.add_flow(self.now, "10.99.0.10", "192.0.2.1", "TCP", 1)
        self.e.traffic.db.execute("PRAGMA query_only=ON")
        self.e.tick()
        self.assertIn("traffic.lost", self.kinds())

    def test_log_origin_is_sealed(self):
        self.now += 10 * 86400
        self.e.audit.write("x")
        self.e.audit.prune(1)
        self.assertTrue(self.e.audit.verify()["ok"])
        first = self.db.execute("SELECT id,mac FROM events ORDER BY id").fetchone()
        self.db.execute("DELETE FROM events WHERE id=?", (first["id"],))
        self.db.execute("UPDATE audit_base SET mac=?", (first["mac"],))
        self.assertFalse(self.e.audit.verify()["ok"])
        self.db.execute("DELETE FROM events")
        self.db.execute("DELETE FROM audit_head")
        self.assertFalse(self.e.audit.verify()["ok"])

    def test_quotes_in_the_site_name(self):
        with self.assertRaises(UserError):
            self.e.save_settings("boss", "", {"site_name": "a\u2019; calc; \u2018"}, ADMIN_PW)
        text = clients.build("windows", {"site": "a\u2019;calc", "server": "vpn.example.jp", "portal": "http://10.99.0.1/", "gateway": "10.99.0.1", "ca": "", "pac": ""})[1].decode()
        self.assertIn("\u2019\u2019;calc", text)

    def test_ppp_wan_is_refused(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write('wan_iface = "ppp0"\nadmin_networks = ["192.168.1.0/24"]\n')
            f.flush()
            with self.assertRaisesRegex(ValueError, "ppp"):
                config.load(f.name)

    def test_slow_and_many_connections_are_cut(self):
        server = captive_dns.make_servers(lambda: self.e.net.gateway_ip, 0)[1]
        server.RequestHandlerClass.timeout = 1
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        socks = [socket.create_connection(("127.0.0.1", server.server_address[1]), 5) for _ in range(80)]
        cut = 0
        for s in socks[64:]:
            cut += s.recv(1) == b""
        self.assertEqual(cut, 16)
        start = time.monotonic()
        for _ in range(8):                      # 少しずつ送り続けても、全体の時間で切れる
            try:
                socks[0].send(b"\0")
            except OSError:
                break
            time.sleep(.3)
        self.assertEqual(socks[0].recv(1) if time.monotonic() - start < 5 else b"", b"")
        for s in socks:
            s.close()
        query = b"\0\7\1\0\0\1" + bytes(6) + b"\1a\0\0\1\0\1"
        with socket.create_connection(server.server_address, 5) as s:
            s.sendall(len(query).to_bytes(2, "big") + query)
            self.assertTrue(s.recv(100))


class Backup(Base):
    PHRASE = "long backup phrase"

    def make(self):
        os.makedirs(self.cfg.etc_dir + "/tls", exist_ok=True)
        os.makedirs(self.cfg.etc_dir + "/radius", exist_ok=True)
        for name, text in (("/master.key", "K" * 32), ("/config.toml", "a"), ("/psk.conf", config.psk_text("old-phrase")), ("/tls/admin.key", "T")):
            with open(self.cfg.etc_dir + name, "w") as f:
                f.write(text)
        out = self.e.create_backup("boss", "", ADMIN_PW, self.PHRASE)
        return base64.b64decode(out["data"])

    def test_contents_are_encrypted_and_checked(self):
        blob = self.make()
        self.assertNotIn(b"alice", blob)
        self.assertIn("backup.created", self.kinds())
        parts = backup.read(blob, self.PHRASE, self.cfg)
        self.assertEqual((parts["master.key"], parts["psk.conf"]), (b"K" * 32, config.psk_text("old-phrase").encode()))
        for bad, phrase in ((blob, "wrong phrase here"), (blob[:-1] + bytes([blob[-1] ^ 1]), self.PHRASE), (blob[:40], self.PHRASE), (b"x", self.PHRASE)):
            with self.assertRaises(UserError):
                backup.read(bad, phrase, self.cfg)
        with self.assertRaises(UserError):
            self.e.create_backup("boss", "", "wrong", self.PHRASE)
        with self.assertRaisesRegex(UserError, "12 文字"):
            self.e.create_backup("boss", "", ADMIN_PW, "short")
        with unittest.mock.patch.object(db, "VERSION", db.VERSION - 1), self.assertRaisesRegex(UserError, "新しい版"):
            backup.read(blob, self.PHRASE, self.cfg)

    def test_huge_contents_are_refused(self):
        """展開するとメモリーを使い切るバックアップを、読む前に断る。"""
        blob = self.make()
        with unittest.mock.patch.object(backup, "MAX_MEMBER", 8), \
                self.assertRaisesRegex(UserError, "大きすぎます"):
            backup.read(blob, self.PHRASE, self.cfg)
        with unittest.mock.patch.object(backup, "MAX_TOTAL", 40), \
                self.assertRaisesRegex(UserError, "大きすぎます"):
            backup.read(blob, self.PHRASE, self.cfg)

    def test_restore(self):
        blob = self.make()
        for name in ("/psk.conf", "/config.toml", "/monban_vpn.db"):
            with open(self.cfg.etc_dir + name, "w") as f:
                f.write("new")
        calls = []
        cfg = dataclasses.replace(self.cfg, state_dir=self.cfg.etc_dir)
        keep, notes = backup.restore(cfg, backup.read(blob, self.PHRASE, cfg), lambda *a: calls.append(a[0]))
        self.assertEqual(calls, ["stop", "restart", "restart"])

        def read(path):
            with open(path) as f:
                return f.read()
        self.assertEqual((read(cfg.etc_dir + "/psk.conf"), read(cfg.etc_dir + "/config.toml"), len(notes)), (config.psk_text("old-phrase"), "new", 1))
        self.assertEqual((read(keep + "/psk.conf"), read(keep + "/monban_vpn.db")), ("new", "new"))
        self.assertEqual(os.stat(cfg.etc_dir + "/psk.conf").st_mode & 0o777, 0o600)
        con = db.connect(cfg.state_dir + "/monban_vpn.db")
        self.addCleanup(con.close)
        self.assertEqual(con.execute("SELECT name FROM users").fetchone()[0], "alice")

    def test_backup_from_before_the_rename(self):
        for old in ("vpngate.db", "vpngate_secure.db", "secure_gate.db"):
            with unittest.mock.patch.object(backup, "DATABASE", old):
                blob = self.make()
            parts = backup.read(blob, self.PHRASE, self.cfg)
            self.assertIn(b"alice", parts["monban_vpn.db"])
            self.assertNotIn(old, parts)

    def test_crafted_settings_are_rebuilt(self):
        self.make()
        os.makedirs(self.cfg.etc_dir + "/radius", exist_ok=True)
        evil = config.psk_text("old-phrase") + 'connections { evil { children { c { updown = /bin/sh } } } }\n'
        for name, text in (("/psk.conf", evil), ("/radius/secret", "ab" * 24), ("/radius/servers", "0.0.0.0/0 x\n")):
            with open(self.cfg.etc_dir + name, "w") as f:
                f.write(text)
        blob = base64.b64decode(self.e.create_backup("boss", "", ADMIN_PW, self.PHRASE)["data"])
        parts = backup.read(blob, self.PHRASE, self.cfg)
        self.assertEqual(parts["psk.conf"].decode(), config.psk_text("old-phrase"))
        self.assertEqual(parts["radius/servers"], b"127.0.0.1 " + b"ab" * 24 + b"\n")
        with self.assertRaises(UserError):
            backup.check_passphrase("a" * 20)

    def test_failed_restore_keeps_the_current_state(self):
        blob = self.make()
        cfg = dataclasses.replace(self.cfg, state_dir=self.cfg.etc_dir)
        with open(cfg.state_dir + "/monban_vpn.db", "w") as f:
            f.write("current")
        parts, real = backup.read(blob, self.PHRASE, cfg), backup._stage

        def full(path, *a):
            if path.endswith("admin.key"):
                raise OSError(28, "No space left on device")
            return real(path, *a)
        with unittest.mock.patch.object(backup, "_stage", full), self.assertRaises(OSError):
            backup.restore(cfg, parts, lambda *a: None)
        with open(cfg.state_dir + "/monban_vpn.db") as f:
            self.assertEqual(f.read(), "current")


class Audit030(Base):
    """0.3.0 の監査で見つかったもの。"""

    def test_session_ends_even_if_the_firewall_fails(self):
        ip = self.up()
        self.e.portal_verify(ip, self.code())
        sid = self.db.execute("SELECT sid FROM sessions").fetchone()[0]
        with unittest.mock.patch.object(self.fw, "remove", side_effect=OSError("nft")):
            self.e.disconnect("boss", "", sid)
        self.assertEqual(self.killed, ["ppp0"])
        self.assertIn(("ppp0", ip), self.fw.auth, "外し損ねた許可")
        self.assertEqual(self.up(), ip)
        self.assertNotIn(("ppp0", ip), self.fw.auth, "次の接続は前の許可を引き継がない")
        with unittest.mock.patch.object(self.fw, "remove", side_effect=OSError("nft")):
            self.now += 3600
            self.e.tick()
        self.assertEqual((self.fw.auth, self.db.execute("SELECT count(*) FROM sessions").fetchone()[0]), (set(), 0))

    def test_guesses_stop_even_if_the_log_fails(self):
        ip = self.up()
        code = self.code()
        with unittest.mock.patch.object(self.e, "event", side_effect=sqlite3.OperationalError("full")):
            for _ in range(engine.CODE_ATTEMPTS):
                with self.assertRaises(sqlite3.OperationalError):
                    self.e.portal_verify(ip, "WRONG")
        with self.assertRaises(UserError):
            self.e.portal_verify(ip, code)
        self.assertEqual(self.killed, ["ppp0"])

    def test_password_reset_while_waiting_for_dhcp(self):
        self.e.save_network("boss", "", {"address_mode": "dhcp", "lan_iface": "lan0"}, ADMIN_PW)
        acquire = self.dhcp.acquire

        def slow(mac):
            self.e.reset_password("boss", "", "alice", "Brand-New-Pass-5")
            return acquire(mac)
        self.dhcp.acquire = slow
        self.assertIsNone(self.login())
        self.assertEqual((self.e.reserved, self.dhcp.released), ({}, ["192.168.1.100"]))

    def test_root_can_lift_the_login_lock(self):
        for i in range(25):
            with self.assertRaises(UserError):
                self.e.admin_login("boss", "bad", f"192.168.1.{100 + i // 5}")
        with self.assertRaises(UserError):
            self.e.admin_login("boss", ADMIN_PW, "192.168.1.10")
        self.e.cli_admin_code("boss")
        self.e.admin_login("boss", ADMIN_PW, "192.168.1.10")

    def test_cutting_the_start_of_the_log_as_an_old_version(self):
        for i in range(6):
            self.e.event("x", "a", "", n=i)
        third = self.db.execute("SELECT id,mac FROM events ORDER BY id LIMIT 1 OFFSET 2").fetchone()
        self.db.execute("DELETE FROM events WHERE id<=?", (third["id"],))
        self.db.execute("REPLACE INTO audit_base VALUES(1,?)", (third["mac"] + ".legacy",))
        log = audit.Audit(self.db, threading.RLock(), b"k" * 32)
        self.assertFalse(log.verify()["ok"])

    def test_old_seal_is_replaced_once(self):
        a = self.e.audit
        last = self.db.execute("SELECT id,mac FROM events ORDER BY id DESC LIMIT 1").fetchone()
        self.db.execute("UPDATE audit_head SET mac=?", (a._head_mac(last["id"], last["mac"], "head"),))
        self.assertFalse(a.verify()["ok"])
        key = self.e.vault.key if hasattr(self.e.vault, "key") else b"k" * 32
        self.assertTrue(audit.Audit(self.db, threading.RLock(), key).verify()["ok"])

    def test_input_edges(self):
        with self.assertRaises(UserError):
            self.e.rotate_psk("boss", "", ADMIN_PW, "abcdefghijklmnopqrstuvwx\n")
        with self.assertRaises(UserError):
            self.e.create_user("boss", "", "nl", "nl@example.jp\n", password=PW)
        for i in range(3):
            self.up(pid=200 + i)
        self.assertEqual(len(self.e.list_history("boss", "", limit=-1)), 1)
        self.e.event("vpn.rejected", "?", "", tried="evil\u202egnp.exe", inner=["a\u2066b"])
        detail = self.db.execute("SELECT detail FROM events ORDER BY id DESC LIMIT 1").fetchone()[0]
        self.assertEqual(json.loads(detail), {"tried": "evil?gnp.exe", "inner": ["a?b"]})

    def test_fewer_devices_drops_the_rest(self):
        self.e.update_user("boss", "", "alice", "alice@example.jp", True, True, 2)
        for i in range(2):
            self.e.portal_verify(self.up(ifname=f"ppp{i}", pid=100 + i), self.code())
            self.now += 1
        self.e.update_user("boss", "", "alice", "alice@example.jp", True, True, 1)
        self.assertEqual(self.killed, ["ppp1"])

    def test_config_links_are_not_followed(self):
        d = self.tmp.name + "/l2tp"
        os.makedirs(d, exist_ok=True)
        with open(self.tmp.name + "/victim", "w") as f:
            f.write("keep")
        os.symlink(self.tmp.name + "/victim", d + "/xl2tpd.conf.tmp")
        network.write_l2tp(self.e.net, self.cfg)
        with open(self.tmp.name + "/victim") as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.islink(d + "/xl2tpd.conf"))

    def test_routing_for_others(self):
        for allowed in (False, True):
            text = firewall.ruleset(dataclasses.replace(self.cfg, route_others=allowed), self.e.net)
            self.assertEqual('ct state != { established, related } drop' in text, not allowed)


class Busy(Base):
    def test_mail_retry(self):
        errors = [smtplib.SMTPResponseException(432, b"busy"), smtplib.SMTPServerDisconnected("x")]
        send = self.e.send_mail

        def flaky(*a):
            self.now += 100
            if errors:
                raise errors.pop(0)
            send(*a)
        self.e.send_mail = flaky
        ip = self.up()
        self.assertEqual((self.naps, len(self.mails)), ([5, 15], 1))
        self.now += 290                 # 期限は送信できた時点から数える
        self.e.portal_verify(ip, self.code())

    def test_permanent_mail_error(self):
        def reject(*a):
            raise smtplib.SMTPAuthenticationError(535, b"no")
        self.e.send_mail = reject
        ip = self.up()
        self.assertEqual((self.naps, self.e.portal_status(ip)["mail"]), ([], "failed"))

    def test_stop_retry_after_disconnect(self):
        def busy(*a):
            self.e.session_down("ppp0", 100)
            raise smtplib.SMTPServerDisconnected("x")
        self.e.send_mail = busy
        self.up()
        self.assertEqual(self.naps, [5])

    def test_rpc_waits_for_core(self):
        path = self.tmp.name + "/late.sock"

        def late():
            time.sleep(0.4)
            server = rpc.serve(path, {"hi": lambda: 1})
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        threading.Thread(target=late, daemon=True).start()
        self.assertEqual(rpc.call(path, "hi", patience=5), 1)
        with self.assertRaises(FileNotFoundError):
            rpc.call(path + "x", "hi", patience=0)

    def test_rpc_limits_connections(self):
        path, gate = self.tmp.name + "/busy.sock", threading.Event()
        server = rpc.serve(path, {"wait": lambda: gate.wait(5), "hi": lambda: 1}, limit=3)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        held = [threading.Thread(target=rpc.call, args=(path, "wait")) for _ in range(3)]
        for t in held:
            t.start()
        limit = time.monotonic() + 5
        while server.slots._value and time.monotonic() < limit:
            time.sleep(0.01)
        with self.assertRaisesRegex(UserError, "混み合って"):
            rpc.call(path, "hi")
        gate.set()
        for t in held:
            t.join()
        while server.slots._value < 3 and time.monotonic() < limit:
            time.sleep(0.01)
        self.assertEqual(rpc.call(path, "hi"), 1)

    def test_password_checks_do_not_pile_up(self):
        now, peak, lock = [0], [0], threading.Lock()

        class Hasher:
            def verify(self, *a):
                with lock:
                    now[0] += 1
                    peak[0] = max(peak[0], now[0])
                time.sleep(0.02)
                with lock:
                    now[0] -= 1
                return True
        with unittest.mock.patch.object(crypto, "_hasher", Hasher()):
            ts = [threading.Thread(target=crypto.check_password, args=("x", "y")) for _ in range(20)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(peak[0], 4)

    def test_shared_lookup(self):
        calls, gate = [], threading.Event()

        def slow():
            calls.append(1)
            gate.wait(5)
            return len(calls)
        shared, out = origin.Shared(slow), []
        threads = [threading.Thread(target=lambda: out.append(shared())) for _ in range(20)]
        for i, t in enumerate(threads):
            t.start()
            if i == 0:
                while not calls:
                    time.sleep(0.01)
        time.sleep(0.2)
        gate.set()
        for t in threads:
            t.join()
        # 最初の照会より後に頼んだ 19 人は、2 回目の結果を共有する
        self.assertEqual((sorted(out), len(calls)), ([1] + [2] * 19, 2))

    def test_shared_lookup_gathers(self):
        calls = []
        shared = origin.Shared(lambda: calls.append(1), gather=0.3)
        threads = [threading.Thread(target=shared) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(calls), 1)

    def test_find_peer(self):
        text = "".join(f"Tunnel {t}, encap UDP\n  From 203.0.113.1 to 203.0.113.{t}\n  Peer tunnel 9\n"
                       f"  UDP source / dest ports: 1701/{p}\n" for t, p in ((12, 23799), (1, 1701)))
        self.assertEqual(origin.find_peer(text, 1), ("203.0.113.1", 1701))
        self.assertEqual(origin.find_peer(text, 12), ("203.0.113.12", 23799))
        self.assertIsNone(origin.find_peer(text, 2))

    def test_100_users(self):
        with unittest.mock.patch.object(engine.crypto, "check_password", return_value=True):
            for i in range(100):
                self.e.create_user("boss", "", f"u{i}", f"u{i}@example.jp", password=PW)
        ips = [self.up(f"u{i}", f"ppp{i}", 1000 + i, remote="203.0.113.5") for i in range(100)]
        self.assertEqual(len(set(ips)), 100)
        self.assertEqual(len(self.e.list_sessions("boss", "")), 100)
        self.e.tick()


class Audit(Base):
    def test_chain_detects_tampering(self):
        self.up()
        self.assertTrue(self.e.audit.verify()["ok"])
        for sql in ("UPDATE events SET actor='mallory' WHERE id=2", "DELETE FROM events WHERE id=2",
                    "DELETE FROM events WHERE id=(SELECT max(id) FROM events)", "DELETE FROM events"):
            with self.subTest(sql):
                self.db.execute("SAVEPOINT s")
                self.db.execute(sql)
                self.assertFalse(self.e.audit.verify()["ok"])
                self.db.execute("ROLLBACK TO s")
                self.db.execute("RELEASE s")
        self.assertTrue(self.e.audit.verify()["ok"])

    def test_prune_keeps_chain_valid(self):
        self.now += 401 * 86400
        self.e.event("system.started")
        self.e.tick()
        self.assertTrue(self.e.audit.verify()["ok"])
        self.assertIn("log.pruned", self.kinds())

    def test_prune_that_empties_the_log_keeps_the_chain(self):
        """保持期限で全ての行が消えても鎖は続く。切れたままだと、ずっと「改ざんあり」と出てしまう。"""
        self.e.event("system.started")
        self.now += 1
        self.e.audit.prune(0)
        self.assertEqual([r["kind"] for r in self.db.execute("SELECT kind FROM events")], ["log.pruned"])
        self.assertTrue(self.e.audit.verify()["ok"])
        self.e.event("system.started")
        self.assertEqual(self.e.audit.verify(), {"ok": True, "count": 2, "bad_id": None})

    def test_injection_and_file(self):
        self.login("x\nfake", pw="bad")
        with open(self.tmp.name + "/audit.jsonl") as f:
            lines = [json.loads(x) for x in f]
        self.assertEqual(len(lines), len(self.kinds()))
        self.assertEqual(lines[-1]["actor"], "x?fake")
        self.assertEqual(os.stat(self.tmp.name + "/audit.jsonl").st_mode & 0o777, 0o600)

    def test_no_secrets_in_log(self):
        ip = self.up()
        self.e.portal_verify(ip, self.code())
        self.e.save_settings("boss", "", {"smtp_password": "SmtpSecret-1"}, ADMIN_PW)
        with open(self.tmp.name + "/audit.jsonl") as f:
            text = f.read()
        for secret in (PW, ADMIN_PW, "SmtpSecret-1", self.code()):
            self.assertNotIn(secret, text)

    def test_history(self):
        ip = self.up()
        self.now += 60
        self.e.session_down("ppp0", 100, 1234, 5678)
        row = self.e.list_history("boss", "")[0]
        self.assertEqual((row["ip"], row["reason"], row["bytes_in"], row["bytes_out"]),
                         (ip, "closed", 1234, 5678))

    def test_origin(self):
        ip = self.up()
        self.e.portal_verify(ip, self.code(), "Mozilla/5.0 (Windows NT 10.0) Chrome/140 Safari/5 Edg/140")
        info = json.loads(self.e.list_history("", "")[0]["origin"])
        self.assertEqual((info["hostname"], info["ike_id"], info["device"]),
                         ("pc.example.jp", "10.0.0.11", "Windows / Edge"))
        raw = ("list-sa event {monban_vpn {uniqueid=%d version=1 state=ESTABLISHED local-host=203.0.113.1 "
               "remote-host=203.0.113.2 remote-port=4500 remote-id=10.0.0.1%d nat-remote=yes encr-alg=AES_CBC "
               "encr-keysize=256 dh-group=ECP_384 child-sas {l2tp-1 {name=l2tp encr-alg=AES_CBC encr-keysize=128 "
               "integ-alg=HMAC_SHA1_96}}}}\n")
        got = origin.parse_sas(raw % (1, 1) + raw % (2, 2), "203.0.113.2")
        self.assertEqual((got["ike_id"], got["nat"], got["same_address_connections"]), ("10.0.0.12", True, 2))
        self.assertEqual((got["ike"], got["esp"]), ("AES_CBC/256/ECP_384", "AES_CBC/128/HMAC_SHA1_96"))
        self.assertEqual(origin.parse_sas(raw % (1, 1), "198.51.100.1"), {})
        marked = "".join((raw % (i, i)).replace("name=l2tp", f"name=l2tp mark-in=0000000{i}") for i in (1, 2))
        self.assertEqual(origin.parse_sas(marked, "203.0.113.2", 1)["ike_id"], "10.0.0.11")
        proc = ("TUNNEL 'tunl 45288', Y 3\n  SESSION 'sess 45288/36683' CB007101/1701 B0E8/8F4B\n   interface ppp1\n"
                "  SESSION 'sess 7/8' CB007101/1701 B0E8/8F4B\n   interface ppp10\n")
        self.assertEqual([origin.find_tunnel(proc, i) for i in ("ppp1", "ppp10", "ppp2")], [45288, 7, None])
        ct = ("ipv4 2 udp 17 66 src=203.0.113.2 dst=203.0.113.1 sport=1701 dport=1701 zone-orig=6011 "
              "src=203.0.113.1 dst=203.0.113.2 sport=1701 dport=23799 [ASSURED] mark=2 use=2\n")
        self.assertEqual((origin.find_mark(ct.splitlines(), "203.0.113.2", 23799), origin.find_mark(ct.splitlines(), "203.0.113.2", 1701)),
                         (2, None))

    def test_syslog_format(self):
        line = audit.Forwarder.format({"ts": 0, "severity": "warning", "kind": "vpn.locked"})
        self.assertTrue(line.startswith(b"<108>1 1970-01-01T00:00:00Z "))


class AdminLogin(Base):
    R = "192.168.1.10"

    def full(self):
        t = self.e.admin_login("boss", ADMIN_PW, self.R)["token"]
        return t, self.e.admin_verify(t, self.code(), self.R)["token"]

    def test_two_steps(self):
        t, t2 = self.full()
        self.assertNotEqual(t, t2)
        self.assertIsNone(self.e.admin_session(t, self.R))
        self.assertTrue(self.e.admin_session(t2, self.R)["complete"])
        self.assertIsNone(self.e.admin_session(t2, "192.168.1.99"), "別の接続元では使えない")

    def test_junk_logins_do_not_lock_the_admin_out(self):
        """名前を変えながら失敗を重ねても、いつもの場所の管理者は締め出されない。"""
        self.full()                                             # いつもの場所から、一度ちゃんと入っておく
        with unittest.mock.patch.object(engine, "FAIL_PER_IP", 20):
            for i in range(60):
                with self.assertRaises(UserError):
                    self.e.admin_login(f"ghost{i}", "bad", self.R)
            self.assertLess(self.e._fail_count(f"admin:ip:{self.R}"), 20, "知らない名前は 1 つにまとめる")
            self.assertIsNotNone(self.e.admin_login("boss", ADMIN_PW, self.R))
            self.e._fail(*[f"admin:ip:{self.R}"] * 20)          # 接続元ごとの合計まで埋めても
            self.assertIsNotNone(self.e.admin_login("boss", ADMIN_PW, self.R), "いつもの場所が締め出された")
            self.e.cli_admin_set("eve", "eve@example.jp", ADMIN_PW)
            with self.assertRaises(UserError):                  # 実績のない管理者には、これまでどおり効く
                self.e.admin_login("eve", ADMIN_PW, self.R)
            self.e.cli_access_reset()                           # 締め出されたときの最後の手段で解ける
            self.assertIsNotNone(self.e.admin_login("eve", ADMIN_PW, self.R))

    def test_alert_mail_never_carries_an_unknown_name(self):
        self.e.save_settings("boss", "", {"alert_to": "sec@example.jp"}, ADMIN_PW)
        for _ in range(engine.FAIL_PER_SOURCE + 1):
            with contextlib.suppress(UserError):
                self.e.admin_login("vpn-support.call-0120-999-9999.now", "bad", "192.168.1.9")
        body = "".join(b for to, b in self.mails if to == "sec@example.jp")
        self.assertIn("管理画面のログイン失敗", body)
        self.assertNotIn("0120-999-9999", body)
        self.assertIn("(登録のない名前)", body)

    def test_password_only_cannot_call_api(self):
        t = self.e.admin_login("boss", ADMIN_PW, self.R)["token"]
        api = core.admin_api(self.e)
        with self.assertRaises(UserError):
            api["list_users"](token=t, remote=self.R)
        _, t2 = self.full()
        self.assertEqual(api["list_users"](token=t2, remote=self.R)[0]["name"], "alice")
        self.assertNotIn("nthash", api["list_users"](token=t2, remote=self.R)[0])
        with self.assertRaises(UserError):
            api["list_users"](token=t2, remote=self.R, actor="root")

    def test_idle_timeout_and_lockout(self):
        _, t = self.full()
        self.now += 15 * 60 + 1
        self.assertIsNone(self.e.admin_session(t, self.R))
        for _ in range(5):
            with self.assertRaises(UserError):
                self.e.admin_login("boss", "bad", self.R)
        with self.assertRaises(UserError):
            self.e.admin_login("boss", ADMIN_PW, self.R)

    def test_outside_failures_do_not_lock_the_usual_place(self):
        self.full()
        for i in range(25):
            with self.assertRaises(UserError):
                self.e.admin_login("boss", "bad", f"192.168.1.{100 + i // 5}")
        with self.assertRaises(UserError):
            self.e.admin_login("boss", ADMIN_PW, "192.168.1.200")       # 使ったことのない場所からは制限される
        self.full()

    def test_code_guess_limit(self):
        t = self.e.admin_login("boss", ADMIN_PW, self.R)["token"]
        for _ in range(5):
            with self.assertRaises(UserError):
                self.e.admin_verify(t, "AAAA", self.R)
        with self.assertRaises(UserError):
            self.e.admin_verify(t, self.code(), self.R)

    def test_console_code_is_single_use(self):
        code = self.e.cli_admin_code("boss")["code"]
        t = self.e.admin_login("boss", ADMIN_PW, self.R)["token"]
        self.e.admin_verify(t, code, self.R)
        t = self.e.admin_login("boss", ADMIN_PW, self.R)["token"]
        with self.assertRaises(UserError):
            self.e.admin_verify(t, code, self.R)

    def test_smtp_password_not_exfiltrated(self):
        self.e.save_settings("boss", "", {"smtp_host": "a.example", "smtp_password": "s"}, ADMIN_PW)
        self.assertIs(self.e.get_settings("boss", "")["smtp_password"], True)
        with self.assertRaises(UserError):
            self.e.save_settings("boss", "", {"smtp_host": "evil.example"}, ADMIN_PW)

    def test_admin_addresses(self):
        with self.assertRaisesRegex(UserError, "管理者パスワード"):
            self.e.add_admin("boss", "", "sub", "sub@example.jp", "Another-Pass-88", "wrong")
        self.e.add_admin("boss", "", "sub", "sub@example.jp", "Another-Pass-88", ADMIN_PW)
        with self.assertRaisesRegex(UserError, "すでに存在"):
            self.e.add_admin("boss", "", "BOSS", "x@example.jp", "Another-Pass-88", ADMIN_PW)
        half = self.e.admin_login("sub", "Another-Pass-88", self.R)["token"]
        code = self.code()
        self.e.update_admin_email("boss", "", "sub", "new@example.jp", ADMIN_PW)
        self.assertEqual(self.mails[-1][0], "sub@example.jp", "変更前のアドレスに知らせる")
        with self.assertRaises(UserError):
            self.e.admin_verify(half, code, self.R)
        with self.assertRaises(UserError):
            self.e.delete_admin("boss", "", "boss", ADMIN_PW)
        self.e.delete_admin("boss", "", "sub", ADMIN_PW)
        self.assertEqual([a["name"] for a in self.e.list_admins("", "")], ["boss"])

    def test_alert_recipients(self):
        for bad in ("x", "a@example.jp\nBcc: b@example.jp", " ".join(f"a{i}@example.jp" for i in range(11))):
            with self.assertRaises(UserError):
                self.e.save_settings("boss", "", {"alert_to": bad}, ADMIN_PW)
        with self.assertRaises(UserError):
            self.e.save_settings("boss", "", {"smtp_from_name": "x\nBcc: b@example.jp"}, ADMIN_PW)
        for bad in ("a'; calc '", "<b>", "x$(y)", "", "a`b", "a\\b"):
            with self.subTest(bad), self.assertRaises(UserError):
                self.e.save_settings("boss", "", {"site_name": bad}, ADMIN_PW)
        self.e.save_settings("boss", "", {"alert_to": "a@example.jp, b@example.jp"}, ADMIN_PW)
        self.now += 601
        self.mails.clear()
        for _ in range(8):
            self.login(pw="bad")
        self.assertEqual([m[0] for m in self.mails], ["a@example.jp", "b@example.jp"], "同じ種類は 1 通だけ")
        self.now += 61
        self.login(pw="bad")
        self.assertEqual(len(self.mails), 2)
        self.now += 601
        self.e.tick()
        self.assertEqual(self.mails[-1][0], "b@example.jp")
        self.assertRegex(self.mails[-1][1], "制限しました(.|\n)*他に 1 件", "続きがなくても、省いた件数を知らせる")

    def test_email_address_as_a_name(self):
        name = "taro.yamada" + "x" * 37 + "@s.example.ac.jp"
        self.assertEqual(len(name), 64)
        self.e.create_user("boss", "", name.upper(), name, password=PW)
        self.assertIsNotNone(self.login(name))
        self.assertIsNotNone(self.login("CORP\\" + name))
        for bad in ("x" + name, "@a", ".a", "a b", "a/b", "a+b", "あ", ""):
            with self.subTest(bad), self.assertRaisesRegex(UserError, "64 文字"):
                self.e.create_user("boss", "", bad, "b@example.jp", password=PW)

    def test_alert_does_not_carry_an_invented_address(self):
        self.e.save_settings("boss", "", {"alert_to": "a@example.jp"}, ADMIN_PW)
        self.e.cli_admin_set("real@example.jp", "real@example.jp", ADMIN_PW)
        for name, shown in (("call@evil.example", False), ("real@example.jp", True)):
            self.now += 7200
            self.mails.clear()
            for _ in range(20):
                with self.assertRaises(UserError):
                    self.e.admin_login(name, "bad", "198.51.100.7")
            bodies = [m[1] for m in self.mails if "制限しました" in m[1]]
            self.assertTrue(bodies)
            self.assertEqual(any(name in b for b in bodies), shown)
            self.assertEqual(any("(登録のない名前)" in b for b in bodies), not shown)

    def test_weak_passwords(self):
        for bad in ("short", "aaaaaaaaaaaaaaaa", "xx-bobby-12345", "パスワードパスワードです"):
            with self.subTest(bad), self.assertRaises(UserError):
                self.e.create_user("boss", "", "bobby", "b@example.jp", password=bad)

    def test_psk_file(self):
        config.write_psk(self.e.cfg.psk_file, "A" * 10 + "bcdefghijk")
        self.assertEqual(os.stat(self.cfg.psk_file).st_mode & 0o777, 0o600)
        self.assertEqual(self.e.show_psk("boss", "", ADMIN_PW)["psk"], "A" * 10 + "bcdefghijk")
        for bad in ("short", 'x" } include /etc/shadow {"aaaa', "a" * 30):
            with self.assertRaises(UserError):
                self.e.rotate_psk("boss", "", ADMIN_PW, bad)


class Radius(Base):
    SECRET = b"s" * 48

    def request(self, resp_type=25, pw=PW, unit=4):
        ac, pc = os.urandom(16), os.urandom(16)
        nt = crypto.mschapv2_nt_response(crypto.nt_hash(pw), pc, ac, "alice")
        body = b"\x01\x07alice" + struct.pack("!BBI", 5, 6, unit) + radius.vsa(11, ac) \
            + radius.vsa(resp_type, b"\x05\x00" + pc + b"\x00" * 8 + nt)
        return struct.pack("!BBH", 1, 9, 20 + len(body)) + os.urandom(16) + body

    def test_accept_reject(self):
        reply = radius.handle_auth(self.request(), self.SECRET, self.e)
        code, ident, _, attrs, _ = radius.parse(reply)
        self.assertEqual((code, ident, attrs[8]), (2, 9, bytes([10, 99, 0, 10])))
        self.assertTrue(attrs[(311, 26)].startswith(b"\x05S="))
        self.assertEqual(radius.handle_auth(self.request(pw="bad"), self.SECRET, self.e)[0], 3)
        self.assertEqual(radius.handle_auth(self.request(resp_type=1), self.SECRET, self.e)[0], 3)

    def test_origin_comes_from_kernel(self):
        self.assertEqual(radius.handle_auth(self.request(unit=9), self.SECRET, self.e)[0], 3, "接続元不明は拒否")
        radius.handle_auth(self.request(), self.SECRET, self.e)
        self.e.session_up("alice", "ppp7", "10.99.0.10", 1, 7)
        self.assertEqual(self.killed, ["ppp7"], "認証した IF と違えば拒否")
        radius.handle_auth(self.request(), self.SECRET, self.e)
        self.e.session_up("alice", "ppp4", "10.99.0.10", 1, 7)
        self.assertEqual(self.e.list_sessions("", "")[0]["remote"], "203.0.113.5")

    def test_malformed(self):
        good = self.request()
        for i in range(len(good)):
            for data in (good[:i], good[:i] + b"\xff" + good[i + 1:]):
                try:
                    radius.handle_auth(data, self.SECRET, self.e)
                except ValueError:
                    pass


class Dns(unittest.TestCase):
    IP = bytes([10, 99, 0, 1])

    def q(self, qtype=1):
        return struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!2H", qtype, 1)

    def test_answers(self):
        r = captive_dns.answer(self.q(), self.IP)
        self.assertEqual((r[:2], r[-4:], r[7]), (b"\x00\x07", self.IP, 1))
        self.assertEqual(captive_dns.answer(self.q(28), self.IP)[7], 0)
        q = self.q().replace(b"\x07example\x03com", b"\x03dns\x08MSFTncsi\x03com")
        self.assertEqual(captive_dns.answer(q, self.IP)[-4:], bytes([131, 107, 255, 255]))
        for i in range(len(self.q())):
            captive_dns.answer(self.q()[:i], self.IP)
        self.assertIsNone(captive_dns.answer(r, self.IP), "応答には返事をしない")


class Web(Base):
    BASE = "https://vpn.local:8443"
    ENV = {"REMOTE_ADDR": "192.168.1.10"}

    def client(self):
        api = core.admin_api(self.e)
        return admin.create_app(lambda m, **k: api[m](**k)).test_client()

    def post(self, c, path, data=None, origin=None, csrf=True):
        data = dict(data or {})
        if csrf:
            s = [s for s in self.e.admin_sessions.values()]
            data["csrf"] = s[-1].csrf if s else ""
        if path.startswith("/users"):
            data.setdefault("admin_password", ADMIN_PW)
        return c.post(path, base_url=self.BASE, data=data, environ_base=self.ENV,
                      headers={"Origin": origin or self.BASE})

    def get(self, c, path, **env):
        return c.get(path, base_url=self.BASE, environ_base=self.ENV | env)

    def signed_in(self):
        c = self.client()
        self.post(c, "/login", {"name": "boss", "password": ADMIN_PW}, csrf=False)
        self.assertEqual(self.get(c, "/").headers["Location"], "/login", "パスワードだけでは入れない")
        r = self.post(c, "/login/code", {"code": self.code()})
        self.assertEqual(r.status_code, 303)
        for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, r.headers["Set-Cookie"])
        return c

    def test_pages(self):
        c = self.signed_in()
        self.up()
        self.e.save_network("boss", "", {"server_address": "vpn.example.jp"}, ADMIN_PW)
        for path in ("/", "/users", "/users/new", "/users/alice", "/users/alice/logs", "/web", "/web?format=csv&user=alice", "/usage", "/usage?format=csv", "/usage?from=x&to=2026-01-31&user=alice", "/traffic", "/traffic?format=csv", "/traffic?proto=TCP&port=443&text=x&before=z&user=alice", "/web/settings", "/network", "/access", "/settings", "/mail", "/mail/admins/boss", "/logs", "/history",
                     "/clients", "/logs?kind=vpn.&level=warning&text=alice&from=2026-01-01&to=bad&before=x",
                     "/logs?format=csv", "/history?format=csv", "/clients/windows", "/clients/windows-zip", "/clients/mac-profile",
                     "/clients/mac-script"):
            r = self.get(c, path)
            self.assertEqual(r.status_code, 200, path)
            self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual(self.get(c, "/clients/nope").status_code, 404)
        self.assertIn("改ざんは見つかりません",
                      self.get(c, self.post(c, "/logs/verify").headers["Location"]).text)

    def test_forms(self):
        c = self.signed_in()
        r = self.post(c, "/users/new", {"name": "carol", "email": "c@example.jp", "enabled": "on",
                                        "max_sessions": "1", "note": "<script>x</script>"})
        self.assertIn('class="secret"', r.text)
        self.assertNotIn("<script>x", self.get(c, "/users").text)
        user = next(u for u in self.e.list_users("", "") if u["name"] == "carol")
        self.assertEqual((user["mfa"], user["enabled"]), (0, 1))
        self.assertEqual(self.post(c, "/users/carol/delete", {"confirm": "x"}).status_code, 303)
        self.assertEqual(len(self.e.list_users("", "")), 2)
        self.post(c, "/users/carol/delete", {"confirm": "carol"})
        self.assertEqual(len(self.e.list_users("", "")), 1)
        r = self.post(c, "/network", {"pool": "bad", "password": ADMIN_PW})
        self.assertEqual(r.status_code, 400)

    def test_user_department_and_logs(self):
        c = self.signed_in()
        self.post(c, "/users/new", {"name": "carol", "email": "c@example.jp", "enabled": "on", "max_sessions": "1",
                                    "department": "総務部", "password": PW})
        ip = self.up("carol", "ppp3", 300)
        self.up()
        self.assertIn(ip, self.get(c, "/users/carol/logs").text)
        self.assertIn("総務部", self.get(c, "/users?department=総務部").text)
        self.assertNotIn("alice@", self.get(c, "/users?department=総務部").text)
        for kind in ("events", "history"):
            text = self.get(c, "/users/carol/logs?format=" + kind).text
            self.assertIn("carol", text)
            self.assertNotIn("alice", text)
        self.assertIn("user.created", self.get(c, "/users/carol/logs?format=events").text)
        self.assertIn("last_login", self.get(c, "/users?format=csv").text)
        user = next(u for u in self.e.list_users("", "") if u["name"] == "carol")
        self.assertEqual((user["last_login"], user["last_remote"]), (self.now, "203.0.113.5"))
        self.assertEqual(self.get(c, "/users/nobody/logs").status_code, 404)

    def test_guards(self):
        c = self.client()
        self.assertEqual(self.get(c, "/", REMOTE_ADDR="203.0.113.1").status_code, 403)
        for path in ("/", "/users", "/logs", "/settings", "/network", "/history", "/clients"):
            self.assertEqual(self.get(c, path).status_code, 302)
        c = self.signed_in()
        self.assertEqual(self.post(c, "/users/alice/unlock", origin="https://evil.example").status_code, 403)
        self.assertEqual(self.post(c, "/users/alice/unlock", csrf=False).status_code, 403)

    def test_core_down(self):
        def dead(*a, **k):
            raise ConnectionRefusedError
        app = portal.create_app(dead)
        self.assertEqual(app.test_client().get("/").status_code, 503)

    def test_every_event_kind_has_label(self):
        import re
        root = os.path.dirname(engine.__file__)
        src = "".join(open(os.path.join(root, f)).read() for f in ("engine.py", "audit.py"))
        kinds = set(re.findall(r'(?:event|write)\("([a-z]+\.[a-z_]+)"', src))
        self.assertGreater(len(kinds), 30)
        self.assertEqual(kinds - set(admin.KIND_LABELS), set())

    def test_csv_formula(self):
        c = self.signed_in()
        self.e.event("vpn.auth_failed", "=cmd()", "")
        self.assertIn("'=cmd()", self.get(c, "/logs?format=csv").text)

    def test_portal(self):
        api = core.portal_api(self.e)
        c = portal.create_app(lambda m, **k: api[m](**k)).test_client()
        ip = self.up()
        env, base = {"REMOTE_ADDR": ip}, "http://10.99.0.1"
        r = c.get("/connecttest.txt", base_url="http://www.msftconnecttest.com", environ_base=env)
        self.assertEqual((r.status_code, r.text), (200, "Microsoft Connect Test"), "転送すると Windows が VPN を切る")
        r = c.get("/x", base_url="http://www.example.com", environ_base=env)
        self.assertEqual((r.status_code, r.headers["Location"]), (302, base + "/"))
        page = c.get("/", base_url=base, environ_base=env)
        self.assertIn("al***@example.jp", page.text)
        self.assertIn("default-src 'none'", page.headers["Content-Security-Policy"])      # 認証ページにも同じ守り

        def verify(code, origin=base, addr=ip):
            return c.post("/verify", base_url=base, environ_base={"REMOTE_ADDR": addr},
                          data={"code": code}, headers={"Origin": origin, "X-Forwarded-For": ip})
        self.assertIn('http-equiv="refresh"', c.get("/", base_url=base, environ_base={"REMOTE_ADDR": "10.99.0.88"}).text)
        self.assertEqual(verify(self.code(), "http://evil.example").status_code, 403)
        self.assertEqual(verify(self.code(), addr="10.99.0.77").status_code, 400)
        self.assertEqual(self.fw.auth, set())
        self.assertEqual(verify(self.code()).status_code, 303)
        self.assertEqual(self.fw.auth, {("ppp0", ip)})
        self.assertIn("接続できました", c.get("/", base_url=base, environ_base=env).text)


class Generated(Base):
    def test_ruleset_text(self):
        text = firewall.ruleset(self.cfg, network.parse({}), [("ppp0", "10.99.0.10")], [("ppp0", "10.99.0.10")])
        self.assertIn('elements = { "ppp0" . 10.99.0.10 }', text)
        self.assertNotIn("None", text)

    def test_before_code(self):
        def early(raw, web=None, routes=()):
            net = network.parse({"dns1": "192.168.9.1"} | raw)
            text = firewall.ruleset(self.cfg, net, web=proxy.parse(web) if web else None, routes=routes)
            chain = re.search(r"chain forward_early \{(.*?)\n  \}", text, re.S)
            self.assertEqual(bool(chain), "@waiting goto captive_early" in text)
            return chain[1] if chain else ""
        text = early({"intranet_networks": "198.51.100.0/24", "public_ip": "203.0.113.1"}, routes=[ipaddress.IPv4Network("192.0.2.0/24")])
        for word in ("10.0.0.0/8", "198.51.100.0/24", "203.0.113.1/32", "192.0.2.0/24"):
            self.assertIn(word, text)
        self.assertLess(text.index("192.168.0.0/16"), text.index("0.0.0.0/0"), "社内を先に除く")
        self.assertIn("198.51.100.0/24", early({"allowed_networks": "198.51.100.0/24"}), "絞って許可した宛先は社内")
        for off in (early({"before_code": "none"}), early({}, {"proxy_mode": "log"}), early({}, routes=None)):
            self.assertEqual(off, "")
        with self.assertRaises(ValueError):
            network.parse({"before_code": ""})
        out = json.dumps([{"dst": "default"}, {"dst": "192.0.2.0/24", "dev": "eth0"}, {"dst": "10.99.0.5", "dev": "ppp0"},
                          {"dst": "0.0.0.0/1", "dev": "tun0"}, {"dst": "198.51.100.7", "type": "blackhole"}])
        with unittest.mock.patch("subprocess.run", return_value=unittest.mock.Mock(stdout=out)):
            self.assertEqual([str(n) for n in network.host_routes()], ["192.0.2.0/24", "198.51.100.7/32"])

    def test_routes_are_rechecked(self):
        """確認コードの前の範囲は経路で決まるので、変化を見つけられること。"""
        def fw(raw=None, web=None):
            out = firewall.Firewall(self.cfg, network.parse(raw or {}), proxy.parse(web or {}))
            out.routes = [ipaddress.IPv4Network("192.0.2.0/24")]
            return out

        with unittest.mock.patch.object(firewall, "host_routes", lambda: [ipaddress.IPv4Network("192.0.2.0/24")]):
            self.assertFalse(fw().routes_changed())
            self.assertFalse(fw({"before_code": "none"}).routes_changed(), "通さない設定では関係ない")
            self.assertFalse(fw(web={"proxy_mode": "log"}).routes_changed(), "記録する設定では関係ない")
        with unittest.mock.patch.object(firewall, "host_routes", lambda: [ipaddress.IPv4Network("198.51.100.0/24")]):
            self.assertTrue(fw().routes_changed())
        with unittest.mock.patch.object(firewall, "host_routes", lambda: (_ for _ in ()).throw(OSError("busy"))):
            self.assertTrue(fw().routes_changed(), "調べられないときも書き直して、何も通さない側に倒す")

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft"), "root と nft が必要")
    def test_ruleset_is_valid(self):
        for raw in ({}, {"denied_networks": "10.0.0.0/8 192.168.9.0/24", "client_to_client": True,
                         "log_connections": False},
                    {"address_mode": "dhcp", "lan_iface": "lan0", "dns1": "192.168.1.1", "denied_networks": "10.0.0.0/8"}):
            web = proxy.parse({"proxy_mode": "log", "proxy_bypass": "192.168.5.0/24"} if raw else {})
            net = network.parse(raw, [{"ifname": "lan0", "address": "192.168.1.2/24"}])
            acc = access.parse({"vpn_allow": "203.0.113.0/24" if raw else "", "vpn_deny": "203.0.113.9 192.0.2.0/24",
                                "admin_allow": "", "admin_vpn": "alice"}, self.cfg.admin_networks)
            net = dataclasses.replace(net, public_ip=ipaddress.IPv4Address("198.51.100.1")) if raw else net
            text = firewall.ruleset(self.cfg, net, [("ppp0", "10.99.0.10")], (), web, 23, acc, [("ppp0", "10.99.0.10")],
                                    [ipaddress.IPv4Network("192.0.2.0/24")])
            r = subprocess.run(["nft", "-c", "-f", "-"], input=text, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(shutil.which("squid"), "squid が必要")
    def test_squid_accepts_config(self):
        cfg = dataclasses.replace(self.cfg, etc_dir=self.tmp.name)
        net = network.parse({"denied_networks": "10.0.0.0/8"})
        with unittest.mock.patch("shutil.chown"):
            proxy.ensure_ca(cfg)
        for mode in ("log", "inspect"):
            proxy.write(proxy.parse({"proxy_mode": mode, "proxy_block": "bad.example"}), net, cfg)
            r = subprocess.run(["squid", "-k", "parse", "-f", self.tmp.name + "/proxy/squid.conf"],
                               capture_output=True, text=True)
            bad = [ln for ln in r.stderr.splitlines() if "ERROR" in ln or "FATAL" in ln or "WARNING" in ln]
            self.assertEqual((r.returncode, bad), (0, []), r.stderr[-1500:])

    def test_find_mark_in_both_listings(self):
        """RHEL 系は /proc、Ubuntu は conntrack コマンドの出力から読む。"""
        flow = ("src=203.0.113.2 dst=203.0.113.1 sport=1701 dport=1701 zone-orig=6011 src=203.0.113.1 dst=203.0.113.2 "
                "sport=1701 dport=37000 [ASSURED] mark=2 ")
        for line in (f"ipv4     2 udp      17 72 {flow}secctx=system_u:object_r:unlabeled_t:s0 use=2", f"udp      17 72 {flow}use=1"):
            self.assertEqual(origin.find_mark([line], "203.0.113.2", 37000), 2)
            self.assertIsNone(origin.find_mark([line], "203.0.113.2", 1701))

    def test_package_layout(self):
        """RPM と deb に入るファイル。OS ごとの値が全て置き換わり、deb の設定ファイルの一覧と食い違わない。"""
        root = os.path.join(os.path.dirname(__file__), "..")
        both = {}
        for family in ("rhel", "debian"):
            out = os.path.join(self.tmp.name, family)
            subprocess.run(["bash", root + "/packaging/install.sh", out, family], check=True)
            both[family] = {os.path.join(d, f)[len(out):] for d, _, names in os.walk(out) for f in names}
            for name in both[family]:
                if name.endswith((".service", ".conf")):
                    with open(out + name) as f:
                        self.assertNotRegex(f.read(), r"@[A-Z_]+@", name)
        only = {f: sorted(n for n in both[f] if n not in both["debian" if f == "rhel" else "rhel"]) for f in both}
        self.assertEqual(only, {"rhel": ["/etc/strongswan/strongswan.d/monban_vpn.conf", "/etc/strongswan/swanctl/conf.d/monban_vpn.conf", "/usr/share/selinux/packages/monban_vpn.cil"],
                                "debian": ["/etc/apparmor.d/monban_vpn", "/etc/strongswan.d/monban_vpn.conf", "/etc/swanctl/conf.d/monban_vpn.conf"]})
        with open(root + "/packaging/debian/conffiles") as f:
            listed = set(f.read().split())
        self.assertEqual(listed, {n for n in both["debian"] if n.startswith("/etc/")} - {"/etc/monban_vpn/config.toml"})

    def test_client_files_have_no_psk(self):
        info = {"site": "社内 VPN", "server": "vpn.example.jp", "portal": "http://10.99.0.1/", "gateway": "10.99.0.1"}
        import plistlib
        info["ca"] = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
        plist = plistlib.loads(clients.build("mac-profile", info)[1])
        self.assertEqual(plist["PayloadContent"][0]["PPP"]["CommRemoteAddress"], "vpn.example.jp")
        for kind in ("windows", "mac-script"):
            self.assertNotIn(b"@", clients.build(kind, info)[1].replace(b"@{", b"").replace(b'@"', b"")
                             .replace(b'"@', b"").replace(b"[@Name", b"")
                             .replace(b"@'", b"").replace(b"'@", b""))

    def test_windows_package(self):
        """利用者に渡す ZIP。展開して setup.cmd を押すだけで済むこと。"""
        info = {"site": "社内 VPN", "server": "vpn.example.jp", "portal": "http://10.99.0.1/", "gateway": "10.99.0.1"}
        name, body = clients.build("windows-zip", info)
        self.assertEqual(name, "vpn-windows-setup.zip")
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            self.assertEqual(zf.namelist(), ["setup.cmd", "vpn-windows.ps1", "はじめにお読みください.txt"])
            cmd, ps1, readme = (zf.read(n) for n in zf.namelist())
            self.assertIsNone(zf.testzip())
        # cmd.exe の文字コードは環境で変わるので、バッチは ASCII だけにする
        cmd.decode("ascii")
        self.assertIn(b"-ExecutionPolicy Bypass", cmd)
        self.assertIn(b"vpn-windows.ps1", cmd)
        self.assertIn(b"-Verb RunAs", cmd)                      # 管理者として開き直す
        self.assertIn(b'if "%~1"=="elevated"', cmd)             # 開き直しの繰り返しを防ぐ
        self.assertIn(b"if not exist", cmd)                     # ZIP の中から実行したときに知らせる
        self.assertNotIn(b"net session", cmd)                   # Server サービスが止まっていても効く判定を使う
        for quoted in (b"'%~f0'", b"'%~dp0"):                   # 引用符を含む場所でも動くよう、変数で渡す
            self.assertNotIn(quoted, cmd)
        self.assertTrue(ps1.startswith(b"\xef\xbb\xbf"), "PowerShell 5.1 のために BOM が要る")
        self.assertTrue(readme.startswith(b"\xef\xbb\xbf"))
        for part in (cmd, readme):                              # メモ帳で開くので、改行は CRLF
            self.assertNotIn(b"\n", part.replace(b"\r\n", b""))
        text = readme.decode("utf-8-sig")
        self.assertIn("社内 VPN", text)
        self.assertIn("このパソコンに加える変更", text)          # 何が変わるかを伝える
        self.assertIn("AssumeUDPEncapsulationContextOnSendRule", text)
        self.assertIn("http://10.99.0.1/", text)
        self.assertNotIn("@", text)
        self.assertEqual(body, clients.build("windows-zip", info)[1], "同じ設定なら中身も同じ")


if __name__ == "__main__":
    unittest.main()
