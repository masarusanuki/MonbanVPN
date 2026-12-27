"""壊れたパケットや細工した文字列を大量に当てて、落ちたり固まったりしないことを確かめる。

外から届くデータを解釈する部分だけを対象にする。種を固定しているので、失敗したら同じ入力で再現できる。
"""
import os
import random
import struct
import sys
import time
import unittest
from ipaddress import IPv4Address

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from monban_vpn import captive_dns, dhcp, network, origin, radius, traffic, wpad  # noqa: E402

SEED = int(os.environ.get("FUZZ_SEED", 20261227))
ROUNDS = int(os.environ.get("FUZZ_ROUNDS", 3000))
BUDGET = float(os.environ.get("FUZZ_SECONDS", 20))       # 1 つあたりの持ち時間 (秒)


def mutate(rng, base):
    """元のパケットを、現実にありそうな壊し方で壊す。"""
    data = bytearray(base)
    for _ in range(rng.randint(1, 6)):
        if not data:
            break
        how = rng.randint(0, 4)
        at = rng.randrange(len(data))
        if how == 0:
            data[at] ^= 1 << rng.randrange(8)
        elif how == 1:
            data[at] = rng.choice([0, 1, 127, 128, 255])
        elif how == 2:
            del data[at:at + rng.randint(1, 8)]
        elif how == 3:
            data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        else:
            data[at:] = bytes(rng.randrange(256) for _ in range(len(data) - at))
    return bytes(data)


class Fuzz(unittest.TestCase):
    """どの入力でも、例外は想定したものだけ。無限ループも、極端に遅い処理もないこと。"""

    EXPECTED = (ValueError, KeyError, IndexError, struct.error, UnicodeDecodeError)

    def hammer(self, name, call, samples, expected=()):
        rng = random.Random(f"{SEED}:{name}")
        allowed = self.EXPECTED + tuple(expected)
        began, worst, done = time.monotonic(), 0.0, 0
        for i in range(ROUNDS):
            data = mutate(rng, rng.choice(samples)) if i % 8 else bytes(rng.randrange(256) for _ in range(rng.randint(0, 600)))
            start = time.monotonic()
            try:
                call(data)
            except allowed:
                pass
            except Exception as e:                      # noqa: BLE001 — 想定外はここで落とす
                self.fail(f"{name}: {type(e).__name__}: {e}\n入力 = {data!r}")
            worst, done = max(worst, time.monotonic() - start), done + 1
            if time.monotonic() - began > BUDGET:
                break
        self.assertGreater(done, 200, f"{name}: 回数が少なすぎます")
        self.assertLess(worst, 1.0, f"{name}: 1 つの入力に {worst:.2f} 秒かかりました")

    def test_radius(self):
        good = radius.build(1, 7, bytes(16), [b"\x01\x05abc"], b"secret")
        self.hammer("radius.parse", radius.parse, [good, bytes(20), b""])

    def test_radius_auth(self):
        class Engine:
            def authenticate(self, *a, **k):
                raise AssertionError("壊れたパケットで認証まで進んではいけない")

        good = radius.build(1, 7, bytes(16), [b"\x01\x05abc"], b"secret")
        self.hammer("radius.handle_auth", lambda d: radius.handle_auth(d, b"secret", Engine()), [good],
                    expected=(AssertionError,))

    def test_dhcp(self):
        good = dhcp.build(1, 0x1234, b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02", [(53, b"\x01")])
        self.hammer("dhcp.parse", dhcp.parse, [good, bytes(300)])

    def test_traffic_packet(self):
        ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + IPv4Address("10.99.0.10").packed + IPv4Address("192.168.50.10").packed
        self.hammer("traffic.parse_packet", traffic.parse_packet, [ip + bytes([0, 80, 0, 80]) + bytes(12), ip])

    def test_traffic_netlink(self):
        # NFLOG の受信データはカーネルからしか来ない。エラー通知は OSError で上げ、receive が開き直す
        self.hammer("traffic.packets", lambda d: list(traffic.packets(d)), [bytes(40), bytes(16) + b"\x08\x00\x0b\x00" + bytes(4)],
                    expected=(OSError,))

    def test_captive_dns(self):
        query = bytes([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]) + b"\x03www\x07example\x03com\x00" + bytes([0, 1, 0, 1])
        self.hammer("captive_dns.answer", lambda d: captive_dns.answer(d, IPv4Address("10.99.0.1").packed), [query])

    def test_wpad(self):
        inform = dhcp.build(8, 1, b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02", [(55, b"\xfc")])
        net = network.parse({})
        self.hammer("wpad.answer", lambda d: wpad.answer(d, net), [inform, bytes(300)])

    def test_origin_hostname(self):
        body = bytes([0xC8, 0x02, 0, 20, 0, 0, 0, 0]) + bytes([0, 7, 0, 0]) + b"\x00\x08\x00\x00pc1"
        udp = bytes(8) + body
        ip = bytes([0x45, 0, 0, 60, 0, 0, 0, 0, 64, 17, 0, 0]) + bytes(4) + bytes(4) + udp
        self.hammer("origin.parse_hostname", origin.parse_hostname, [ip, udp, body])

    def test_origin_text(self):
        rng = random.Random(SEED)
        words = ["ppp0", "SESSION", "TUNNEL", "'sess 1/2'", "interface", "=", "\n", "\x00", "ÿ", "9" * 40, "-1"]
        for _ in range(400):
            text = "".join(rng.choice(words) for _ in range(rng.randint(0, 40)))
            for call in (lambda t: origin.find_tunnel(t, "ppp0"), lambda t: origin.find_peer(t, 1),
                         lambda t: origin.find_mark(t.splitlines(), "10.0.0.1", 500),
                         lambda t: origin.parse_sas(t, "10.0.0.1")):
                try:
                    call(text)
                except self.EXPECTED:
                    pass
                except Exception as e:                  # noqa: BLE001
                    self.fail(f"{call}: {type(e).__name__}: {e}\n入力 = {text!r}")

    def test_device_names(self):
        rng = random.Random(SEED + 1)
        for _ in range(500):
            raw = bytes(rng.randrange(256) for _ in range(rng.randint(0, 80)))
            name = origin.clean_name(raw)
            self.assertNotIn("\n", name)
            self.assertNotIn("\x00", name)
            self.assertLessEqual(len(name), 64, name)
            label = origin.label({"device_name": name, "hostname": name}, "10.0.0.1")
            self.assertNotIn("\n", label)


if __name__ == "__main__":
    unittest.main()
