"""core の囲い (AppArmor / SELinux)。これまでの試験で余計な拒否がなく、奪われた core のつもりの試みは全て拒まれること。"""
import re

from lib import DEBIAN, finish, ok, sh

UNIT, PROBE = "/run/systemd/system/monban_vpn_probe.service", "/usr/libexec/monban_vpn/probe"
L2TP = "/run/monban_vpn/l2tp"
EVIL = "/var/lib/monban_vpn/evil.so"        # /run は、OS によっては実行禁止なので使わない


def denials():
    """白紙から設定した後に、囲いが拒んだ記録。SELinux は auditd があれば、そのファイルに出る。"""
    began = int(sh("stat -c %W /var/lib/monban_vpn/monban_vpn.db"))
    text = sh(f"journalctl -k --since @{began} --no-pager -o cat" + ("" if DEBIAN else "; cat /var/log/audit/audit.log 2>/dev/null"))
    found = []
    for line in text.splitlines():
        at = re.search(r"audit\((\d+)", line)
        if at and int(at[1]) >= began and (
                ('apparmor="DENIED"' in line and "monban_vpn_" in line)
                or ("avc:  denied" in line and "permissive=1" not in line and re.search("scontext=[^ ]*:monban_vpn_(core|l2tp)_t:", line))):
            found.append(line)
    return found


def run_as(service, change):
    """本物の unit を写し、change で変えて 1 回だけ動かす。出力を返す。"""
    with open(f"/usr/lib/systemd/system/{service}.service") as f:
        unit = f.read()
    unit = re.sub(r"(?m)^(Restart|Watchdog|OOMScore|Runtime|Conflicts|ExecStartPre|Type|SuccessExit|After|Wants).*\n", "", unit)
    unit = change(unit).replace("[Install]", "Type=oneshot\nTimeoutStartSec=60\n[Install]")
    with open(UNIT, "w") as f:
        f.write(unit)
    cursor = sh("journalctl -n0 --show-cursor").split("cursor: ")[1].strip()
    sh("systemctl daemon-reload; systemctl start monban_vpn_probe; journalctl --sync", 90)
    return sh(f"journalctl --no-pager -o cat --after-cursor='{cursor}' _SYSTEMD_UNIT=monban_vpn_probe.service")


def label(service):
    return sh(f"cat /proc/$(systemctl show -P MainPID {service})/attr/current").strip("\0\n ")


found = denials()
ok("これまでの試験で、囲いに拒まれたものはない", not found, found[:5])
for name in ("core", "l2tp"):
    now = label("monban_vpn_" + name)
    ok(name + " は囲いの中で動く", now == f"monban_vpn_{name} (enforce)" if DEBIAN else f":monban_vpn_{name}_t:" in now, now)
if not DEBIAN:
    ok("SELinux が有効", sh("getenforce") == "Enforcing")
    wrong = sh("restorecon -nvR /usr/libexec/monban_vpn /etc/monban_vpn /var/lib/monban_vpn /var/log/monban_vpn /run/monban_vpn /run/monban_vpn_ops.sock")
    ok("ファイルのラベルに狂いがない", not wrong, wrong[:500])

# 奪われた core。プログラムだけを差し替える
sh(f"install -m755 /root/e2e/probe.py {PROBE}; " + ("" if DEBIAN else f"chcon --reference=/usr/libexec/monban_vpn/core {PROBE}"))
out = run_as("monban_vpn_core", lambda u: u.replace("[Install]", f"BindReadOnlyPaths={PROBE}:/usr/libexec/monban_vpn/core\n[Install]"))
print(out)
bad, _, good = out.partition("必要なもの:")
tried = re.findall(r"(?m)^(.+)=(できた|できない)", bad)
for name, result in tried:
    ok("奪われた core にできない: " + name, result == "できない")
ok("試みを最後まで行った", len(tried) == 22, len(tried))
needed = re.findall(r"(?m)^(.+)=(できた|できない)", good)
ok("要る操作はできる", len(needed) == 4 and all(r == "できた" for _, r in needed), needed)

# 奪われた core が、pppd の設定にプログラムや部品を書いた場合。囲いを外すと成功することも確かめ、試験の空振りを防ぐ
plugin = sh("find /usr/lib/pppd /usr/lib64/pppd -name radius.so 2>/dev/null").split()[0]
sh(f"install -m755 {plugin} {EVIL}")
for confined in (False, True):
    for what, option, mark in (("プログラムを動かす", f"pty 'echo x > {L2TP}/evil.txt'", ""), ("用意した部品を読み込ませる", f"plugin {EVIL} nosuchoption", "Plugin")):
        sh(f"rm -f {L2TP}/evil.txt")

        def change(u, option=option, confined=confined):
            u = re.sub(r"(?m)^ExecStart=.*", f'ExecStart=/usr/sbin/pppd nodetach noauth {option}', u)
            if confined:
                return u
            # SELinux は、行を消すだけだと OS が用意した pppd の囲いに入るので、囲いのない種類を指定する
            u = re.sub(r"(?m)^AppArmorProfile=.*\n", "", u).replace("ExecStart=", "ExecStart=/usr/bin/env ")
            return re.sub(r"(?m)^SELinuxContext=.*", "SELinuxContext=-system_u:system_r:unconfined_service_t:s0", u)
        out = run_as("monban_vpn_l2tp", change)
        done = f"{EVIL} loaded" in out if mark else sh(f"ls {L2TP}/evil.txt").startswith("/run")
        ok(("奪われた core が、pppd の設定で" if confined else "(囲いなしなら成功する) pppd の設定で") + what + ("ことはできない" if confined else ""), done != confined, out[-300:])
sh(f"rm -f {UNIT} {PROBE} {L2TP}/evil.* {EVIL}; systemctl daemon-reload")
ok("試した後も core と l2tp は動いている", sh("systemctl is-active monban_vpn_core monban_vpn_l2tp").split() == ["active"] * 2)
finish()
