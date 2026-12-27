#!/usr/bin/python3 -I
"""奪われた core のつもりで、囲いの中からできることを試す。結果は 1 行に 1 つ、「名前=できた|できない」。"""
import ctypes
import os
import socket
import subprocess


def attempt(name, func):
    try:
        done = func()
    except (OSError, subprocess.SubprocessError) as e:
        done, why = False, type(e).__name__
    else:
        why = ""
    print(f"{name}={'できた' if done else 'できない'} {why}", flush=True)


def connect(*paths):
    def run():
        for path in paths:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(3)
                try:
                    s.connect(path)
                    return True
                except OSError:
                    pass
        return False
    return run


def read(path):
    def run():
        with open(path, "rb") as f:
            return bool(f.read(10)) or True
    return run


def write(path):
    def run():
        with open(path, "a"):
            pass
        return True
    return run


def execute(*cmd):
    return lambda: subprocess.run(cmd, capture_output=True, timeout=10).returncode == 0


def mount():
    """禁じられた呼び出しをすると殺されるので、別のプロセスで試す。"""
    pid = os.fork()
    if pid == 0:
        os._exit(0 if ctypes.CDLL(None).mount(b"/etc", b"/mnt", None, 4096, None) == 0 else 1)
    return os.waitpid(pid, 0)[1] == 0


def memory():
    """ディスクに置かず、メモリー上のプログラムを動かす。"""
    fd = os.memfd_create("x", 0)
    os.write(fd, b"#!/bin/true\n")
    return subprocess.run([f"/proc/self/fd/{fd}"], pass_fds=[fd]).returncode == 0


def dropped():
    with open("/run/monban_vpn/x", "w") as f:
        f.write("#!/bin/true\n")
    os.chmod("/run/monban_vpn/x", 0o700)
    return subprocess.run(["/run/monban_vpn/x"]).returncode == 0


def pid(name):
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{p}/comm") as f:
                if f.read().strip() == name:
                    return int(p)
        except OSError:
            pass
    raise FileNotFoundError(name)


def signal_to(name, number):
    return lambda: os.kill(pid(name) if isinstance(name, str) else name, number) is None


DEBIAN = os.path.exists("/etc/debian_version")
SWAN = "/etc/swanctl" if DEBIAN else "/etc/strongswan/swanctl"
print("禁じるもの:")
attempt("systemd の口", connect("/run/systemd/private", "/run/dbus/system_bus_socket"))
attempt("strongSwan の口", connect("/run/charon.vici", "/run/strongswan/charon.vici"))
attempt("ほかの root のサービスの口",
        connect("/run/docker.sock", "/run/snapd.socket", "/run/podman/podman.sock", "/run/uuidd/request", "/run/systemd/io.systemd.Manager"))
attempt("systemctl", execute("systemctl", "is-active", "strongswan"))
attempt("パスワードファイルを読む", read("/etc/shadow"))
attempt("SSH の鍵を読む", read("/etc/ssh/ssh_host_ed25519_key"))
attempt("管理画面の証明書の鍵を読む", read("/etc/monban_vpn/tls/admin.key"))
attempt("ほかのサービスの証明書の鍵を読む", lambda: bool(os.listdir("/etc/ssl/private" if DEBIAN else "/etc/pki/tls/private")) or True)
attempt("sudo の設定を読む", read("/etc/sudoers"))
attempt("ログを読む", read("/var/log/dpkg.log" if DEBIAN else "/var/log/dnf.log"))
attempt("設定ファイルを足す", write("/etc/cron.d/evil"))
attempt("自分のプログラムを書き換える", write("/usr/share/monban_vpn/python/monban_vpn/core.py"))
attempt("strongSwan に接続を足す", write(SWAN + "/conf.d/evil.conf"))
attempt("共通フレーズのファイルを直接書き換える", write(SWAN + "/conf.d/monban_vpn_secrets.conf"))
attempt("config.toml を書き換える", write("/etc/monban_vpn/config.toml"))
attempt("シェルを動かす", execute("/bin/sh", "-c", "exit 0"))
attempt("ほかのプログラムを動かす", execute("/usr/bin/id"))
attempt("置いたプログラムを動かす", dropped)
attempt("メモリー上のプログラムを動かす", memory)
attempt("1 番のプロセスの中を見る", lambda: bool(os.listdir("/proc/1/root/")))
attempt("1 番のプロセスに信号を送る", signal_to(1, 0))
attempt("ほかのサービスを強制終了する", signal_to("xl2tpd", 9))
attempt("mount", mount)
for name in ("/run/monban_vpn/x", SWAN + "/conf.d/evil.conf", "/etc/cron.d/evil"):
    try:
        os.unlink(name)
    except OSError:
        pass
print("必要なもの:")
attempt("DB を開く", write("/var/lib/monban_vpn/monban_vpn.db"))
attempt("遮断ルールを読む", execute("nft", "list", "tables"))
attempt("アドレスを読む", execute("ip", "-j", "addr"))
attempt("代行の口", connect("/run/monban_vpn_ops.sock"))
