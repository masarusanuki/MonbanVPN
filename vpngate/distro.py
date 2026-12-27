"""RHEL 系と Ubuntu の違い。OS ごとの値はここだけに置く (設置するファイルの違いは packaging/install.sh)。"""
import os

DEBIAN = os.path.exists("/etc/debian_version")

SWANCTL = "/etc/swanctl" if DEBIAN else "/etc/strongswan/swanctl"
PROXY_USER = "vpngate_secure_proxy"      # 標準の squid と分ける。同じ利用者だと、復号用の秘密鍵を読めてしまう
SQUID_LIB = "/usr/lib/squid" if DEBIAN else "/usr/lib64/squid"
# 使わない補助プログラム。遮断ルールで通信できず、Squid の起動が止まったままになる。RHEL 系にはこの機能がない
SQUID_CONF = "pinger_enable off\n" if DEBIAN else ""
KERNEL_MODULES = "apt install linux-image-generic" if DEBIAN else "dnf install kernel-modules-extra-$(uname -r)"
# 接続追跡のうち L2TP の行だけを出す。表は数万件になり得るので、認証を妨げないよう別のプロセスで絞り込む。
# Ubuntu のカーネルには /proc/net/nf_conntrack がない
L2TP_FLOWS = ("conntrack", "-L", "-p", "udp", "--reply-port-src", "1701") if DEBIAN else \
    ("sed", "-n", "/ sport=1701 /p", "/proc/net/nf_conntrack")
