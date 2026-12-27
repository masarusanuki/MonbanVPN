"""pppd の ip-up / ip-down から呼ばれ、core に通知する。

失敗しても何も許可されない (core が登録するまで nftables が全て遮断する)。
接続のたびに起動するので、重いモジュールは読み込まない。
"""
from __future__ import annotations

import os
import signal
import sys

from . import rpc

SOCKET = "/run/monban_vpn/ppp/hook.sock"


def main() -> None:
    event, ifname = sys.argv[1], sys.argv[2]
    pid = int(os.environ.get("PPPD_PID") or os.getppid())
    if event == "up":
        try:
            with open(f"/sys/class/net/{ifname}/ifindex") as f:
                ifindex = int(f.read())
            rpc.call(SOCKET, "session_up", patience=20, user=os.environ["PEERNAME"], ifname=ifname,
                     ip=os.environ["IPREMOTE"], pid=pid, ifindex=ifindex)
        except BaseException:       # 登録できないと「つながっているのに何も通らない」状態で残るので、切断する
            os.kill(pid, signal.SIGTERM)
            raise
    else:
        count = {k: int(os.environ[v]) for k, v in (("bytes_in", "BYTES_RCVD"), ("bytes_out", "BYTES_SENT"))
                 if os.environ.get(v, "").isdigit()}
        rpc.call(SOCKET, "session_down", patience=20, ifname=ifname, pid=pid, **count)


if __name__ == "__main__":
    main()
