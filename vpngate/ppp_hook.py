"""pppd の ip-up / ip-down から呼ばれ、core に通知する。

失敗しても何も許可されない (core が登録するまで nftables が全て遮断する)。
"""
import os
import sys

from . import config, rpc


def main():
    event, ifname = sys.argv[1], sys.argv[2]
    pid = int(os.environ.get("PPPD_PID") or os.getppid())
    sock = config.load().run_dir + "/root.sock"
    if event == "up":
        with open(f"/sys/class/net/{ifname}/ifindex") as f:
            ifindex = int(f.read())
        rpc.call(sock, "session_up", user=os.environ["PEERNAME"], ifname=ifname,
                 ip=os.environ["IPREMOTE"],
                 pid=pid, ifindex=ifindex)
    else:
        count = {k: int(os.environ[v]) for k, v in (("bytes_in", "BYTES_RCVD"), ("bytes_out", "BYTES_SENT"))
                 if os.environ.get(v, "").isdigit()}
        rpc.call(sock, "session_down", ifname=ifname, pid=pid, **count)


if __name__ == "__main__":
    main()
