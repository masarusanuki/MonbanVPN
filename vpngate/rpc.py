"""core と Web/CLI/pppd フックの間の JSON over UNIX ソケット。

ソケットごとに呼べる操作を分ける。認証ページのプロセスが乗っ取られても
管理操作は呼べず、管理画面のプロセスもログイン済みトークンなしには何もできない。
"""
import json
import logging
import os
import shutil
import socket
import socketserver

from .engine import UserError

log = logging.getLogger("vpngate.rpc")
MAX = 1 << 20


def call(path, method, **params):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(40)
        s.connect(path)
        s.sendall(json.dumps({"method": method, "params": params}).encode() + b"\n")
        with s.makefile("rb") as f:
            reply = json.loads(f.readline(8 * MAX))
    if "error" in reply:
        raise UserError(reply["error"])
    return reply["result"]


def serve(path, methods, group=None):
    class Handler(socketserver.StreamRequestHandler):
        timeout = 10

        def handle(self):
            try:
                req = json.loads(self.rfile.readline(MAX))
                func = methods[req["method"]]
                out = {"result": func(**req["params"])}
            except UserError as e:
                out = {"error": str(e)}
            except OSError as e:
                log.warning("RPC 通信エラー: %s", e)
                return
            except Exception:
                log.exception("RPC 処理エラー")
                out = {"error": "内部エラーが発生しました。サーバーのログを確認してください"}
            try:
                self.wfile.write(json.dumps(out).encode() + b"\n")
            except OSError:
                pass

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        request_queue_size = 64

    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o177)
    try:
        server = Server(path, Handler)
    finally:
        os.umask(old)
    if group:
        shutil.chown(path, group=group)
        os.chmod(path, 0o660)
    return server
