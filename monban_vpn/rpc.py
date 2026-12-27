"""core と Web/CLI/pppd フックの間の JSON over UNIX ソケット。

ソケットごとに呼べる操作を分ける。認証ページのプロセスが乗っ取られても
管理操作は呼べず、管理画面のプロセスもログイン済みトークンなしには何もできない。
"""
from __future__ import annotations

import json
import os
import socket
import time

from .errors import UserError

TYPE_CHECKING = False       # typing を読み込まずに済ませる (接続のたびに起動する pppd のフックを軽くするため)
if TYPE_CHECKING:
    import socketserver
    from collections.abc import Callable, Mapping
    from typing import Any

MAX = 1 << 20


def _connect(path: str, patience: float) -> socket.socket:
    """patience 秒までは、混雑や core の再起動が済むのを待つ。"""
    limit = time.monotonic() + patience
    while True:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(40)
        try:
            s.connect(path)
            return s
        except (BlockingIOError, ConnectionRefusedError, FileNotFoundError):
            s.close()
            if time.monotonic() >= limit:
                raise
            time.sleep(0.2)


def call(path: str, method: str, patience: float = 2, **params: Any) -> Any:
    with _connect(path, patience) as s:
        try:
            s.sendall(json.dumps({"method": method, "params": params}).encode() + b"\n")
            with s.makefile("rb") as f:
                line = f.readline(256 * MAX)    # 相手は root の core。バックアップは大きくなる
        except ConnectionError:
            line = b""
    if not line:
        raise UserError("混み合っています。しばらくしてからやり直してください")
    reply = json.loads(line)
    if "error" in reply:
        raise UserError(reply["error"])
    return reply["result"]


def serve(path: str, methods: Mapping[str, Callable[..., Any]], group: str | None = None, limit: int | None = None,
          deadline: float = 10) -> socketserver.BaseServer:
    """limit は同時に受け付ける接続の数。権限の低いプロセスが、ほかのソケットまで止めるのを防ぐ。"""
    # 接続のたびに起動する pppd のフックを軽くするため、サーバー側だけで使うものはここで読み込む
    import logging
    import shutil
    import socketserver

    from . import limits
    log = logging.getLogger("monban_vpn.rpc")

    class Handler(socketserver.StreamRequestHandler):
        timeout = 10

        def handle(self) -> None:
            try:
                with limits.deadline(self.connection, deadline):
                    line = self.rfile.readline(MAX)
            except OSError:
                return
            try:
                try:
                    req = json.loads(line)
                    func = methods[req["method"]]
                except (ValueError, KeyError, TypeError, RecursionError):
                    log.warning("RPC の要求が不正です")
                    return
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

    class Server(limits.Slots, socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        request_queue_size = 512

    Server.limit = limit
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
