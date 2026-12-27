"""socketserver のスレッドを、少数の相手に使い尽くさせないための部品。"""
from __future__ import annotations

import contextlib
import socket
import socketserver
import threading
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:       # 一緒に継承する相手。実行時の継承関係は変えない
    class _Base(socketserver.ThreadingMixIn, socketserver.BaseServer):
        pass
else:
    _Base = object


class Slots(_Base):
    """socketserver.ThreadingMixIn より前に継承する。同時に処理する接続が limit を超えたら、すぐ切る。"""
    limit: int | None = None

    def __init__(self, *args: Any, **kw: Any) -> None:
        self.slots = threading.BoundedSemaphore(self.limit) if self.limit else None
        super().__init__(*args, **kw)

    def process_request(self, request: Any, client_address: Any) -> None:
        if self.slots and not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            if self.slots:
                self.slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            if self.slots:
                self.slots.release()


@contextlib.contextmanager
def deadline(sock: socket.socket, seconds: float) -> Iterator[None]:
    """受信 1 回ごとの待ち時間では、少しずつ送り続ける相手を切れない。全体の時間を決めて切る。"""
    def expire() -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
