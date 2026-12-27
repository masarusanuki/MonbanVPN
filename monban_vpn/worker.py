"""gunicorn のワーカー。要求を送り終えない接続を切り、少数の相手に全スレッドを占有させない。"""
from __future__ import annotations

import io
import socket
import threading
from typing import Any

from gunicorn.workers.gthread import ThreadWorker

DEADLINE = 15           # TLS の開始から本文の受信まで (秒)
MAX_BODY = 64 * 1024    # admin.py の MAX_CONTENT_LENGTH と同じ


class Worker(ThreadWorker):
    def handle(self, conn: Any) -> Any:
        # SSLSocket.shutdown は受信中のスレッドと競合するので、元のソケットの操作で切る
        def expire() -> None:
            try:
                socket.socket.shutdown(conn.sock, socket.SHUT_RDWR)
            except OSError:
                pass
        conn.deadline = threading.Timer(DEADLINE, expire)
        conn.deadline.daemon = True
        conn.deadline.start()
        try:
            return super().handle(conn)
        finally:
            conn.deadline.cancel()

    def handle_request(self, req: Any, conn: Any) -> Any:
        data = req.body.read(MAX_BODY + 1)
        conn.deadline.cancel()
        req.body = io.BytesIO(data)
        keep = super().handle_request(req, conn)
        return keep and len(data) <= MAX_BODY      # 読み残しがある接続は使い回さない
