"""socketserver のスレッドを、少数の相手に使い尽くさせないための部品。"""
import contextlib
import socket
import threading


class Slots:
    """socketserver.ThreadingMixIn より前に継承する。同時に処理する接続が limit を超えたら、すぐ切る。"""
    limit = None

    def __init__(self, *args, **kw):
        self.slots = threading.BoundedSemaphore(self.limit) if self.limit else None
        super().__init__(*args, **kw)

    def process_request(self, request, client_address):
        if self.slots and not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            if self.slots:
                self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            if self.slots:
                self.slots.release()


@contextlib.contextmanager
def deadline(sock, seconds):
    """受信 1 回ごとの待ち時間では、少しずつ送り続ける相手を切れない。全体の時間を決めて切る。"""
    def expire():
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
