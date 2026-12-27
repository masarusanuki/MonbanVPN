"""試験用の VM の中で、届いたスクリプトを root で実行する。VM を動かすコンテナの中からしか届かない。"""
import http.server
import subprocess


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.startswith("/put/"):
            with open(self.path[4:], "wb") as f:
                f.write(data)
            out = b""
        else:
            out = subprocess.run(["bash", "-c", data.decode()], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).stdout
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 2222), Handler).serve_forever()
