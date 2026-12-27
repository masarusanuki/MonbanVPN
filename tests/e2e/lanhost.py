"""LAN 側の擬似サーバー: HTTP (80), DNS (53), SMTPS (465, メールを /tmp/mail に保存), syslog (514/udp), UDP の反射 (443/444)"""
import http.server, os, socketserver, ssl, struct, sys, threading
LIMIT, busy = threading.Semaphore(int(os.environ.get("SMTP_LIMIT", 1000))), []       # 同時接続を制限するメールサーバーの再現
class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"x" * 5_000_000 if self.path == "/big" else f"LAN-OK {self.client_address[0]} served-by {self.connection.getsockname()[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        d, s = self.request; end = d.index(b"\0", 12) + 5
        s.sendto(d[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + d[12:end] + struct.pack("!HHHIH", 0xC00C, 1, 1, 5, 4) + bytes([192, 168, 50, 10]), self.client_address)
class Echo(socketserver.BaseRequestHandler):
    """UDP に返事をする。遮断されたのか、受け手がいないだけなのかを見分けるために要る"""
    def handle(self):
        d, s = self.request; s.sendto(b"UDP-OK", self.client_address)
class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        if not LIMIT.acquire(blocking=False):
            busy.append(1); open("/tmp/smtp-busy", "w").write(str(len(busy)))
            self.wfile.write(b"421 too many connections\r\n"); return
        try: self.talk()
        finally: LIMIT.release()
    def talk(self):
        say = lambda t: self.wfile.write(t.encode() + b"\r\n")
        say("220 test"); rcpt = ""
        for raw in self.rfile:
            cmd = raw.decode().strip(); up = cmd.upper()
            if up.startswith("EHLO"): say("250 test")
            elif up.startswith("RCPT"): rcpt = cmd.split("<")[1].split("@")[0]; say("250 ok")
            elif up == "DATA":
                say("354 go"); lines = []
                for ln in self.rfile:
                    if ln == b".\r\n": break
                    lines.append(ln)
                import email
                text = email.message_from_bytes(b"".join(lines)).get_payload(decode=True).decode()
                with open(f"/tmp/mail/{rcpt}.tmp", "w") as f: f.write(text)
                os.rename(f"/tmp/mail/{rcpt}.tmp", f"/tmp/mail/{rcpt}"); say("250 ok")
            elif up == "QUIT": say("221 bye"); return
            else: say("250 ok")
os.makedirs("/tmp/mail", exist_ok=True)
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
class Tls(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    def get_request(self):
        s, a = super().get_request(); return ctx.wrap_socket(s, server_side=True), a
class Log(socketserver.BaseRequestHandler):
    def handle(self):
        with open("/tmp/syslog", "ab") as f: f.write(self.request[0] + b"\n")
class Https(http.server.ThreadingHTTPServer):
    def get_request(self):
        s, a = super().get_request(); s.settimeout(5); return ctx.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a
for srv in (Https(("", 443), Web), http.server.ThreadingHTTPServer(("", 80), Web), socketserver.UDPServer(("", 53), Dns), Tls(("", 465), Smtp), socketserver.UDPServer(("", 514), Log),
            socketserver.UDPServer(("", 443), Echo), socketserver.UDPServer(("", 444), Echo)):
    threading.Thread(target=srv.serve_forever).start()
