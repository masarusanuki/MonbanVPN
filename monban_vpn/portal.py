"""VPN 接続直後に表示する認証ページ。DB には触れず、core の portal.sock だけを使う。"""
from urllib.parse import urlsplit

from flask import Flask, redirect, render_template, request, url_for

from . import config, rpc
from .errors import UserError


def create_app(call=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    if call is None:
        sock = config.load().run_dir + "/portal.sock"

        def call(method, **params):
            return rpc.call(sock, method, **params)

    @app.before_request
    def only_portal_host():
        if request.endpoint in ("static", "pac"):
            return None
        # 接続元 IP は VPN 内の実アドレス。X-Forwarded-For などのヘッダーは信用しない
        request.vpn = call("status", ip=request.remote_addr)
        want = urlsplit(request.vpn["url"])
        if request.host_url != request.vpn["url"]:
            return redirect(request.vpn["url"], 302)    # どのサイトを開いてもここへ来る
        if request.method == "POST" and request.headers.get("Origin", "").rstrip("/") != \
                f"{want.scheme}://{want.netloc}":
            return "不正な要求です", 403
        return None

    @app.errorhandler(OSError)
    def core_down(_error):
        app.logger.exception("core に接続できません")
        return render_template("unavailable.html"), 503, {"Retry-After": "5"}

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def page(error=None, status=200):
        s = call("status", ip=request.remote_addr)
        return render_template("portal.html", s=s, error=error), status

    @app.post("/verify")
    def verify():
        try:
            call("verify", ip=request.remote_addr, code=request.form.get("code", "")[:64],
                 user_agent=request.headers.get("User-Agent", "")[:300],
                 consent="consent" in request.form)
        except UserError as e:
            return page(str(e), 400)
        return redirect(url_for("index"), 303)

    @app.post("/resend")
    def resend():
        try:
            call("resend", ip=request.remote_addr)
        except UserError as e:
            return page(str(e), 400)
        return redirect(url_for("index"), 303)

    @app.get("/ca.crt")
    def ca():
        pem = call("ca", ip=request.remote_addr)
        if not pem:
            return redirect(url_for("index"), 302)
        return pem, 200, {"Content-Type": "application/x-x509-ca-cert",
                          "Content-Disposition": "attachment; filename=vpn-ca.crt"}

    @app.get("/wpad.dat")
    def pac():
        return call("pac"), 200, {"Content-Type": "application/x-ns-proxy-autoconfig"}

    @app.get("/")
    def index():
        return page()

    @app.get("/<path:_any>")
    def other(_any):
        return redirect(url_for("index"), 302)

    return app
