"""VPN 接続直後に表示する認証ページ。DB には触れず、core の portal.sock だけを使う。"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, Response, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue

from . import config, rpc
from .errors import UserError


# Windows が接続直後に行う通信確認。認証ページへ転送すると、Windows は「認証が必要な回線」とみなして VPN を自分から切る。
# 期待どおりの決まった文を返すだけで、外へは何も通さない
WINDOWS_PROBES = {
    ("www.msftconnecttest.com", "/connecttest.txt"): "Microsoft Connect Test",
    ("ipv6.msftconnecttest.com", "/connecttest.txt"): "Microsoft Connect Test",
    ("www.msftncsi.com", "/ncsi.txt"): "Microsoft NCSI",
}


def create_app(call: Callable[..., Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    if call is None:
        sock = config.load().run_dir + "/portal.sock"

        def call(method: str, **params: Any) -> Any:
            return rpc.call(sock, method, **params)

    @app.before_request
    def only_portal_host() -> ResponseReturnValue | None:
        if request.endpoint in ("static", "pac"):
            return None
        probe = WINDOWS_PROBES.get((request.host.lower(), request.path))
        if probe:
            return probe, 200, {"Content-Type": "text/plain"}
        # 接続元 IP は VPN 内の実アドレス。X-Forwarded-For などのヘッダーは信用しない
        vpn = call("status", ip=request.remote_addr)
        want = urlsplit(vpn["url"])
        if request.host_url != vpn["url"]:
            return redirect(vpn["url"], 302)    # どのサイトを開いてもここへ来る
        if request.method == "POST" and request.headers.get("Origin", "").rstrip("/") != \
                f"{want.scheme}://{want.netloc}":
            return "不正な要求です", 403
        return None

    @app.errorhandler(OSError)
    def core_down(_error: OSError) -> ResponseReturnValue:
        app.logger.exception("core に接続できません")
        return render_template("unavailable.html"), 503, {"Retry-After": "5"}

    @app.after_request
    def headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def page(error: str | None = None, status: int = 200) -> ResponseReturnValue:
        s = call("status", ip=request.remote_addr)
        return render_template("portal.html", s=s, error=error), status

    @app.post("/verify")
    def verify() -> ResponseReturnValue:
        try:
            call("verify", ip=request.remote_addr, code=request.form.get("code", "")[:64],
                 user_agent=request.headers.get("User-Agent", "")[:300],
                 consent="consent" in request.form)
        except UserError as e:
            return page(str(e), 400)
        return redirect(url_for("index"), 303)

    @app.post("/resend")
    def resend() -> ResponseReturnValue:
        try:
            call("resend", ip=request.remote_addr)
        except UserError as e:
            return page(str(e), 400)
        return redirect(url_for("index"), 303)

    @app.get("/ca.crt")
    def ca() -> ResponseReturnValue:
        pem = call("ca", ip=request.remote_addr)
        if not pem:
            return redirect(url_for("index"), 302)
        return pem, 200, {"Content-Type": "application/x-x509-ca-cert",
                          "Content-Disposition": "attachment; filename=vpn-ca.crt"}

    @app.get("/wpad.dat")
    def pac() -> ResponseReturnValue:
        return call("pac"), 200, {"Content-Type": "application/x-ns-proxy-autoconfig"}

    @app.get("/")
    def index() -> ResponseReturnValue:
        return page()

    @app.get("/<path:_any>")
    def other(_any: str) -> ResponseReturnValue:
        return redirect(url_for("index"), 302)

    return app
