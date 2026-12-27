"""管理画面。権限を持たず、全操作をログイントークン付きで core に依頼する。"""
from __future__ import annotations

import base64
import csv
import datetime
import functools
import hmac
import io
import json
import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from werkzeug.wrappers import Response as BaseResponse

from . import __version__
from . import clients, config, distro, rpc
from .traffic import PROTOCOLS
from .errors import UserError

View = Callable[..., ResponseReturnValue]

COOKIE = "__Host-monban_vpn"
EVENT_FIELDS = ["id", "ts", "severity", "kind", "actor", "remote", "detail", "mac"]
HISTORY_FIELDS = ["sid", "user", "device", "ip", "remote", "mfa", "started", "authorized", "ended", "reason",
                  "bytes_in", "bytes_out", "origin"]
KINDS = [("vpn.", "VPN 接続"), ("mfa.", "メール認証"), ("admin.", "管理者"), ("user.", "ユーザー管理"),
         ("network.", "アドレス設定"), ("access.", "アクセス制限"), ("proxy.", "Web プロキシ"), ("web.", "閲覧記録の参照"), ("traffic.", "通信記録"), ("settings.", "設定"), ("psk.", "共通フレーズ"), ("backup.", "バックアップ"),
         ("mail.", "テストメール"), ("alert.", "警告の通知"), ("log.", "ログ"), ("firewall.", "ファイアウォール"), ("system.", "システム")]

KIND_LABELS = {
    "access.updated": "アクセス制限を変更",
    "access.reset": "アクセス制限を解除",
    "vpn.auth_ok": "パスワード認証 成功",
    "vpn.auth_failed": "パスワード認証 失敗",
    "vpn.locked": "ロック中のため拒否",
    "vpn.rejected": "接続を拒否",
    "vpn.connected": "VPN 接続",
    "vpn.origin": "接続元の情報",
    "vpn.authorized": "通信を許可",
    "vpn.disconnected": "VPN 切断",
    "vpn.lease_lost": "DHCP の期限切れ",
    "mfa.mail_sent": "確認コードを送信",
    "mfa.mail_failed": "確認コードの送信失敗",
    "mfa.mail_limited": "確認コードの送信上限",
    "mfa.early_blocked": "コード未入力の接続が続き、入力前の通信を停止",
    "mfa.failed": "確認コードの間違い",
    "admin.login": "管理者ログイン",
    "admin.login_failed": "管理者ログイン失敗",
    "admin.locked": "管理者ロック中",
    "admin.code_failed": "管理者コードの間違い",
    "admin.confirm_failed": "管理者パスワードの再確認に失敗",
    "admin.mail_sent": "管理者コードを送信",
    "admin.mail_failed": "管理者コードの送信失敗",
    "admin.mail_limited": "管理者コードの送信上限",
    "admin.disconnect": "管理者が切断",
    "admin.set": "管理者を設定",
    "admin.deleted": "管理者を削除",
    "admin.password_changed": "管理者パスワード変更",
    "admin.bypass_issued": "非常用コードを発行",
    "admin.bypass_used": "非常用コードでログイン",
    "user.created": "ユーザー作成",
    "user.updated": "ユーザー変更",
    "user.mail_sent": "本人へ接続情報を通知",
    "user.mail_failed": "本人への通知失敗",
    "user.deleted": "ユーザー削除",
    "user.password_reset": "パスワード再設定",
    "user.unlocked": "ロック解除",
    "network.updated": "アドレス設定の変更",
    "settings.updated": "設定の変更",
    "psk.viewed": "共通フレーズを表示",
    "psk.rotated": "共通フレーズを変更",
    "backup.created": "バックアップを作成",
    "proxy.updated": "プロキシ設定の変更",
    "proxy.consent": "記録に同意",
    "mail.test": "テストメール", "alert.mail_sent": "警告を通知", "alert.mail_failed": "警告の通知失敗", "admin.updated": "管理者のメール変更",
    "web.viewed": "閲覧記録を参照",
    "traffic.viewed": "通信記録を参照",
    "traffic.lost": "通信記録の取りこぼし",
    "log.exported": "ログを出力",
    "log.verified": "ログの改ざん検査",
    "log.pruned": "古いログを削除",
    "log.forward_dropped": "syslog 転送の取りこぼし",
    "firewall.restored": "遮断ルールを復旧",
    "log.base_sealed": "ログの起点を封印 (更新時に 1 回)", "psk.load_failed": "共通フレーズの反映失敗", "proxy.apply_failed": "プロキシへの反映失敗",
    "system.started": "システム起動",
}


def create_app(call: Callable[..., Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=64 * 1024, SECRET_KEY=os.urandom(32),     # flash 表示専用
                      SESSION_COOKIE_NAME="__Host-flash", SESSION_COOKIE_SECURE=True,
                      SESSION_COOKIE_SAMESITE="Strict")
    if call is None:
        cfg = config.load()
        sock = cfg.run_dir + "/admin.sock"

        def call(method: str, **params: Any) -> Any:
            return rpc.call(sock, method, **params)

    def api(method: str, **params: Any) -> Any:
        return call(method, token=g.token, remote=request.remote_addr, **params)

    @app.template_filter("dt")
    def dt(value: float | None) -> str:
        return datetime.datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S") if value else "–"

    @app.template_filter("kind")
    def kind_label(value: str) -> str:
        return KIND_LABELS.get(value, value)

    @app.template_filter("size")
    def size(value: float | None) -> str:
        if value is None:
            return "–"
        for unit in ("B", "KB", "MB", "GB"):
            if value < 1024:
                return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024
        return f"{value:.1f} TB"

    @app.template_filter("speed")
    def speed(value: float) -> str:
        """回線速度と比べやすいよう、バイト/秒をビット/秒で表す。"""
        value *= 8
        return f"{value / 1e6:.1f} Mbps" if value >= 1e6 else f"{value / 1e3:.0f} kbps"

    @app.template_filter("detail")
    def detail(text: str) -> str:
        return "  ".join(f"{k}={v}" for k, v in json.loads(text).items()) if text else ""

    @app.template_filter("origin")
    def origin(text: str) -> str:
        info = json.loads(text or "{}")
        labels = (("hostname", "ホスト名"), ("ike_id", "端末側 IP"), ("device", "ブラウザー"), ("esp", "暗号"))
        return "、".join(f"{label}: {info[k]}" for k, label in labels if info.get(k))

    @app.before_request
    def guard() -> ResponseReturnValue | None:
        if not call("allowed", remote=request.remote_addr):
            abort(403)
        if request.endpoint == "static":
            return None
        g.token = request.cookies.get(COOKIE, "")
        g.session = call("session", token=g.token, remote=request.remote_addr) if g.token else None
        if request.method == "POST":
            if request.headers.get("Origin") != f"https://{request.host}":
                abort(403)
            if request.endpoint != "login" and not (g.session and hmac.compare_digest(
                    g.session["csrf"].encode(), request.form.get("csrf", "").encode())):
                abort(403)
        if request.endpoint in ("login", "code"):
            return None
        if not g.session or not g.session["complete"]:
            return redirect(url_for("login"))
        return None

    @app.errorhandler(OSError)
    def core_down(_error: OSError) -> ResponseReturnValue:
        app.logger.exception("core に接続できません")
        return render_template("unavailable.html"), 503, {"Retry-After": "5"}

    @app.context_processor
    def common() -> dict[str, Any]:
        return {"version": __version__, "session": g.get("session"), "kinds": KINDS}

    @app.after_request
    def headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'")
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def set_cookie(resp: BaseResponse, token: str) -> BaseResponse:
        resp.set_cookie(COOKIE, token, secure=True, httponly=True, samesite="Strict", path="/")
        return resp

    def handles(target: str) -> Callable[[View], View]:
        """core からの利用者向けエラーを画面上部に出して target へ戻す。"""
        def deco(func: View) -> View:
            @functools.wraps(func)
            def wrapper(*args: Any, **kw: Any) -> ResponseReturnValue:
                try:
                    return func(*args, **kw)
                except UserError as e:
                    flash(str(e), "error")
                    return redirect(url_for(target, **kw), 303)
            return wrapper
        return deco

    # ---- ログイン ----
    @app.route("/login", methods=["GET", "POST"])
    def login() -> ResponseReturnValue:
        error = None
        if request.method == "POST":
            try:
                out = call("login", name=request.form.get("name", ""), remote=request.remote_addr,
                           password=request.form.get("password", ""))
                return set_cookie(redirect(url_for("code"), 303), out["token"])
            except UserError as e:
                error = str(e)
        return render_template("login.html", error=error), 401 if error else 200

    @app.route("/login/code", methods=["GET", "POST"])
    def code() -> ResponseReturnValue:
        if not g.session:
            return redirect(url_for("login"))
        error = None
        if request.method == "POST":
            try:
                out = call("verify", token=g.token, code=request.form.get("code", "")[:64],
                           remote=request.remote_addr)
                return set_cookie(redirect(url_for("dashboard"), 303), out["token"])
            except UserError as e:
                error = str(e)
        return render_template("code.html", error=error), 401 if error else 200

    @app.post("/logout")
    def logout() -> ResponseReturnValue:
        call("logout", token=g.token)
        resp = redirect(url_for("login"), 303)
        resp.set_cookie(COOKIE, "", max_age=0, secure=True, httponly=True, samesite="Strict", path="/")
        return resp

    # ---- 接続状況 ----
    @app.get("/")
    def dashboard() -> ResponseReturnValue:
        return render_template("dashboard.html", sessions=api("list_sessions"), net=api("get_network"), kernel_modules=distro.KERNEL_MODULES)

    @app.post("/sessions/<sid>/disconnect")
    def disconnect(sid: str) -> ResponseReturnValue:
        try:
            api("disconnect", sid=sid)
            flash("切断しました", "ok")
        except UserError as e:
            flash(str(e), "error")
        return redirect(url_for("dashboard"), 303)

    # ---- ユーザー ----
    def user_form() -> dict[str, Any]:
        f = request.form
        return {"email": f.get("email", "").strip(), "mfa": "mfa" in f, "enabled": "enabled" in f,
                "max_sessions": f.get("max_sessions", "5"), "note": f.get("note", ""),
                "static_ip": f.get("static_ip", ""), "department": f.get("department", "")}

    @app.get("/users")
    def users() -> ResponseReturnValue:
        rows, args = api("list_users"), {k: request.args.get(k, "").strip() for k in ("text", "department")}
        departments = sorted({u["department"] for u in rows if u["department"]})
        if args["department"]:
            rows = [u for u in rows if u["department"] == args["department"]]
        if args["text"]:
            word = args["text"].lower()
            rows = [u for u in rows if any(word in str(u[k] or "").lower() for k in (
                "name", "email", "note", "static_ip", "department"))]
        if request.args.get("format") == "csv":
            return as_csv("users", ["name", "department", "email", "mfa", "enabled", "static_ip", "max_sessions",
                                    "created", "last_login", "last_remote", "note"], rows)
        return render_template("users.html", users=rows, args=args, departments=departments)

    def wanted_device() -> str:
        return request.args.get("device", "").strip()[:100]

    @app.get("/users/<name>/logs")
    def user_logs(name: str) -> ResponseReturnValue:
        user = next((u for u in api("list_users") if u["name"] == name), None) or abort(404)
        period, out, device = log_filter(), request.args.get("format"), wanted_device()
        period.pop("text")
        if out == "events":
            return as_csv(f"{name}-audit", EVENT_FIELDS, api("export_events", user=name, **period))
        if out == "history":
            return as_csv(f"{name}-history", HISTORY_FIELDS,
                          api("list_history", user=name, limit=5000, device=device, **period))
        return render_template("user_logs.html", user=user, args=request.args,
                               rows=api("list_history", user=name, limit=50, device=device, **period), devices=api("list_devices", user=name),
                               events=api("list_events", user=name, limit=100, **period))

    @app.route("/users/new", methods=["GET", "POST"])
    def user_new() -> ResponseReturnValue:
        form, error, notify = None, None, "none"
        if request.method == "POST":
            form = user_form() | {"name": request.form.get("name", "")}
            notify = request.form.get("notify", "none")
            try:
                out = api("create_user", admin_password=request.form.get("admin_password", ""), password=request.form.get("password", ""), legacy="legacy" in request.form,
                          notify=request.form.get("notify", "none"), **form)
                return render_template("secret.html", title="ユーザーを作成しました", mail=out["mail"], email=out["email"],
                                       label=f"{form['name']} のパスワード", value=out["password"],
                                       user=form["name"], out=out, back=url_for("users"))
            except UserError as e:
                error = str(e)
        return render_template("user_form.html", user=form, new=True, error=error, notify=notify), 400 if error else 200

    @app.route("/users/<name>", methods=["GET", "POST"])
    def user_edit(name: str) -> ResponseReturnValue:
        user = next((u for u in api("list_users") if u["name"] == name), None) or abort(404)
        error = None
        if request.method == "POST":
            form = user_form()
            try:
                api("update_user", name=name, admin_password=request.form.get("admin_password", ""), **form)
                flash("保存しました", "ok")
                return redirect(url_for("users"), 303)
            except UserError as e:
                error, user = str(e), user | form
        return render_template("user_form.html", user=user, new=False, error=error), 400 if error else 200

    @app.post("/users/<name>/password")
    @handles("user_edit")
    def user_password(name: str) -> ResponseReturnValue:
        out = api("reset_password", name=name, admin_password=request.form.get("admin_password", ""), password=request.form.get("password", ""), legacy="legacy" in request.form)
        return render_template("secret.html", title="パスワードを変更しました",
                               label=f"{name} の新しいパスワード", value=out["password"], back=url_for("users"))

    @app.post("/users/<name>/unlock")
    @handles("user_edit")
    def user_unlock(name: str) -> ResponseReturnValue:
        api("unlock_user", name=name, admin_password=request.form.get("admin_password", ""))
        flash("ロックを解除しました", "ok")
        return redirect(url_for("user_edit", name=name), 303)

    @app.post("/users/<name>/delete")
    @handles("user_edit")
    def user_delete(name: str) -> ResponseReturnValue:
        if request.form.get("confirm") != name:
            raise UserError("削除するには確認欄にユーザー名を入力してください")
        api("delete_user", name=name, admin_password=request.form.get("admin_password", ""))
        flash(f"{name} を削除しました", "ok")
        return redirect(url_for("users"), 303)

    # ---- アドレス割り当て ----
    @app.route("/network", methods=["GET", "POST"])
    def network() -> ResponseReturnValue:
        net, error = api("get_network"), None
        if request.method == "POST":
            f = request.form
            values: dict[str, str | bool] = {k: f.get(k, "") for k in ("server_address", "public_ip", "pool", "gateway_ip", "range_start",
                                                "range_end", "dns1", "dns2", "allowed_networks",
                                                "denied_networks", "before_code", "intranet_networks", "mtu", "address_mode", "lan_iface")}
            values |= {k: k in f for k in ("masquerade", "client_to_client", "log_connections")}
            try:
                out = api("save_network", values=values, password=f.get("password", ""))
                flash("保存しました。" + ("アドレス帯を変えたため、接続中のユーザーは切断されました"
                                    if out["disconnected"] else "DNS の変更は次回の接続から有効です"), "ok")
                return redirect(url_for("network"), 303)
            except UserError as e:
                error, net = str(e), net | values
        return render_template("network.html", net=net, error=error), 400 if error else 200

    # ---- IP アドレスによるアクセス制限 ----
    @app.route("/access", methods=["GET", "POST"])
    def access() -> ResponseReturnValue:
        acc, error = api("get_access"), None
        if request.method == "POST":
            values = {k: request.form.get(k, "") for k in ("vpn_allow", "vpn_deny", "admin_allow", "admin_vpn")}
            try:
                api("save_access", values=values, password=request.form.get("password", ""))
                flash("保存しました。許可しない接続元からの VPN 接続は切断しました", "ok")
                return redirect(url_for("access"), 303)
            except UserError as e:
                error, acc = str(e), acc | values
        return render_template("access.html", a=acc, error=error), 400 if error else 200

    # ---- 通信記録 ----
    @app.get("/traffic")
    def traffic() -> ResponseReturnValue:
        a = request.args
        filt = log_filter() | {"user": a.get("user", "").strip()[:64], "proto": a.get("proto", "")[:10],
                               "port": number(a.get("port")), "device": wanted_device()}
        csv_out = a.get("format") == "csv"
        out = api("traffic_log", before=number(a.get("before")), limit=20000 if csv_out else 200, **filt)
        if csv_out:
            return as_csv("traffic", ["ts", "user", "device", "ip", "dst", "proto", "port", "service", "count"], out["rows"])
        args = {k: v for k, v in a.items() if k in ("user", "device", "text", "proto", "port", "from", "to")}
        return render_template("traffic.html", rows=out["rows"], on=out["on"], args=args,
                               protocols=PROTOCOLS.values())

    def number(text: str | None) -> int | None:
        try:
            return int(text or "") if 0 <= int(text or "") < 1 << 62 else None
        except ValueError:
            return None

    # ---- Web プロキシ ----
    @app.get("/web")
    def web() -> ResponseReturnValue:
        filt = log_filter() | {"user": request.args.get("user", "").strip()[:64], "device": wanted_device()}
        csv_out = request.args.get("format") == "csv"
        try:
            before = int(request.args.get("before", "") or 0) or None
        except ValueError:
            before = None
        out = api("web_log", before=before, limit=20000 if csv_out else 200, **filt)
        if csv_out:
            return as_csv("web", ["ts", "user", "device", "ip", "method", "host", "url", "status", "bytes", "up", "ms",
                                  "type", "action", "decrypted"], out["rows"])
        args = {k: v for k, v in request.args.items() if k in ("user", "device", "text", "from", "to")}
        return render_template("web.html", rows=out["rows"], top=out["top"], args=args, p=api("get_proxy"))

    @app.route("/web/settings", methods=["GET", "POST"])
    def web_settings() -> ResponseReturnValue:
        p, error = api("get_proxy"), None
        if request.method == "POST":
            values = {k: v.strip() for k, v in request.form.items() if k.startswith("proxy_")}
            try:
                api("save_proxy", values=values, password=request.form.get("password", ""))
                flash("保存しました。説明に同意していない利用者は切断され、次の接続時に確認画面が出ます", "ok")
                return redirect(url_for("web_settings"), 303)
            except UserError as e:
                error, p = str(e), p | values
        return render_template("web_settings.html", p=p, error=error), 400 if error else 200

    # ---- 設定 ----
    @app.get("/settings")
    def settings() -> ResponseReturnValue:
        return render_template("settings.html", s=api("get_settings"))

    def save_form() -> None:
        f = request.form
        values = {k: v.strip() for k, v in f.items() if k not in ("csrf", "password", "smtp_password")}
        if f.get("smtp_password"):
            values["smtp_password"] = f["smtp_password"]
        api("save_settings", values=values, password=f.get("password", ""))
        flash("保存しました", "ok")

    @app.post("/settings")
    @handles("settings")
    def settings_save() -> ResponseReturnValue:
        save_form()
        return redirect(url_for("settings"), 303)

    # ---- メール ----
    @app.get("/mail")
    def mail() -> ResponseReturnValue:
        return render_template("mail.html", s=api("get_settings"), admins=api("list_admins"))

    @app.post("/mail")
    @handles("mail")
    def mail_save() -> ResponseReturnValue:
        save_form()
        return redirect(url_for("mail"), 303)

    @app.post("/mail/test")
    @handles("mail")
    def mail_test() -> ResponseReturnValue:
        flash(f"{api('test_mail', to=request.form.get('to', '').strip())['to']} にテストメールを送りました", "ok")
        return redirect(url_for("mail"), 303)

    @app.post("/mail/admins")
    @handles("mail")
    def admin_add() -> ResponseReturnValue:
        f = request.form
        api("add_admin", name=f.get("name", ""), email=f.get("email", ""),
            new_password=f.get("new_password", ""), password=f.get("password", ""))
        flash("管理者を追加しました", "ok")
        return redirect(url_for("mail"), 303)

    @app.route("/mail/admins/<name>", methods=["GET", "POST"])
    def admin_edit(name: str) -> ResponseReturnValue:
        row = next((a for a in api("list_admins") if a["name"] == name), None) or abort(404)
        error, f = None, request.form
        if request.method == "POST":
            try:
                if "delete" in f:
                    api("delete_admin", name=name, password=f.get("password", ""))
                    flash(f"管理者 {name} を削除しました", "ok")
                else:
                    api("update_admin_email", name=name, email=f.get("email", ""), password=f.get("password", ""))
                    flash("メールアドレスを変更し、変更前のアドレスにも知らせました", "ok")
                return redirect(url_for("mail"), 303)
            except UserError as e:
                error = str(e)
        return render_template("admin_form.html", row=row, error=error), 400 if error else 200

    @app.post("/settings/psk/show")
    @handles("settings")
    def psk_show() -> ResponseReturnValue:
        out = api("show_psk", password=request.form.get("password", ""))
        return render_template("secret.html", title="共通フレーズ", label="事前共有キー (PSK)",
                               value=out["psk"] or "(未設定)", back=url_for("settings"))

    @app.post("/settings/backup")
    @handles("settings")
    def backup() -> ResponseReturnValue:
        phrase = request.form.get("passphrase", "")
        if phrase != request.form.get("passphrase2", ""):
            raise UserError("パスフレーズが一致しません")
        out = api("create_backup", password=request.form.get("password", ""), passphrase=phrase)
        return Response(base64.b64decode(out["data"]), mimetype="application/octet-stream",
                        headers={"Content-Disposition": f"attachment; filename={out['name']}"})

    @app.post("/settings/psk/rotate")
    @handles("settings")
    def psk_rotate() -> ResponseReturnValue:
        out = api("rotate_psk", password=request.form.get("password", ""), psk=request.form.get("psk", ""), legacy="legacy" in request.form)
        return render_template("secret.html", title="共通フレーズを変更しました",
                               label="新しい事前共有キー (PSK)。全員の端末で設定変更が必要です",
                               value=out["psk"], back=url_for("settings"))

    @app.post("/settings/admin-password")
    @handles("settings")
    def admin_password() -> ResponseReturnValue:
        if request.form.get("new_password") != request.form.get("new_password2"):
            raise UserError("新しいパスワードが一致しません")
        api("change_admin_password", password=request.form.get("password", ""),
            new_password=request.form.get("new_password", ""))
        flash("変更しました。ログインし直してください", "ok")
        return redirect(url_for("login"), 303)

    # ---- ログ ----
    def log_filter() -> dict[str, Any]:
        def day(key: str, plus: int = 0) -> float | None:
            try:
                d = datetime.date.fromisoformat(request.args.get(key, "")) + datetime.timedelta(days=plus)
                return datetime.datetime.combine(d, datetime.time()).timestamp()
            except (ValueError, OverflowError):
                return None
        return {"text": request.args.get("text", "").strip()[:100], "since": day("from"), "until": day("to", 1)}

    @app.get("/logs")
    def logs() -> ResponseReturnValue:
        filt = log_filter() | {"kind": request.args.get("kind", "")[:40],
                               "level": request.args.get("level", "")[:10]}
        if request.args.get("format") == "csv":
            return as_csv("audit", EVENT_FIELDS, api("export_events", **filt))
        try:
            before = int(request.args.get("before", "") or 0) or None
        except ValueError:
            before = None
        args = {k: v for k, v in request.args.items() if k in ("kind", "level", "text", "from", "to")}
        return render_template("logs.html", events=api("list_events", before=before, **filt), args=args)

    @app.post("/logs/verify")
    def logs_verify() -> ResponseReturnValue:
        out = api("verify_log")
        if out["ok"]:
            flash(f"{out['count']} 件を検査しました。改ざんは見つかりませんでした", "ok")
        else:
            flash(f"ID {out['bad_id']} の付近でログの改ざんまたは欠落を検出しました", "error")
        return redirect(url_for("logs"), 303)

    @app.get("/history")
    def history() -> ResponseReturnValue:
        csv_out = request.args.get("format") == "csv"
        rows = api("list_history", limit=5000 if csv_out else 200, device=wanted_device(), **log_filter())
        if csv_out:
            return as_csv("history", HISTORY_FIELDS, rows)
        args = {k: v for k, v in request.args.items() if k in ("text", "device", "from", "to")}
        return render_template("history.html", rows=rows, args=args)

    @app.get("/usage")
    def usage() -> ResponseReturnValue:
        def day(key: str) -> str:
            try:
                return datetime.date.fromisoformat(request.args.get(key, "")).isoformat()
            except ValueError:
                return ""
        out = api("list_usage", since=day("from"), until=day("to"), user=request.args.get("user", "").strip()[:64], device=wanted_device())
        if request.args.get("format") == "csv":
            return as_csv("usage", ["day", "user", "device", "up", "down"], out["days"])
        totals: dict[str, list[int]] = {}
        for r in out["days"]:
            t = totals.setdefault(r["day"], [0, 0])
            t[0], t[1] = t[0] + r["up"], t[1] + r["down"]
        return render_template("usage.html", out=out, days=totals, args=request.args)

    def as_csv(name: str, fields: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> ResponseReturnValue:
        def cell(key: str, value: Any) -> str:
            if key in ("ts", "started", "authorized", "ended", "created", "last_login"):
                return datetime.datetime.fromtimestamp(value).astimezone().isoformat() if value else ""
            text = "" if value is None else str(value)
            # 表計算ソフトで数式として実行されるのを防ぐ
            return "'" + text if text[:1] in tuple("=+-@\t\r\n＝＋－＠") else text
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(fields)
        w.writerows([cell(f, r[f]) for f in fields] for r in rows)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        return Response("\ufeff" + buf.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": f"attachment; filename=monban_vpn_{name}-{stamp}.csv"})

    # ---- 端末の設定 ----
    @app.get("/clients")
    def client_page() -> ResponseReturnValue:
        return render_template("clients.html", info=api("client_info"))

    @app.get("/clients/<kind>")
    @handles("client_page")
    def client_file(kind: str) -> ResponseReturnValue:
        info = api("client_info")
        if not info["server"]:
            flash("先に「アドレス」画面でサーバーアドレスを設定してください", "error")
            return redirect(url_for("client_page"), 303)
        name, body = clients.build(kind, info) or abort(404)
        return Response(body, mimetype="application/octet-stream",
                        headers={"Content-Disposition": f"attachment; filename={name}"})

    return app
