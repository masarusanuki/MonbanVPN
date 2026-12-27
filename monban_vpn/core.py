"""特権を持つ唯一の常駐プロセス。DB・nftables・RADIUS・認証待ち DNS を受け持つ。"""
from __future__ import annotations

import logging
import os
import signal
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

from . import captive_dns, config, crypto, db, network, origin, radius, rpc, traffic, wpad
from .engine import ROOT, Engine
from .errors import UserError
from .firewall import Firewall

log = logging.getLogger("monban_vpn")

ADMIN_METHODS = ("list_users", "create_user", "update_user", "reset_password", "unlock_user",
                 "delete_user", "list_sessions", "disconnect", "list_events", "get_settings",
                 "save_settings", "test_mail", "change_admin_password", "show_psk", "rotate_psk", "create_backup",
                 "client_info", "get_network", "save_network", "list_history", "export_events",
                 "verify_log", "list_usage", "list_devices", "get_access", "save_access", "get_proxy", "save_proxy", "web_log", "traffic_log",
                 "list_admins", "add_admin", "update_admin_email", "delete_admin")

# ログイン済みの画面を乗っ取られても、利用者のアカウントを作られたり奪われたりしないようにする
CONFIRMED = {"create_user", "update_user", "reset_password", "unlock_user", "delete_user"}


def admin_api(engine: Engine) -> dict[str, Callable[..., Any]]:
    def guarded(name: str) -> Callable[..., Any]:
        func = getattr(engine, name)

        def run(token: str, remote: str, **params: Any) -> Any:
            session = engine.admin_session(token, remote)
            if not session or not session["complete"]:
                raise UserError("ログインし直してください")
            # actor/remote は必ず core 側の値を使う
            if "actor" in params:
                raise UserError("不正な要求です")
            if name in CONFIRMED:
                engine.confirm(session["name"], params.pop("admin_password", ""), remote)
            return func(session["name"], remote, **params)
        return run
    api = {n: guarded(n) for n in ADMIN_METHODS}
    api.update(login=engine.admin_login, verify=engine.admin_verify,
               session=engine.admin_session, logout=engine.admin_logout,
               allowed=engine.admin_allowed)
    return api


def portal_api(engine: Engine) -> dict[str, Callable[..., Any]]:
    return {"status": engine.portal_status, "verify": engine.portal_verify,
            "resend": engine.portal_resend, "ca": engine.portal_ca, "pac": engine.portal_pac}


def ppp_api(engine: Engine) -> dict[str, Callable[..., Any]]:
    return {"session_up": engine.session_up, "session_down": engine.session_down}


# root の CLI から使える操作。画面と同じ処理を通り、同じように検査され、記録される
CONSOLE_METHODS = ("list_users", "create_user", "update_user", "reset_password", "unlock_user", "delete_user", "list_sessions",
                   "disconnect", "list_events", "list_history", "get_settings", "save_settings", "test_mail", "show_psk",
                   "rotate_psk", "client_info", "get_network", "save_network", "get_access", "save_access", "get_proxy",
                   "save_proxy", "list_admins")


def console(engine: Engine) -> Callable[..., Any]:
    def run(operation: str, params: dict[str, Any]) -> Any:
        if operation not in CONSOLE_METHODS or {"actor", "remote"} & params.keys():
            raise UserError("不正な要求です")
        return getattr(engine, operation)(ROOT, "", **params)
    return run


def root_api(engine: Engine) -> dict[str, Callable[..., Any]]:
    return {"admin_set": engine.cli_admin_set, "admin_delete": engine.cli_admin_delete,
            "admin_code": engine.cli_admin_code, "access_reset": engine.cli_access_reset,
            "backup_event": engine.cli_backup_event, "manage": console(engine)}


def watch_firewall(engine: Engine) -> None:
    while True:
        try:
            engine.fw.watch(engine.check_firewall)
        except Exception:
            log.exception("ファイアウォール監視エラー")
        time.sleep(1)


def notify(state: str) -> None:
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(state.encode(), "\0" + path[1:] if path[0] == "@" else path)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    os.umask(0o077)
    cfg = config.load()
    engine = Engine(cfg, db.connect(os.path.join(cfg.state_dir, "monban_vpn.db")),
                    crypto.Vault.from_file(os.path.join(cfg.etc_dir, "master.key")), Firewall(cfg),
                    os.path.join(cfg.log_dir, "audit.jsonl"),
                    web_path=os.path.join(cfg.state_dir, "web.db"),
                    traffic_path=os.path.join(cfg.state_dir, "traffic.db"))
    network.write_l2tp(engine.net, cfg)
    engine.restore()
    with open(os.path.join(cfg.etc_dir, "radius", "secret"), "rb") as f:
        secret = f.read().strip()
    if len(secret) < 32:
        raise SystemExit("radius/secret が短すぎます")
    run = cfg.run_dir
    os.makedirs(f"{run}/ppp", mode=0o700, exist_ok=True)
    servers = [
        *radius.make_servers(engine, secret),
        *captive_dns.make_servers(lambda: engine.net.gateway_ip, config.CAPTIVE_DNS),
        engine.weblog.server(),
        rpc.serve(f"{run}/root.sock", root_api(engine)),
        # pppd は共通フレーズだけで届く。乗っ取られても管理者を作れないよう、入口を分ける
        rpc.serve(f"{run}/ppp/hook.sock", ppp_api(engine)),
        rpc.serve(f"{run}/portal.sock", portal_api(engine), "monban_vpn_portal", 64),
        rpc.serve(f"{run}/admin.sock", admin_api(engine), "monban_vpn_admin", 128),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    threading.Thread(target=watch_firewall, args=(engine,), daemon=True).start()
    for args in ((traffic.GROUP, traffic.SNAPLEN, engine.traffic.add, engine.traffic.lose),
                 (origin.GROUP, origin.SNAPLEN, engine.names.add),
                 (wpad.GROUP, 1500, wpad.responder(lambda: engine.net))):
        threading.Thread(target=traffic.receive, args=args, daemon=True).start()
    notify("READY=1")
    log.info("起動しました")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    while not stop.wait(5):
        try:
            engine.tick()
        except Exception:
            log.exception("定期処理エラー")
        notify("WATCHDOG=1")            # 止まっていないことだけを知らせる。ディスク不足などで再起動を繰り返さない
    engine.close()


if __name__ == "__main__":
    main()
