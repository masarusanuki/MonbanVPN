"""monban_vpn_ctl: サーバーのコンソールで root が使う管理コマンド。

ブラウザーがなくても運用できるよう、管理画面と同じ操作を行える。処理は core が行い、画面と同じ検査と記録を通る。
パスワードなどは、ほかの利用者から ps で見えないよう、引数では受け取らない。
"""
from __future__ import annotations

import argparse
import datetime
import getpass
import json
import os
import pydoc
import sqlite3
import sys
import tempfile
import textwrap
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any, NoReturn

from . import config, manual, rpc
from .config import Config
from .errors import UserError

# 設定の種類 -> (説明, 読む操作, 書く操作)
SECTIONS = {
    "network": ("アドレスと到達範囲", "get_network", "save_network"),
    "settings": ("名前、メール、syslog、時間と保存期間", "get_settings", "save_settings"),
    "access": ("接続元の IP 制限", "get_access", "save_access"),
    "proxy": ("Web 通信の記録", "get_proxy", "save_proxy"),
}
TITLES: dict[str, str] = {k: v[0] for k, v in SECTIONS.items()}
HIDDEN = {"in_use", "interfaces", "error", "l2tp_ready", "capacity", "admin_default", "remote", "gateway", "port"}      # 設定ではなく状態
CLIENT_FILES = ("windows-zip", "windows", "mac-profile", "mac-script", "ca")


def secret(label: str, again: bool = False) -> str:
    """自動実行のときは、標準入力の 1 行目から読む。"""
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    text = getpass.getpass(f"{label}: ")
    if again and text != getpass.getpass("もう一度: "):
        sys.exit("一致しません")
    return text


def manage(operation: str, **params: Any) -> Any:
    return rpc.call(config.load().run_dir + "/root.sock", "manage", operation=operation, params=params)


def backup_or_restore(cfg: Config, cmd: str, path: str) -> None:
    from . import backup
    if cmd == "restore":
        with open(path, "rb") as f:
            parts = backup.read(f.read(), secret("バックアップのパスフレーズ"), cfg)
        keep, notes = backup.restore(cfg, parts)
        made = json.loads(parts["manifest.json"])
        rpc.call(cfg.run_dir + "/root.sock", "backup_event", patience=30, kind="restored",
                 version=str(made.get("version"))[:20], created=made.get("created"))
        print(f"復元しました。それまでの状態は {keep} に残しています", *notes, sep="\n")
        return
    phrase = secret("バックアップのパスフレーズ", again=True)
    backup.check_passphrase(phrase)
    with tempfile.TemporaryDirectory(dir=cfg.state_dir) as d:
        source = sqlite3.connect(f"file:{cfg.state_dir}/{backup.DATABASE}?mode=ro", uri=True)
        try:
            blob = backup.create(cfg, backup.snapshot(source, d), phrase)
        finally:
            source.close()
    save(path, blob)
    try:
        rpc.call(cfg.run_dir + "/root.sock", "backup_event", kind="created")
    except OSError:                 # core が止まっていてもバックアップは作れる
        print("注意: core が動いていないため、監査ログには残していません")
    print(f"{path} に保存しました ({len(blob) / 1e6:.1f} MB)")


def save(path: str, body: bytes) -> None:
    """ほかの利用者に読ませない。すでにあるファイルは上書きしない。"""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(body)


# ---- 表示 --------------------------------------------------------------------
def cell(key: str, value: Any) -> str:
    if key in ("created", "last_login", "started", "authorized", "ended", "ts"):
        return datetime.datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S") if value else "-"
    if key in ("mfa", "enabled", "locked"):
        return "on" if value else "off"
    # 端末名などは接続する側が決められる。端末の表示を操作する文字を出さない
    return "".join(c if c.isprintable() else "?" for c in str(value)) if value not in (None, "") else "-"


def table(rows: Iterable[Mapping[str, Any]], keys: tuple[str, ...], as_json: bool) -> None:
    if as_json:
        print(json.dumps(list(rows), ensure_ascii=False, indent=2))
        return

    def width(text: str) -> int:
        return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)
    lines = [list(keys), *([cell(k, r[k]) for k in keys] for r in rows)]
    sizes = [max(width(line[i]) for line in lines) for i in range(len(keys))]
    for line in lines:
        print("  ".join(t + " " * (n - width(t)) for t, n in zip(line, sizes, strict=True)).rstrip())


# ---- 操作 --------------------------------------------------------------------
def user_command(args: argparse.Namespace) -> None:
    cmd = args.cmd
    if cmd == "user-list":
        table(manage("list_users"), ("name", "department", "email", "mfa", "enabled", "locked", "max_sessions", "static_ip",
                                     "last_login"), args.json)
    elif cmd in ("user-add", "user-password"):
        password = secret("パスワード", again=True) if args.password else ""
        if args.password and not password:
            sys.exit("パスワードが空です")
        if cmd == "user-add":
            out = manage("create_user", name=args.name, email=args.email, mfa=args.mfa == "on", enabled=args.enabled == "on",
                         max_sessions=args.max_sessions, note=args.note, static_ip=args.static_ip,
                         department=args.department, password=password, legacy=args.legacy, notify=args.notify)
            print(f"{args.name.lower()} を追加しました。次のものを本人に渡してください\n")
            print(f"  サーバーアドレス: {out['server'] or '(未設定)'}\n  共通フレーズ:     {out['psk'] or '(未設定)'}\n"
                  f"  ユーザー名:       {args.name.lower()}\n  パスワード:       {out['password'] or '(入力したもの)'}\n"
                  "  VPN の種類:       L2TP/IPsec (事前共有キー)\n")
            if out["password"]:
                print("パスワードは、もう一度は表示できません。共通フレーズは psk-show でいつでも表示できます")
            if not out["server"]:
                print("注意: 接続先が未設定です。monban_vpn_ctl set network server_address=ホスト名か IP")
            if out["needs_mail"]:
                print("注意: 確認コードを送るメールサーバーが未設定なので、まだ通信できません。次のどちらかを行ってください\n"
                      "  monban_vpn_ctl set settings smtp_host=… smtp_port=587 smtp_user=… smtp_from=… smtp_password\n"
                      f"  monban_vpn_ctl user-set {args.name.lower()} --mfa off   (確認コードを使わず、パスワードだけで通信できるようにする)")
            if out["mail"] != "none":
                print("本人にメールで知らせました" if out["mail"] == "sent" else "注意: 本人へのメールを送れませんでした")
        else:
            out = manage("reset_password", name=args.name, password=password, legacy=args.legacy)
            print(f"{args.name} のパスワードを変更しました。接続中なら切断されます")
            if out["password"]:
                print(f"パスワード: {out['password']}\n(もう一度は表示できません)")
    elif cmd == "user-set":
        user = next((u for u in manage("list_users") if u["name"] == args.name), None)
        if not user:
            sys.exit("ユーザーが見つかりません")
        new = {k: user[k] for k in ("email", "max_sessions", "note", "static_ip", "department")}
        new |= {k: v for k in new if (v := getattr(args, k)) is not None}
        flags = {k: getattr(args, k) == "on" if getattr(args, k) else bool(user[k]) for k in ("mfa", "enabled")}
        manage("update_user", name=args.name, **new, **flags)
        print("保存しました")
    elif cmd == "user-unlock":
        manage("unlock_user", name=args.name)
        print("ロックを解除しました")
    else:
        confirm(f"{args.name} を削除します", args.yes)
        manage("delete_user", name=args.name)
        print("削除しました")


def confirm(text: str, yes: bool) -> None:
    if not yes and (not sys.stdin.isatty() or input(f"{text}。よろしいですか [y/N]: ").strip().lower() != "y"):
        sys.exit("中止しました (確認なしで行うには --yes を付けます)")


def show(section: str, as_json: bool) -> dict[str, Any]:
    conf = {k: v for k, v in manage(SECTIONS[section][1]).items() if k not in HIDDEN}
    if as_json:
        print(json.dumps(conf, ensure_ascii=False, indent=2))
    else:
        for key, value in conf.items():
            if key == "smtp_password":
                value = "(設定済み)" if value else ""
            print(f"{key} = {('on' if value else 'off') if isinstance(value, bool) else value}")
    return conf


def change(section: str, pairs: list[str]) -> None:
    current = {k: v for k, v in manage(SECTIONS[section][1]).items() if k not in HIDDEN}
    values: dict[str, Any] = {}
    for pair in pairs:
        key, equal, value = pair.partition("=")
        if key not in current:
            sys.exit(f"不明な設定項目です: {key} (monban_vpn_ctl show {section} で一覧を表示します)")
        if key == "smtp_password":
            if equal:
                sys.exit("smtp_password は値を付けずに指定してください。値は入力か標準入力から読みます")
            values[key] = secret("SMTP のパスワード")
        elif not equal:
            sys.exit(f"{key}=値 の形で指定してください")
        elif isinstance(current[key], bool):
            if value not in ("on", "off"):
                sys.exit(f"{key} は on か off で指定してください")
            values[key] = value == "on"
        else:
            values[key] = value.strip()
    out = manage(SECTIONS[section][2], values=values, password="")
    print("保存しました" + ("。アドレスを変えたため、接続中の利用者は切断されました" if out and out.get("disconnected") else ""))


def psk_set(legacy: bool, generate: bool) -> None:
    psk = "" if generate else secret("新しい共通フレーズ", again=True)
    if not generate and not psk:
        sys.exit("共通フレーズが空です")
    out = manage("rotate_psk", password="", psk=psk, legacy=legacy)
    print("変更しました。全ての端末で設定し直してください")
    if generate:
        print(out["psk"])


def client_file(kind: str, path: str) -> None:
    from . import clients
    info = manage("client_info")
    if not info["server"]:
        sys.exit("先に monban_vpn_ctl set network server_address=アドレス を実行してください")
    built = clients.build(kind, info)
    if not built:
        sys.exit("証明書は、proxy_mode が inspect のときだけあります")
    save(path, built[1])
    print(f"{path} に保存しました (元の名前は {built[0]})")


NOTES = {"name": "名前", "email": "メールアドレス", "sid": "session-list で分かる接続の番号", "to": "宛先のメールアドレス", "file": "ファイル名"}


class Parser(argparse.ArgumentParser):
    """見出しと誤りの案内を日本語にする。"""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options, add_help=False, formatter_class=argparse.RawDescriptionHelpFormatter)
        self._positionals.title, self._optionals.title = "引数", "オプション"
        self.add_argument("-h", "--help", action="help", help="この説明を表示する")

    def error(self, message: str) -> NoReturn:
        name = self.prog.partition(" ")[2]
        self.exit(2, f"{message}\n使い方は monban_vpn_ctl {f'help {name}' if name else 'help'} で表示します\n")


def parser() -> argparse.ArgumentParser:
    p = Parser(prog=manual.PROG, description=manual.INTRO,
               epilog=f"最初の設定 (ルーターの内側に置く例):\n{textwrap.indent(manual.FIRST, '  ')}\n\n"
                      f"コマンドごとの説明は {manual.PROG} help コマンド、全ての説明は {manual.PROG} man で表示します。")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="コマンド", title="コマンド")

    def add(name: str, text: str, *positional: str) -> argparse.ArgumentParser:
        a = sub.add_parser(name, help=text, description=manual.DETAILS[name][0],
                           epilog="例:\n" + "\n".join("  " + line for line in manual.example(name)))
        for arg in positional:
            a.add_argument(arg, help=NOTES[arg])
        return a

    def listing(name: str, text: str) -> argparse.ArgumentParser:
        a = add(name, text)
        a.add_argument("--json", action="store_true", help="JSON で出力")
        return a

    def fields(a: argparse.ArgumentParser, new: bool) -> None:
        def default(value: Any) -> Any:
            return value if new else None
        a.add_argument("--department", metavar="値", default=default(""), help="所属")
        a.add_argument("--note", metavar="値", default=default(""), help="メモ")
        a.add_argument("--static-ip", metavar="値", default=default(""), help="固定 IP" + ("" if new else " (空にすると解除)"))
        a.add_argument("--max-sessions", metavar="値", type=int, default=default(5), help="同時に使える端末の数 (1〜10)")
        a.add_argument("--mfa", choices=("on", "off"), default=default("on"), help="メールの確認コード")
        a.add_argument("--enabled", choices=("on", "off"), default=default("on"), help="アカウントの有効・無効")

    def password(a: argparse.ArgumentParser) -> None:
        a.add_argument("--password", action="store_true", help="パスワードを自分で決める (入力か標準入力から読む)。省くと自動で作る")
        a.add_argument("--legacy", action="store_true", help="既存の機器から引き継ぐ短いパスワードを許す")

    listing("user-list", "利用者の一覧")
    a = add("user-add", "利用者の追加", "name", "email")
    fields(a, True)
    password(a)
    a.add_argument("--notify", choices=("none", "info", "password"), default="none",
                   help="本人へのメール: 送らない / 接続情報だけ / パスワードも")
    a = add("user-set", "利用者の設定変更 (指定した項目だけ)", "name")
    a.add_argument("--email", metavar="値", help="メールアドレス")
    fields(a, False)
    password(add("user-password", "利用者のパスワード変更", "name"))
    add("user-unlock", "認証失敗による制限の解除", "name")
    add("user-delete", "利用者の削除", "name").add_argument("--yes", action="store_true", help="確認しない")
    listing("session-list", "接続中の端末")
    add("session-drop", "接続の切断 (sid は session-list で分かる)", "sid")
    for name, text in (("history", "接続履歴"), ("log", "監査ログ (接続できないときの理由も分かる)")):
        a = listing(name, text)
        a.add_argument("--user", metavar="値", default="", help="利用者で絞り込む")
        a.add_argument("-n", metavar="件数", type=int, default=50, help="件数")
    names = "、".join(f"{k}: {v[0]}" for k, v in SECTIONS.items())
    listing("show", f"設定の表示 ({names})").add_argument("section", choices=SECTIONS, help="設定の種類")
    a = add("set", "設定の変更。例: set network server_address=vpn.example.jp")
    a.epilog = f"{a.epilog}\n\n{manual.settings_text(TITLES)}"
    a.add_argument("section", choices=SECTIONS, help="設定の種類")
    a.add_argument("pairs", nargs="+", metavar="項目=値", help="smtp_password だけは値を付けない (入力か標準入力から読む)")
    add("mail-test", "テストメールの送信", "to")
    add("psk-show", "共通フレーズの表示")
    a = add("psk-set", "共通フレーズの変更")
    a.add_argument("--generate", action="store_true", help="自動で作る")
    a.add_argument("--legacy", action="store_true", help="既存の機器から引き継ぐ短いフレーズを許す")
    a = add("client-file", "端末に配る設定ファイルを作る")
    a.add_argument("kind", choices=CLIENT_FILES, help="ファイルの種類")
    a.add_argument("file", help="保存するファイル名")
    listing("admin-list", "管理者の一覧")
    add("admin-set", "管理者の作成・パスワード再設定", "name", "email")
    add("admin-delete", "管理者の削除", "name")
    add("admin-code", "メール不通時のログインコードを発行 (10 分有効)", "name")
    add("access-reset", "アクセス制限を初期値に戻す (管理画面を開けなくなったとき)")
    add("backup", "暗号化したバックアップを作る", "file")
    add("restore", "バックアップから戻す (接続中の利用者は切断されます)", "file")
    add("help", "説明の表示").add_argument("command", nargs="?", choices=[*sub.choices, "man"], metavar="コマンド", help="説明を見たいコマンド")
    add("man", "全ての説明を続けて表示")
    return p


def run(args: argparse.Namespace) -> None:
    cmd = args.cmd
    sock = config.load().run_dir + "/root.sock"
    if cmd.startswith("user-"):
        user_command(args)
    elif cmd in ("backup", "restore"):
        backup_or_restore(config.load(), cmd, args.file)
    elif cmd == "session-list":
        table(manage("list_sessions"), ("sid", "user", "device", "ip", "remote", "state", "started"), args.json)
    elif cmd == "session-drop":
        manage("disconnect", sid=args.sid)
        print("切断しました")
    elif cmd == "history":
        table(manage("list_history", user=args.user, limit=args.n),
              ("started", "ended", "user", "device", "ip", "remote", "reason"), args.json)
    elif cmd == "log":
        table(manage("list_events", user=args.user, limit=args.n),
              ("ts", "severity", "kind", "actor", "remote", "detail"), args.json)
    elif cmd == "show":
        show(args.section, args.json)
    elif cmd == "set":
        change(args.section, args.pairs)
    elif cmd == "mail-test":
        manage("test_mail", to=args.to)
        print("送信しました")
    elif cmd == "psk-show":
        print(manage("show_psk", password="")["psk"])
    elif cmd == "psk-set":
        psk_set(args.legacy, args.generate)
    elif cmd == "client-file":
        client_file(args.kind, args.file)
    elif cmd == "admin-list":
        table(manage("list_admins"), ("name", "email", "created"), args.json)
    elif cmd == "admin-set":
        rpc.call(sock, "admin_set", name=args.name, email=args.email, password=secret("新しいパスワード (12 文字以上)", again=True))
        print("設定しました")
    elif cmd == "admin-delete":
        rpc.call(sock, "admin_delete", name=args.name)
        print("削除しました")
    elif cmd == "access-reset":
        rpc.call(sock, "access_reset")
        print("初期値に戻しました。管理画面は config.toml の admin_networks から開けます",
              "VPN から管理画面を開ける利用者も「全員」に戻りました。絞るには set access admin_vpn=名前 を実行してください", sep="\n")
    else:
        print(rpc.call(sock, "admin_code", name=args.name)["code"])


def main() -> None:
    p = parser()
    args = p.parse_args()
    if args.cmd == "help":
        p.parse_args([args.command, "--help"] if args.command else ["--help"])      # 表示して終わる
    if args.cmd == "man":
        pydoc.pager(manual.text(p, TITLES))
        return
    if os.geteuid():
        sys.exit("root で実行してください")
    try:
        run(args)
    except UserError as e:
        sys.exit(str(e))
    except BrokenPipeError:             # head などに渡したとき
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    except FileExistsError as e:
        sys.exit(f"同じ名前のファイルがあります: {e.filename}")
    except OSError as e:
        sys.exit(f"{e}" if args.cmd in ("backup", "restore", "client-file") else f"core に接続できません: {e}")


if __name__ == "__main__":
    main()
