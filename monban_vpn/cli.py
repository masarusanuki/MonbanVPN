"""monban_vpn_ctl: サーバーのコンソールで root が使う管理コマンド。"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
import tempfile

from . import config, rpc
from .errors import UserError
from .config import Config


def passphrase(again: bool) -> str:
    """自動実行のときは、標準入力の 1 行目から読む。"""
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    text = getpass.getpass("バックアップのパスフレーズ: ")
    if again and text != getpass.getpass("もう一度: "):
        sys.exit("一致しません")
    return text


def backup_or_restore(cfg: Config, cmd: str, path: str) -> None:
    from . import backup
    if cmd == "restore":
        with open(path, "rb") as f:
            parts = backup.read(f.read(), passphrase(False), cfg)
        keep, notes = backup.restore(cfg, parts)
        made = json.loads(parts["manifest.json"])
        rpc.call(cfg.run_dir + "/root.sock", "backup_event", patience=30, kind="restored",
                 version=str(made.get("version"))[:20], created=made.get("created"))
        print(f"復元しました。それまでの状態は {keep} に残しています", *notes, sep="\n")
        return
    phrase = passphrase(True)
    backup.check_passphrase(phrase)
    with tempfile.TemporaryDirectory(dir=cfg.state_dir) as d:
        source = sqlite3.connect(f"file:{cfg.state_dir}/{backup.DATABASE}?mode=ro", uri=True)
        try:
            blob = backup.create(cfg, backup.snapshot(source, d), phrase)
        finally:
            source.close()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(blob)
    try:
        rpc.call(cfg.run_dir + "/root.sock", "backup_event", kind="created")
    except OSError:                 # core が止まっていてもバックアップは作れる
        print("注意: core が動いていないため、監査ログには残していません")
    print(f"{path} に保存しました ({len(blob) / 1e6:.1f} MB)")


def main() -> None:
    p = argparse.ArgumentParser(prog="monban_vpn_ctl")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("admin-set", help="管理者の作成・パスワード再設定")
    a.add_argument("name")
    a.add_argument("email")
    for name, text in (("admin-delete", "管理者の削除"),
                       ("admin-code", "メール不通時のログインコードを発行 (10 分有効)")):
        sub.add_parser(name, help=text).add_argument("name")
    sub.add_parser("access-reset", help="IP アドレスによるアクセス制限を解除 (管理画面を開けなくなったとき)")
    sub.add_parser("backup", help="暗号化したバックアップを作る").add_argument("file")
    sub.add_parser("restore", help="バックアップから戻す (接続中の利用者は切断されます)").add_argument("file")
    args = p.parse_args()
    if os.geteuid():
        sys.exit("root で実行してください")
    sock = config.load().run_dir + "/root.sock"
    try:
        if args.cmd in ("backup", "restore"):
            return backup_or_restore(config.load(), args.cmd, args.file)
        if args.cmd == "admin-set":
            if sys.stdin.isatty():
                password = getpass.getpass("新しいパスワード (12 文字以上): ")
                if password != getpass.getpass("もう一度: "):
                    sys.exit("一致しません")
            else:
                password = sys.stdin.readline().rstrip("\n")
            rpc.call(sock, "admin_set", name=args.name, email=args.email, password=password)
            print("設定しました")
        elif args.cmd == "admin-delete":
            rpc.call(sock, "admin_delete", name=args.name)
            print("削除しました")
        elif args.cmd == "access-reset":
            rpc.call(sock, "access_reset")
            print("解除しました。管理画面は config.toml の admin_networks から開けます")
        else:
            print(rpc.call(sock, "admin_code", name=args.name)["code"])
    except UserError as e:
        sys.exit(str(e))
    except FileExistsError as e:
        sys.exit(f"同じ名前のファイルがあります: {e.filename}")
    except OSError as e:
        sys.exit(f"{e}" if args.cmd in ("backup", "restore") else f"core に接続できません: {e}")


if __name__ == "__main__":
    main()
