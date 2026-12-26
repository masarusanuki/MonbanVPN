"""vpngate-ctl: サーバーのコンソールで root が使う管理コマンド。"""
import argparse
import getpass
import os
import sys

from . import config, rpc
from .errors import UserError


def main():
    p = argparse.ArgumentParser(prog="vpngate-ctl")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("admin-set", help="管理者の作成・パスワード再設定")
    a.add_argument("name")
    a.add_argument("email")
    for name, text in (("admin-delete", "管理者の削除"),
                       ("admin-code", "メール不通時のログインコードを発行 (10 分有効)")):
        sub.add_parser(name, help=text).add_argument("name")
    sub.add_parser("access-reset", help="IP アドレスによるアクセス制限を解除 (管理画面を開けなくなったとき)")
    args = p.parse_args()
    if os.geteuid():
        sys.exit("root で実行してください")
    sock = config.load().run_dir + "/root.sock"
    try:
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
    except OSError as e:
        sys.exit(f"core に接続できません: {e}")


if __name__ == "__main__":
    main()
