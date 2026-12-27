"""monban_vpn_ctl の説明。--help、help、man と、パッケージに入れる man ページの元になる。

man ページは python3 -m monban_vpn.manual > packaging/files/monban_vpn_ctl.8 で作り直す。
"""
from __future__ import annotations

import argparse
import textwrap

PROG = "monban_vpn_ctl"
SUMMARY = "ブラウザーを使わずに MonbanVPN を管理する"
INTRO = """\
管理画面と同じ操作を、サーバーのコンソールや SSH から行います。sudo を付けて root で実行します。操作は root が行ったものとして監査ログに残ります。
パスワードと共通フレーズは、ほかの利用者から見えないよう、引数では指定できません。入力を求められたら入力します。スクリプトからは標準入力の 1 行目で渡します。
一覧と設定の表示は、--json を付けるとスクリプトで扱える形になります。"""
FIRST = """\
sudo monban_vpn_ctl set network server_address=203.0.113.1 public_ip=203.0.113.1 dns1=192.168.10.1
sudo monban_vpn_ctl user-add taro taro@example.jp --mfa off"""

# コマンド -> (説明, 例)
DETAILS = {
    "user-list": ("登録した利用者を表示します。locked は、認証に続けて失敗したための制限です。", "user-list"),
    "user-add": (
        "利用者を追加し、本人に渡すサーバーアドレス、共通フレーズ、ユーザー名、パスワードを表示します。パスワードは自動で作り、表示は 1 回だけです。\n"
        "ユーザー名は 64 文字までの英小文字、数字、. _ - @ です。メールアドレスをそのまま使えます。\n"
        "確認コードを使う (--mfa on) には、先に set settings でメールを設定します。",
        "user-add taro taro@example.jp --mfa off\nuser-add hanako@example.jp hanako@example.jp --department 経理 --notify info"),
    "user-set": ("指定した項目だけを変えます。--enabled off にすると、接続中でもすぐに切れます。",
                 "user-set taro --mfa on\nuser-set taro --enabled off\nuser-set taro --static-ip 10.99.0.50"),
    "user-password": ("新しいパスワードを自動で作って表示します。自分で決めるときは --password を付けます。接続中の端末は切断されます。",
                      "user-password taro\nuser-password taro --password"),
    "user-unlock": ("パスワードや確認コードを続けて間違えて接続できなくなった利用者を、すぐに接続できるようにします。", "user-unlock taro"),
    "user-delete": ("利用者を削除します。接続中なら切断されます。接続履歴と監査ログは残ります。", "user-delete taro\nuser-delete taro --yes"),
    "session-list": ("今つながっている端末を表示します。state が pending の端末は、確認コードの入力を待っています。", "session-list"),
    "session-drop": ("端末を 1 台切断します。sid は session-list の左端の値です。再び接続させないときは、user-set で --enabled off にします。",
                     "session-drop 65ab597cc059c256"),
    "history": ("終わった接続の、開始と終了の時刻、端末名、接続元、切れた理由を新しい順に表示します。", "history --user taro -n 20"),
    "log": ("ログインの成功と失敗、設定の変更などの記録を新しい順に表示します。接続できないときは、まずここで理由を確かめます。", "log -n 20\nlog --user taro"),
    "show": ("今の設定を「項目 = 値」の形で表示します。項目の意味は help set で表示します。", "show network\nshow settings --json"),
    "set": ("指定した項目だけを変えます。複数の項目を 1 度に指定できます。値に空白を含むときは、項目ごと引用符で囲みます。「項目=」と書くと空になります。",
            "set network server_address=203.0.113.1 public_ip=203.0.113.1\n"
            "set network 'allowed_networks=192.168.10.0/24 192.168.20.5'\n"
            "set settings smtp_host=mail.example.jp smtp_port=587 smtp_user=vpn smtp_from=vpn@example.jp smtp_password\n"
            "set access admin_vpn=taro"),
    "mail-test": ("保存してある設定で、テストメールを送ります。", "mail-test admin@example.jp"),
    "psk-show": ("全員の端末に設定する共通フレーズ (事前共有キー) を表示します。", "psk-show"),
    "psk-set": ("共通フレーズを変えます。変えた後は、全員の端末で設定し直しが必要です。", "psk-set --generate\npsk-set"),
    "client-file": ("端末に配るファイルを作り、指定した名前で保存します。windows-zip は利用者に渡す ZIP (展開して setup.cmd を押すだけ)、"
                    "windows はその中の PowerShell スクリプトだけ、mac-profile と mac-script は macOS 用、"
                    "ca は proxy_mode が inspect のときに端末へ入れる証明書です。共通フレーズはどれにも入りません。"
                    "同じ名前のファイルがあると止まります。",
                    "client-file windows-zip vpn-windows-setup.zip\nclient-file mac-profile vpn.mobileconfig"),
    "admin-list": ("管理画面にログインできる管理者を表示します。", "admin-list"),
    "admin-set": ("管理者を作ります。同じ名前の管理者がいれば、メールアドレスとパスワードを置き換えます。パスワードは 12 文字以上です。",
                  "admin-set boss boss@example.jp"),
    "admin-delete": ("管理者を削除します。", "admin-delete boss"),
    "admin-code": ("管理画面のログインで求められる確認コードを発行します。メールが届かないときに使います。10 分間、1 回だけ使えます。", "admin-code boss"),
    "access-reset": ("set access で決めた制限を全て初期値に戻します。失敗が重なってできた接続元ごとの制限も消します。"
                     "管理画面は、config.toml の admin_networks から開けるようになります。"
                     "VPN から管理画面を開ける利用者も「全員」に戻るので、絞っていた場合は set access admin_vpn=... で設定し直してください。",
                     "access-reset"),
    "backup": ("設定、利用者、鍵、証明書、接続履歴、監査ログを、暗号化した 1 つのファイルに保存します。通信記録と Web 記録は含みません。"
               "決めたパスフレーズ (12 文字以上) を忘れると、復元できません。", "backup /root/monban_vpn.backup"),
    "restore": ("バックアップの時点に戻します。今の状態は別の場所に残します。接続中の利用者は切断されます。", "restore /root/monban_vpn.backup"),
    "help": ("コマンドの一覧か、指定したコマンドの説明を表示します。", "help\nhelp user-add"),
    "man": ("全てのコマンドと設定項目の説明を、続けて表示します。", "man\nman | grep -A3 public_ip"),
}

# 設定の種類 -> 項目 -> 説明
SETTINGS = {
    "network": {
        "server_address": "端末が接続する先。ホスト名か IP。ルーターの内側に置く場合は、ルーターのグローバル IP か、それを指すホスト名",
        "public_ip": "ルーターの内側に置く場合の、ルーターの固定グローバル IP。空だと、Windows は標準の設定のままでは接続できない。サーバーが直接グローバル IP を持つ場合は空にする。変えると全員が切断される",
        "address_mode": "端末のアドレスの決め方。local: このサーバーが発行する、dhcp: LAN の DHCP サーバーから取得する",
        "lan_iface": "address_mode が dhcp のときの、LAN 側インターフェース",
        "pool": "VPN アドレス帯。社内や自宅で使っているアドレスと重ならないものにする。変えると全員が切断される",
        "gateway_ip": "VPN の中でのサーバーの IP。変えると全員が切断される",
        "range_start": "端末に割り当てるアドレスの始まり",
        "range_end": "端末に割り当てるアドレスの終わり",
        "dns1": "端末が使う DNS サーバー",
        "dns2": "端末が使う 2 つ目の DNS サーバー",
        "allowed_networks": "接続を許可する宛先。空白で区切る。0.0.0.0/0 は、インターネットを含む全て",
        "denied_networks": "接続を拒否する宛先。許可より優先する",
        "before_code": "確認コードを入力する前に通す範囲。internet: 社内以外のインターネットだけ (初期値。メールを同じ端末で読める)、none: 何も通さない。proxy_mode が off でないときは、常に何も通さない。internet でも、コードを入力しない接続が 1 時間に 3 回あると、その利用者には、コードを入力するまで何も通さない",
        "intranet_networks": "社内でグローバル IP を使っている場合の、その範囲。空白で区切る。確認コードを入力するまで届かない。プライベート IP と、サーバーが経路を持つネットワークは、書かなくても社内として扱う",
        "masquerade": "on: VPN からの通信を、サーバーの IP に変換する (NAT)",
        "mtu": "1280 から 1400。通信が不安定なときは 1280 に下げる",
        "client_to_client": "on: VPN 利用者どうしの通信を許可する",
        "log_connections": "on: 利用者の通信先の IP とプロトコルを記録する",
    },
    "settings": {
        "site_name": "VPN の名前。認証ページ、メール、端末の接続名に使う",
        "smtp_host": "メールサーバー",
        "smtp_port": "メールサーバーのポート",
        "smtp_security": "メールの暗号化。starttls (587) か tls (465)",
        "smtp_user": "メールサーバーのユーザー",
        "smtp_password": "メールサーバーのパスワード。値を付けずに指定し、続けて入力する",
        "smtp_from": "差出人のメールアドレス",
        "smtp_from_name": "差出人の表示名",
        "smtp_reply_to": "返信先のメールアドレス。空なら差出人",
        "alert_to": "認証失敗の制限や設定の変更を知らせる先のメールアドレス。空白で区切り、10 件まで",
        "syslog_host": "ログを転送する syslog サーバー。空なら転送しない",
        "syslog_port": "syslog サーバーのポート",
        "syslog_proto": "転送の方式。tls、tcp、udp。tcp と udp は暗号化しない",
        "log_retention_days": "監査ログと接続履歴を残す日数。30 から 3650",
        "traffic_retention_days": "通信記録を残す日数。7 から 3650",
        "code_ttl_min": "確認コードの有効期間 (分)。1 から 15",
        "pending_timeout_min": "確認コードの入力を待つ時間 (分)。2 から 30。過ぎると切断する",
        "session_max_hours": "続けて接続できる時間。1 から 168",
    },
    "access": {
        "vpn_allow": "VPN に接続できる接続元のグローバル IP。空白で区切る。空ならどこからでも接続できる",
        "vpn_deny": "VPN への接続を拒否する接続元。許可より優先し、該当する接続はすぐ切れる",
        "admin_allow": "管理画面を開ける接続元。空なら config.toml の admin_networks",
        "admin_vpn": "VPN で接続したまま管理画面を開ける利用者のユーザー名。空白で区切る。* なら全員 (初期値)、空なら誰も開けない。開く先は https://10.99.0.1:8443/ (gateway_ip の値)。どの場合も管理者のログインが要る",
    },
    "proxy": {
        "proxy_mode": "off: 使わない、log: 接続先のホスト名を記録する (暗号は解かない)、inspect: 暗号を解いて URL まで記録する (端末に証明書が要る)",
        "proxy_no_decrypt": "inspect でも暗号を解かないドメイン。空白で区切る。先頭が . ならサブドメインも含む",
        "proxy_block": "見せないドメイン",
        "proxy_bypass": "プロキシを通さない宛先の IP",
        "proxy_retention_days": "Web 記録を残す日数。1 から 3650",
        "proxy_notice": "認証ページに出す、記録していることの説明。10 から 2000 文字",
    },
}
SEE_ALSO = "手引き: https://github.com/masarusanuki/MonbanVPN/blob/main/docs/install.md"


def example(name: str) -> list[str]:
    return [f"sudo {PROG} {line}" for line in DETAILS[name][1].splitlines()]


def settings_text(titles: dict[str, str]) -> str:
    out = []
    for section, items in SETTINGS.items():
        out.append(f"{section} の項目 ({titles[section]}):")
        out += [f"  {key}\n      {text}" for key, text in items.items()]
    return "\n".join(out)


def _commands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    return next(a.choices for a in parser._actions if isinstance(a, argparse._SubParsersAction))


def _arguments(parser: argparse.ArgumentParser) -> list[tuple[str, str]]:
    """(書き方, 説明)。Python の版で変わる argparse の整形は使わない。"""
    out = []
    for a in parser._actions:
        if a.dest == "help":
            continue
        value = str(a.metavar or "|".join(a.choices or ()) or a.dest)
        head = value if not a.option_strings else a.option_strings[0] + ("" if a.nargs == 0 else f" {value}")
        out.append((head, a.help or ""))
    return out


def _synopsis(name: str, parser: argparse.ArgumentParser) -> str:
    parts = [PROG, name]
    actions = [a for a in parser._actions if a.dest != "help"]
    for a in (a for a in actions if not a.option_strings):
        value = str(a.metavar or "|".join(a.choices or ()) or a.dest)
        parts.append(f"[{value}]" if a.nargs == "?" else value + (" ..." if a.nargs == "+" else ""))
    return " ".join(parts + (["[オプション]"] if any(a.option_strings for a in actions) else []))


def text(parser: argparse.ArgumentParser, titles: dict[str, str]) -> str:
    out = ["名前", f"    {PROG} - {SUMMARY}", "", "説明", textwrap.indent(INTRO, "    "), "",
           "最初の設定 (ルーターの内側に置く例)", textwrap.indent(FIRST, "    "), "", "コマンド"]
    for name, p in _commands(parser).items():
        out += [f"  {_synopsis(name, p)}", textwrap.indent(DETAILS[name][0], "      ")]
        out += [f"        {head}: {note}" if note else f"        {head}" for head, note in _arguments(p)]
        out += ["      例:", *(f"        {line}" for line in example(name)), ""]
    return "\n".join([*out, "設定項目 (show と set)", textwrap.indent(settings_text(titles), "  "), "", "関連情報", f"    {SEE_ALSO}"]) + "\n"


def roff(parser: argparse.ArgumentParser, titles: dict[str, str], version: str) -> str:
    def esc(value: str) -> str:
        value = value.replace("\\", "\\e").replace("-", "\\-")
        return "\\&" + value if value[:1] in (".", "'") else value

    def paragraphs(value: str) -> list[str]:
        return "\n.PP\n".join(map(esc, value.splitlines())).split("\n")

    def code(lines: list[str]) -> list[str]:
        return [".PP", ".nf", ".RS 4", *map(esc, lines), ".RE", ".fi"]
    out = ['.\\" monban_vpn/manual.py から作ったもの。直接書き換えない', ".ds AD l", f'.TH MONBAN_VPN_CTL 8 "" "MonbanVPN {version}" "MonbanVPN"',
           ".SH 名前", f"{PROG} \\- {SUMMARY}", ".SH 書式", f".B {PROG}", "コマンド [引数]", ".SH 説明", *paragraphs(INTRO),
           ".SH 最初の設定", "ルーターの内側に置く例です。", *code(FIRST.splitlines()), ".SH コマンド"]
    for name, p in _commands(parser).items():
        out += [f".SS {esc(_synopsis(name, p).removeprefix(PROG + ' '))}", *paragraphs(DETAILS[name][0])]
        for head, note in _arguments(p):
            out += [".TP", f".B {esc(head)}", esc(note) or "\\&"]
        out += code(example(name))
    out += [".SH 設定項目"]
    for section, items in SETTINGS.items():
        out += [f".SS {section} ({titles[section]})"]
        for key, note in items.items():
            out += [".TP", f".B {key}", esc(note)]
    return "\n".join([*out, ".SH 関連情報", esc(SEE_ALSO)]) + "\n"


if __name__ == "__main__":
    from . import __version__, cli
    print(roff(cli.parser(), cli.TITLES, __version__), end="")
