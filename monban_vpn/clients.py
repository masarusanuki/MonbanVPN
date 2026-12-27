"""端末側の設定ファイルを生成する。共通フレーズは含めず、端末上で入力してもらう。"""
from __future__ import annotations

import io
import re
import uuid
import zipfile
from collections.abc import Mapping
from typing import Any
from xml.sax.saxutils import escape

WINDOWS = r"""# VPN 接続の追加 (Windows 10 / 11)
# 管理者として開いた PowerShell で実行します:
#   powershell -ExecutionPolicy Bypass -File .\vpn-windows.ps1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
trap {
    Write-Host ''
    Write-Host "設定できませんでした: $($_.Exception.Message)"
    Write-Host '管理者に連絡してください。'
    exit 1
}
$Name   = '@SITE@'
$Server = '@SERVER@'
$Portal = '@PORTAL@'

do { $psk = Read-Host '共通フレーズ (事前共有キー)' } while (-not $psk)
# このパソコンを使う人全員の接続として作る。管理者として実行したときに、その管理者だけの接続にしないため
foreach ($all in $true, $false) {
    if (Get-VpnConnection -Name $Name -AllUserConnection:$all -ErrorAction SilentlyContinue) {
        Remove-VpnConnection -Name $Name -AllUserConnection:$all -Force
    }
}
Add-VpnConnection -Name $Name -ServerAddress $Server -TunnelType L2tp -L2tpPsk $psk -AllUserConnection `
    -AuthenticationMethod MSChapv2 -EncryptionLevel Required -RememberCredential -Force

# 高速で強い暗号 (AES-GCM) を使う。設定できない環境では Windows の既定 (AES-CBC) のままにする
try {
    Set-VpnConnectionIPsecConfiguration -ConnectionName $Name -AllUserConnection -AuthenticationTransformConstants GCMAES256 `
        -CipherTransformConstants GCMAES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 `
        -DHGroup ECP384 -PfsGroup None -Force
} catch { Write-Warning "AES-GCM を設定できませんでした: $_" }

# サーバーや自宅ルーターが NAT の内側にある場合に必要 (再起動後に有効)
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\PolicyAgent'
$old = (Get-ItemProperty $key -ErrorAction SilentlyContinue).AssumeUDPEncapsulationContextOnSendRule
New-ItemProperty $key -Name AssumeUDPEncapsulationContextOnSendRule -PropertyType DWord -Value 2 -Force | Out-Null

# この VPN につながったら認証ページを自動で開く
$xml = @"
<QueryList><Query Id="0" Path="Application"><Select Path="Application">
*[System[Provider[@Name='RasClient'] and (EventID=20225)]] and *[EventData[Data='$Name']]
</Select></Query></QueryList>
"@
$class   = Get-CimClass -Namespace Root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger
$trigger = New-CimInstance -CimClass $class -ClientOnly
$trigger.Enabled      = $true
$trigger.Subscription = $xml
$action    = New-ScheduledTaskAction -Execute 'rundll32.exe' -Argument "url.dll,FileProtocolHandler $Portal"
$principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545'
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName '@SITE@ sign-in' -Trigger $trigger -Action $action `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "$Name を追加しました。設定 > ネットワークとインターネット > VPN から接続できます。"
if ($old -ne 2) { Write-Host '初回だけ Windows を再起動してください。' }
"""

MAC_SCRIPT = r"""#!/bin/bash
# この VPN につながったら認証ページを自動で開く (macOS)
#   sudo bash vpn-mac-autoopen.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo を付けて実行してください"; exit 1; }
MARK="# monban_vpn_autoopen"
F=/etc/ppp/ip-up
if [ -e "$F" ] && ! grep -qE "$MARK|# (secure_gate_|vpngate_secure_|vpngate-)autoopen" "$F"; then
    echo "$F がすでに存在します。内容を確認し、手動で統合してください"; exit 1
fi
mkdir -p /etc/ppp
cat > "$F" <<'EOF'
#!/bin/sh
# monban_vpn_autoopen
# 引数: IF名 tty 速度 自分のIP 相手のIP
[ "$5" = "@GATEWAY@" ] || exit 0
uid=$(/usr/bin/stat -f %u /dev/console)
[ "$uid" -ge 500 ] && /bin/launchctl asuser "$uid" /usr/bin/sudo -u "#$uid" /usr/bin/open "@PORTAL@"
exit 0
EOF
chown root:wheel "$F"; chmod 755 "$F"
echo "設定しました"
"""

MAC_PROFILE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadIdentifier</key><string>monban_vpn.@SERVER@</string>
  <key>PayloadUUID</key><string>@UUID1@</string>
  <key>PayloadDisplayName</key><string>@SITE@</string>
  <key>PayloadContent</key><array><dict>
    <key>PayloadType</key><string>com.apple.vpn.managed</string>
    <key>PayloadVersion</key><integer>1</integer>
    <key>PayloadIdentifier</key><string>monban_vpn.@SERVER@.vpn</string>
    <key>PayloadUUID</key><string>@UUID2@</string>
    <key>PayloadDisplayName</key><string>@SITE@</string>
    <key>UserDefinedName</key><string>@SITE@</string>
    <key>VPNType</key><string>L2TP</string>
    <key>PPP</key><dict>
      <key>CommRemoteAddress</key><string>@SERVER@</string>
      <key>AuthenticationMethod</key><string>Password</string>
    </dict>
    <key>IPSec</key><dict>
      <key>AuthenticationMethod</key><string>SharedSecret</string>
    </dict>
    <key>IPv4</key><dict><key>OverridePrimary</key><integer>1</integer></dict>
  </dict></array>
</dict></plist>
"""


WINDOWS_PAC = r"""
# Web 通信のプロキシを自動設定にする (設定できなくても、サーバー側でプロキシを通る)
try { Set-VpnConnectionProxy -ConnectionName $Name -AllUserConnection -AutoConfigurationScript '@PAC@' }
catch { Write-Warning "プロキシを自動設定できませんでした: $_" }
"""

MAC_PAC = """
    <key>Proxies</key><dict>
      <key>ProxyAutoConfigEnable</key><integer>1</integer>
      <key>ProxyAutoConfigURLString</key><string>@PAC@</string>
    </dict>
  </dict></array>"""

WINDOWS_CA = r"""
# HTTPS の記録に使う証明書を信頼済みにする
$ca = Join-Path $env:TEMP 'vpn-ca.crt'
@'
@CA@
'@ | Set-Content -Encoding ascii $ca
Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Remove-Item $ca
"""

MAC_CA = """<dict>
    <key>PayloadType</key><string>com.apple.security.root</string>
    <key>PayloadVersion</key><integer>1</integer>
    <key>PayloadIdentifier</key><string>monban_vpn.@SERVER@.ca</string>
    <key>PayloadUUID</key><string>@UUID3@</string>
    <key>PayloadDisplayName</key><string>VPN Web Inspection CA</string>
    <key>PayloadContent</key><data>@CA64@</data>
  </dict>"""


# ZIP の中身。利用者が PowerShell を開かなくても済むように、ダブルクリックで始められるようにする。
# cmd.exe は文字コードが環境で変わるので、この中は ASCII だけにする (日本語の案内は .txt と .ps1 に置く)
WINDOWS_CMD = r"""@echo off
setlocal
rem MonbanVPN: set up the VPN connection. Runs vpn-windows.ps1 as administrator.
set "PS1=%~dp0vpn-windows.ps1"
set "SELF=%~f0"
if not exist "%PS1%" (
  echo [ERROR] vpn-windows.ps1 was not found next to setup.cmd.
  echo Extract the whole ZIP first, then run setup.cmd from the extracted folder.
  echo ZIP wo tenkai shite kara setup.cmd wo jikko shite kudasai.
  echo.
  pause
  exit /b 1
)
rem fltmc fails unless this window is elevated, and does not depend on the Server service.
fltmc >nul 2>&1
if errorlevel 1 (
  if "%~1"=="elevated" (
    echo [ERROR] Could not get administrator rights.
    echo.
    pause
    exit /b 1
  )
  echo Asking for administrator rights...
  powershell -NoProfile -Command "try { Start-Process -FilePath $env:SELF -ArgumentList 'elevated' -Verb RunAs } catch { exit 1 }"
  if errorlevel 1 (
    echo [ERROR] Administrator rights are required. Please answer Yes to the prompt.
    echo.
    pause
  )
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -LiteralPath $env:PS1 -ErrorAction SilentlyContinue"
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
echo.
pause
"""

WINDOWS_README = """@SITE@ につなぐための設定 (Windows 10 / 11)

● 使い方

1. この ZIP ファイルを右クリックして「すべて展開」を選び、展開します。
   (展開せずに中のファイルを実行すると、うまくいきません)
2. 出てきた setup.cmd をダブルクリックします。
   インターネットから取り込んだファイルのため、次のような警告が出ることがあります。
     ・「Windows によって PC が保護されました」 → 「詳細情報」を押し、「実行」を押します。
     ・「開いているファイル - セキュリティの警告」 → 「実行」を押します。
3. 「このアプリがデバイスに変更を加えることを許可しますか?」と出たら「はい」を押します。
   管理者のパスワードを求められたら、分かる方に入力してもらってください。
4. 「共通フレーズ (事前共有キー)」と聞かれたら、管理者から渡された文字列を入力して Enter を押します。
   入力した文字はそのまま画面に出ます。周りの人に見られないようにしてください。
5. 「@SITE@ を追加しました」と出たら終わりです。「続行するには何かキーを押してください」でウィンドウを閉じます。
   「初回だけ Windows を再起動してください」と出た場合は、再起動します。

● つなぎ方

   設定 > ネットワークとインターネット > VPN に「@SITE@」が増えています。
   「接続」を押し、管理者から渡されたユーザー名とパスワードを入れます。

● 接続した後

   確認コードを入れるページが自動で開きます。メールで届いた 8 文字のコードを入れると、社内に通信できます。
   ページが開かないときは、ブラウザーのアドレス欄に次を入れてください。

       @PORTAL@

   コードを入れるまでは、社内には通信できません。インターネットは使えるので、同じパソコンでメールを読めます
   (管理者の設定によっては、インターネットも使えません)。

● このパソコンに加える変更

   setup.cmd は、次の 3 つを行います。どれもこのパソコン全体に効きます。

   1. 「@SITE@」という VPN 接続を追加します (このパソコンを使う人全員から見えます)。
   2. この VPN につながったときに、確認コードのページを自動で開くようにします。
   3. NAT の内側にあるサーバーへつなげるよう、Windows の IPsec の設定を 1 か所変えます
      (AssumeUDPEncapsulationContextOnSendRule)。元に戻すには管理者に連絡してください。

   管理者が Web 通信の記録を有効にしている場合は、記録用の証明書も登録します。
   その場合、この VPN につないでいる間の HTTPS の中身は管理者が記録できます。

● うまくいかないとき

   ・「接続できない」とすぐ出る → 共通フレーズを入れ直します (setup.cmd をもう一度実行します)。
   ・しばらく待ってから失敗する → Windows を再起動します。それでも駄目なら、別の回線で試します。
   ・ユーザー名かパスワードが違うと出る → 5 回間違えると 15 分つなげません。時間をおいて試します。

   それでも解決しないときは、管理者に連絡してください。
"""


def build(kind: str, info: Mapping[str, Any]) -> tuple[str, bytes] | None:
    """値は network.py / config.py の検証済み (ホスト名・IP・URL の文字だけ)。"""
    def fill(text: str) -> str:
        return text.replace("@SITE@", info["site"]).replace("@SERVER@", info["server"]).replace("@PORTAL@", info["portal"]) \
                   .replace("@GATEWAY@", info["gateway"]).replace("@PAC@", info.get("pac", ""))
    ca = info.get("ca", "").strip()
    if kind == "ca" and ca:
        return "vpn-ca.crt", ca.encode() + b"\n"
    if kind == "windows":       # PowerShell 5.1 が UTF-8 と認識できるよう BOM を付ける
        # PowerShell は ‘ ’ ‚ ‛ も引用符として扱う。以前の版で保存した名前でも、文字列を閉じさせない
        info = {k: re.sub("(['\u2018-\u201b])", r"\1\1", v) if isinstance(v, str) else v for k, v in info.items()}
        return "vpn-windows.ps1", b"\xef\xbb\xbf" + (
            fill(WINDOWS + (WINDOWS_PAC if info.get("pac") else "")) + (WINDOWS_CA.replace("@CA@", ca) if ca else "")).replace("\n", "\r\n").encode()
    if kind == "windows-zip":
        built = build("windows", info)
        assert built                            # windows は必ず作れる
        files = [("setup.cmd", WINDOWS_CMD.replace("\n", "\r\n").encode()), built,
                 ("はじめにお読みください.txt", b"\xef\xbb\xbf" + fill(WINDOWS_README).replace("\n", "\r\n").encode())]
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in files:            # 同じ設定なら中身も同じになるよう、日時は固定する
                at = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
                at.compress_type, at.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
                zf.writestr(at, data)
        return "vpn-windows-setup.zip", out.getvalue()
    if kind == "mac-profile":
        ids = [str(uuid.uuid5(uuid.NAMESPACE_DNS, info["server"] + s)).upper() for s in ("", ".vpn", ".ca")]
        text = MAC_PROFILE
        if info.get("pac"):
            text = text.replace("\n  </dict></array>", MAC_PAC)
        if ca:      # DER は PEM の中身そのもの
            der64 = "".join(ca.splitlines()[1:-1])
            text = text.replace("</dict></array>", "</dict>" + MAC_CA.replace("@CA64@", der64)
                                .replace("@UUID3@", ids[2]) + "</array>")
        return "vpn.mobileconfig", fill(text).replace("@UUID1@", escape(ids[0])) \
            .replace("@UUID2@", escape(ids[1])).encode()
    if kind == "mac-script":
        return "vpn-mac-autoopen.sh", fill(MAC_SCRIPT).encode()
    return None
