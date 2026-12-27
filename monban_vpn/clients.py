"""端末側の設定ファイルを生成する。共通フレーズは含めず、端末上で入力してもらう。"""
from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from typing import Any
from xml.sax.saxutils import escape

WINDOWS = r"""# VPN 接続の追加 (Windows 10 / 11)
# 管理者として開いた PowerShell で実行します:
#   powershell -ExecutionPolicy Bypass -File .\vpn-windows.ps1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$Name   = '@SITE@'
$Server = '@SERVER@'
$Portal = '@PORTAL@'

$psk = Read-Host '共通フレーズ (事前共有キー)'
if (Get-VpnConnection -Name $Name -ErrorAction SilentlyContinue) {
    Remove-VpnConnection -Name $Name -Force
}
Add-VpnConnection -Name $Name -ServerAddress $Server -TunnelType L2tp -L2tpPsk $psk `
    -AuthenticationMethod MSChapv2 -EncryptionLevel Required -RememberCredential -Force

# 高速で強い暗号 (AES-GCM) を使う。設定できない環境では Windows の既定 (AES-CBC) のままにする
try {
    Set-VpnConnectionIPsecConfiguration -ConnectionName $Name -AuthenticationTransformConstants GCMAES256 `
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

Write-Host "「$Name」を追加しました。設定 > ネットワークとインターネット > VPN から接続できます。"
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
try { Set-VpnConnectionProxy -ConnectionName $Name -AutoConfigurationScript '@PAC@' }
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
