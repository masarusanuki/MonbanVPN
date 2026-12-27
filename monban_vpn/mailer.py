"""SMTP 送信。平文 SMTP は使わず、証明書も必ず検証する。"""
from __future__ import annotations

import smtplib
import ssl
from collections.abc import Mapping
from typing import Any
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid


def temporary(error: BaseException) -> bool:
    """時間をおけば送れる見込みがある失敗か (混雑、接続数の制限、切断)。"""
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return all(400 <= code < 500 for code, _ in error.recipients.values())
    if isinstance(error, smtplib.SMTPResponseException):
        return 400 <= error.smtp_code < 500
    return isinstance(error, (smtplib.SMTPServerDisconnected, ConnectionResetError, TimeoutError))


def send(conf: Mapping[str, Any], to: str, subject: str, body: str) -> None:
    if not conf.get("smtp_host") or not conf.get("smtp_from"):
        raise RuntimeError("SMTP が未設定です")
    msg = EmailMessage()
    msg["From"] = formataddr((conf.get("smtp_from_name", ""), conf["smtp_from"]))
    if conf.get("smtp_reply_to"):
        msg["Reply-To"] = conf["smtp_reply_to"]
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=conf["smtp_from"].rpartition("@")[2])
    msg.set_content(body)
    ctx = ssl.create_default_context()
    host, port = conf["smtp_host"], int(conf["smtp_port"])
    if conf["smtp_security"] == "tls":
        client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx)
    else:
        client = smtplib.SMTP(host, port, timeout=15)
    with client:
        if conf["smtp_security"] != "tls":
            client.starttls(context=ctx)
        if conf.get("smtp_user"):
            client.login(conf["smtp_user"], conf["smtp_password"])
        client.send_message(msg)
