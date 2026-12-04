"""Email delivery via SMTP. In Docker, Mailpit receives everything; nothing leaves localhost."""
from __future__ import annotations

import logging

import aiosmtplib
from email.message import EmailMessage

from .config import get_settings

log = logging.getLogger("iam-sandbox.email")


async def send_email(to: str, subject: str, text_body: str, html_body: str | None = None) -> None:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    try:
        await aiosmtplib.send(
            msg,
            hostname=s.smtp_host,
            port=s.smtp_port,
            username=s.smtp_user,
            password=s.smtp_password,
            start_tls=s.smtp_tls,
        )
        log.info("email sent subject=%r to=%s", subject, to)
    except Exception as exc:  # noqa: BLE001
        # Sandbox: never fail the request because local mail is down; log redacted.
        log.warning("email delivery failed subject=%r to=%s error=%s", subject, to, exc)


async def send_activation_email(to: str, full_name: str, activation_url: str) -> None:
    text = (
        f"Hello {full_name or to},\n\n"
        "Welcome to the IAM sandbox. This is a first connection / account activation.\n"
        f"Activate your account (and set your password) here:\n{activation_url}\n\n"
        "This synthetic email was captured locally (Mailpit). No external delivery happened.\n"
    )
    await send_email(to, "[iam-sandbox] Activate your account", text)


async def send_password_reset_email(to: str, full_name: str, reset_url: str) -> None:
    text = (
        f"Hello {full_name or to},\n\n"
        "A password reset was requested for your IAM sandbox account.\n"
        f"Reset your password here:\n{reset_url}\n\n"
        "If you did not request this, you can ignore this message.\n"
        "This synthetic email was captured locally (Mailpit). No external delivery happened.\n"
    )
    await send_email(to, "[iam-sandbox] Password reset", text)
