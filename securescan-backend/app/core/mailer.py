import asyncio
from email.message import EmailMessage
import logging
import smtplib
import socket

import httpx

from app.core.config import get_settings

logger = logging.getLogger("securescan.mailer")


def _resolve_ipv4(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0]
    except Exception:
        pass
    return host


def _send_smtp_sync(to_email: str, subject: str, body: str) -> None:
    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.smtp_from_email or settings.smtp_username
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    ipv4_host = _resolve_ipv4(settings.smtp_host, settings.smtp_port)
    if settings.smtp_port == 465:
        with smtplib.SMTP_SSL(ipv4_host, settings.smtp_port, timeout=15) as server:
            server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(ipv4_host, settings.smtp_port, timeout=15) as server:
            if settings.smtp_use_tls:
                server.starttls()
            server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(msg)


async def _send_via_brevo(to_email: str, subject: str, body: str) -> None:
    settings = get_settings()
    sender_email = settings.smtp_from_email or settings.smtp_username or to_email
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={
                "api-key": settings.brevo_api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json={
                "sender": {"name": "SecureScan Security", "email": sender_email},
                "to": [{"email": to_email}],
                "subject": subject,
                "textContent": body,
            },
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Brevo API {resp.status_code}: {resp.text[:200]}")


async def _send_via_resend(to_email: str, subject: str, body: str) -> None:
    settings = get_settings()
    sender_email = settings.smtp_from_email if "@" in (settings.smtp_from_email or "") and not settings.smtp_from_email.endswith(".local") else "onboarding@resend.dev"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {settings.resend_api_key}",
                "Content-Type": "application/json",
            },
            json={
                "from": f"SecureScan Security <{sender_email}>",
                "to": [to_email],
                "subject": subject,
                "text": body,
            },
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Resend API {resp.status_code}: {resp.text[:200]}")


async def send_mfa_email(to_email: str, code: str, expires_minutes: int = 5) -> tuple[bool, str]:
    """
    Sends a 6-digit MFA code via HTTPS Email API (Brevo / Resend — works on Render Free Tier)
    or via IPv4-forced SMTP when configured.
    Returns (delivered, status_message).
    """
    settings = get_settings()
    subject = "Your SecureScan Verification Code (MFA)"
    body = (
        f"Hello,\n\n"
        f"Your SecureScan one-time verification code is: {code}\n\n"
        f"This code expires in {expires_minutes} minutes and can only be used once.\n"
        f"If you did not attempt to sign in, please change your password immediately.\n\n"
        f"— Nubicus SecureScan Security"
    )

    # 1. Prefer HTTPS Email APIs (port 443 — never blocked on Render Free Tier)
    if settings.brevo_api_key:
        try:
            await _send_via_brevo(to_email, subject, body)
            return True, f"Verification code sent to {to_email} via Brevo."
        except Exception as exc:
            logger.exception("Brevo HTTPS email delivery failed for %s", to_email)
            return False, f"Brevo delivery failed ({exc}); check BREVO_API_KEY."

    if settings.resend_api_key:
        try:
            await _send_via_resend(to_email, subject, body)
            return True, f"Verification code sent to {to_email} via Resend."
        except Exception as exc:
            logger.exception("Resend HTTPS email delivery failed for %s", to_email)
            return False, f"Resend delivery failed ({exc}); check RESEND_API_KEY."

    # 2. Fallback to IPv4-forced SMTP
    if not settings.smtp_configured:
        logger.warning("[DEV EMAIL MFA] To=%s | Code=%s (valid %dm)", to_email, code, expires_minutes)
        print(f"\n[SECURESCAN EMAIL MFA] To: {to_email} | Code: {code} (expires in {expires_minutes}m)\n")
        return False, f"Email delivery not configured; set BREVO_API_KEY or RESEND_API_KEY (recommended on Render) or SMTP_*."

    try:
        await asyncio.to_thread(_send_smtp_sync, to_email, subject, body)
        return True, f"Verification code sent to {to_email}."
    except Exception as exc:
        logger.exception("SMTP delivery failed for %s", to_email)
        return (
            False,
            f"SMTP delivery failed ({exc}). Render Free Tier blocks outbound SMTP ports 25/465/587 — set BREVO_API_KEY or RESEND_API_KEY in Render Environment Variables to send MFA emails over HTTPS.",
        )
