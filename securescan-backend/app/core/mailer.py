import asyncio
from email.message import EmailMessage
import logging
import smtplib

from app.core.config import get_settings

logger = logging.getLogger("securescan.mailer")


def _send_smtp_sync(to_email: str, subject: str, body: str) -> None:
    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.smtp_from_email or settings.smtp_username
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
        if settings.smtp_use_tls:
            server.starttls()
        server.login(settings.smtp_username, settings.smtp_password)
        server.send_message(msg)


async def send_mfa_email(to_email: str, code: str, expires_minutes: int = 5) -> tuple[bool, str]:
    """
    Sends a 6-digit MFA code via SMTP when configured (e.g. Gmail App Password).
    In local development without SMTP credentials, logs the code cleanly so the user can test.
    Returns (delivered_via_smtp, status_message).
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

    if not settings.smtp_configured:
        logger.warning("[DEV EMAIL MFA] To=%s | Code=%s (valid %dm)", to_email, code, expires_minutes)
        print(f"\n[SECURESCAN EMAIL MFA] To: {to_email} | Code: {code} (expires in {expires_minutes}m)\n")
        return False, f"SMTP not configured in .env; generated dev MFA code for {to_email}."

    try:
        await asyncio.to_thread(_send_smtp_sync, to_email, subject, body)
        return True, f"Verification code sent to {to_email}."
    except Exception as exc:
        logger.exception("SMTP delivery failed for %s", to_email)
        return False, f"SMTP delivery failed ({exc}); check SMTP_* settings in .env."
