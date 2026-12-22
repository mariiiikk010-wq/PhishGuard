
import os
import smtplib
from email.message import EmailMessage
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def send_verification_email(to_email: str, verification_url: str):
    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_email = os.getenv("SMTP_EMAIL")
    smtp_password = os.getenv("SMTP_PASSWORD")

    if not all([smtp_host, smtp_email, smtp_password]):
        raise RuntimeError(
            "SMTP configuration is incomplete. "
            "Check SMTP_HOST, SMTP_EMAIL and SMTP_PASSWORD in .env."
        )

    message = EmailMessage()
    message["Subject"] = "Confirm your PhishGuard email"
    message["From"] = f"PhishGuard <{smtp_email}>"
    message["To"] = to_email

    message.set_content(
        f"""
Hello!

Thank you for registering with PhishGuard.

To verify your email address, open the following link:

{verification_url}

This link expires in 30 minutes and can only be used once.

If you did not create this account, you can ignore this email.

PhishGuard Team
        """
    )

    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(smtp_email, smtp_password)
        server.send_message(message)

def send_password_reset_email(to_email: str, reset_url: str):
    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_email = os.getenv("SMTP_EMAIL")
    smtp_password = os.getenv("SMTP_PASSWORD")

    if not all([smtp_host, smtp_email, smtp_password]):
        raise RuntimeError(
            "SMTP configuration is incomplete. "
            "Check SMTP_HOST, SMTP_EMAIL and SMTP_PASSWORD in .env."
        )

    message = EmailMessage()
    message["Subject"] = "Reset your PhishGuard password"
    message["From"] = f"PhishGuard <{smtp_email}>"
    message["To"] = to_email

    message.set_content(
        f"""
Hello!

We received a request to reset your PhishGuard password.

To choose a new password, open this link:

{reset_url}

This link expires in 30 minutes and can only be used once.

If you did not request a password reset, you can ignore this email.
Your current password will remain unchanged.

PhishGuard Team
        """
    )

    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(smtp_email, smtp_password)
        server.send_message(message)
