"""SMTP delivery for Support LTU account-security emails."""

import smtplib
import ssl

from email.message import EmailMessage

from flask import current_app


class EmailDeliveryError(RuntimeError):
    """Raised when an email cannot be delivered through the configured SMTP service."""


def send_email(recipient, subject, body):
    """
    Send a plain-text email using the configured SMTP server.

    SMTP configuration and transport failures are reported through
    EmailDeliveryError. Other application errors are not disguised
    as delivery failures.

    The function never logs message contents or authentication secrets.
    """
    config = current_app.config

    required = (
        config.get("MAIL_SERVER"),
        config.get("MAIL_DEFAULT_SENDER"),
    )

    if not all(required):
        raise EmailDeliveryError("SMTP delivery is not configured.")

    server_name = config["MAIL_SERVER"]
    port = config.get("MAIL_PORT", 587)
    username = config.get("MAIL_USERNAME")
    password = config.get("MAIL_PASSWORD")
    use_tls = config.get("MAIL_USE_TLS", True)

    # Never send SMTP credentials over an unencrypted connection.
    if not use_tls and (username or password):
        raise EmailDeliveryError(
            "SMTP credentials require TLS encryption."
        )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config["MAIL_DEFAULT_SENDER"]
    message["To"] = recipient
    message.set_content(body)

    try:
        if use_tls:
            context = ssl.create_default_context()

            with smtplib.SMTP(server_name, port, timeout=15) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()

                if username:
                    server.login(username, password or "")

                server.send_message(message)
        else:
            with smtplib.SMTP(server_name, port, timeout=15) as server:
                server.send_message(message)

    except (OSError, smtplib.SMTPException):
        # Keep SMTP server responses and internal connection details private.
        raise EmailDeliveryError(
            "The email could not be delivered."
        ) from None


def send_activation_email(recipient, invitation_url, otp):
    """Send the invitation link and its separate verification OTP."""
    body = f"""Hello,

An account has been created for you on Support LTU.

To activate your account:

1. Open the invitation link below.
2. Enter the six-digit verification code.
3. Create your own password.
4. Review and acknowledge the privacy notice.

Invitation link:
{invitation_url}

Verification code:
{otp}

The verification code expires in 5 minutes.

If you were not expecting this invitation, you can ignore this email.

Support LTU
Leeds Trinity University
"""

    send_email(
        recipient,
        "Your Support LTU account invitation",
        body,
    )


def send_activation_otp(recipient, otp):
    """Send a replacement OTP without exposing an invitation token."""
    body = f"""Hello,

Your Support LTU account verification code is:

{otp}

This code expires in 5 minutes.

If you did not request this code, you can ignore this email.

Support LTU
Leeds Trinity University
"""

    send_email(
        recipient,
        "Your Support LTU verification code",
        body,
    )