from email.message import EmailMessage
import smtplib
import ssl


def send_password_reset_otp(config, recipient, otp):
    username = config.get("MAIL_USERNAME", "")
    password = config.get("MAIL_PASSWORD", "")
    host = config.get("MAIL_SERVER", "smtp.gmail.com").strip().lower()
    if host == "smtp.gmail.com":
        # Google displays app passwords in groups; spaces are visual separators.
        password = "".join(password.split())
    else:
        password = password.strip()
    sender = config.get("MAIL_DEFAULT_SENDER") or username
    if not sender:
        raise RuntimeError("Email sender is not configured.")
    if config.get("MAIL_USE_TLS") and config.get("MAIL_USE_SSL"):
        raise RuntimeError("Choose either SMTP TLS or SMTP SSL, not both.")

    message = EmailMessage()
    message["Subject"] = "Your Sentinel password reset code"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Your Sentinel password reset code is: {otp}\n\n"
        "This code expires in 10 minutes and can be used only once. "
        "If you did not request a password reset, you can ignore this email."
    )

    port = int(config.get("MAIL_PORT", 587))
    timeout = 15
    if config.get("MAIL_USE_SSL"):
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context()) as smtp:
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            if config.get("MAIL_USE_TLS"):
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
