import smtplib

SMTP_HOST = "mail.example.org"
SMTP_PASSWORD = "Wm9vLmtlZXBlcjIwMjQh"  # EXPECT: CWE-798


def send(msg):
    with smtplib.SMTP_SSL(SMTP_HOST) as smtp:
        smtp.login("notifications", SMTP_PASSWORD)
        smtp.send_message(msg)
