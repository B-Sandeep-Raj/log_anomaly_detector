import smtplib
from email.mime.text import MIMEText
from email_config import SENDER_EMAIL, APP_PASSWORD, RECEIVER_EMAIL

msg = MIMEText("This is a test email from the anomaly detector project.")
msg["Subject"] = "Test Alert Email"
msg["From"] = SENDER_EMAIL
msg["To"] = RECEIVER_EMAIL

try:
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(SENDER_EMAIL, APP_PASSWORD)
        server.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
    print("Test email sent successfully!")
except Exception as e:
    print(f"FAILED: {e}")