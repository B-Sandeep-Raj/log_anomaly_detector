import win32evtlog
import pandas as pd
import pickle
import time
import smtplib
from email.mime.text import MIMEText
from scipy.sparse import hstack
from email_config import SENDER_EMAIL, APP_PASSWORD, RECEIVER_EMAIL


# Load trained Isolation Forest model
with open("isolation_forest_model.pkl", "rb") as f:
    model = pickle.load(f)

# Load trained vectorizer
with open("vectorizer.pkl", "rb") as f:
    vectorizer = pickle.load(f)


def send_alert_email(log):
    subject = f"CRITICAL Anomaly Detected: {log['source']}"

    body = f"""
Critical security anomaly detected in real-time log monitoring.

Log Type: {log['log_type']}
Source: {log['source']}
Event ID: {log['event_id']}
Time: {log['time']}
Severity: {log['severity']}
Message: {log['message']}
"""

    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = SENDER_EMAIL
    msg["To"] = RECEIVER_EMAIL

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(SENDER_EMAIL, APP_PASSWORD)
            server.sendmail(
                SENDER_EMAIL,
                RECEIVER_EMAIL,
                msg.as_string()
            )

        print("  -> Alert email sent!")

    except Exception as e:
        print(f"  -> Failed to send email: {e}")


def get_recent_events(log_type="System", count=10):
    hand = win32evtlog.OpenEventLog("localhost", log_type)

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    events = win32evtlog.ReadEventLog(hand, flags, 0)

    results = []

    for event in events[:count]:
        results.append({
            "log_type": log_type,
            "source": event.SourceName,
            "event_id": event.EventID,
            "time": event.TimeGenerated.Format(),
            "severity": event.EventType,
            "message": str(event.StringInserts)
        })

    win32evtlog.CloseEventLog(hand)

    return results


def score_log(log):
    # Combine source and message for text-based anomaly detection
    text = str(log["source"]) + " " + str(log["message"])

    # Convert text into TF-IDF/vectorized features
    text_feat = vectorizer.transform([text])

    # Numeric features
    numeric_feat = [[
        log["event_id"],
        log["severity"]
    ]]

    # Combine text + numeric features
    X = hstack([text_feat, numeric_feat])

    # Isolation Forest prediction
    pred = model.predict(X)[0]

    return pred == -1  # True = anomaly


if __name__ == "__main__":

    print("Starting real-time anomaly detector...")
    print("Monitoring System, Application and Security logs.")
    print("Press Ctrl+C to stop.")

    seen_ids = set()

    try:

        while True:

            for log_type in ["System", "Application", "Security"]:

                try:
                    logs = get_recent_events(log_type, 10)

                except Exception as e:
                    print(f"Error reading {log_type} logs: {e}")
                    continue

                for log in logs:

                    # Create unique identifier for each event
                    key = (
                        log["source"],
                        log["event_id"],
                        log["time"]
                    )

                    # Skip already processed events
                    if key in seen_ids:
                        continue

                    seen_ids.add(key)

                    # Run anomaly detection
                    is_anomaly = score_log(log)

                    status = "ANOMALY" if is_anomaly else "normal"

                    print(
                        f"[{log['time']}] "
                        f"{log['log_type']} | "
                        f"{log['source']} | "
                        f"Event ID: {log['event_id']} | "
                        f"{status}"
                    )

                    # --------------------------------------------------
                    # FAILED LOGIN DETECTION
                    # --------------------------------------------------

                    is_failed_login = log["event_id"] in (
                        4625,  # Windows failed logon
                        529,   # Older Windows failed logon
                        4771,  # Kerberos pre-authentication failed
                        4776   # NTLM authentication failed
                    )

                    # --------------------------------------------------
                    # ALERT LOGIC
                    # --------------------------------------------------

                    if is_failed_login:

                        print(
                            "  -> FAILED LOGIN ATTEMPT detected. "
                            "Sending email alert..."
                        )

                        send_alert_email(log)

                    elif is_anomaly and log["severity"] in [1, 16]:

                        print(
                            "  -> CRITICAL anomaly "
                            "(severity=1 or 16). "
                            "Sending email alert..."
                        )

                        send_alert_email(log)

            # Wait before checking for new events
            time.sleep(5)

    except KeyboardInterrupt:

        print("\nStopped real-time detector.")