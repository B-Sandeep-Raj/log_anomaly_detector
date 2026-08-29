import win32evtlog
import csv
import time
import os

LOG_FILE = "collected_logs.csv"

def get_recent_events(log_type="System", count=20):
    server = "localhost"
    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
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
    return results

def write_logs(logs):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["log_type", "source", "event_id", "time", "severity", "message"])
        if not file_exists:
            writer.writeheader()
        for log in logs:
            writer.writerow(log)

if __name__ == "__main__":
    print("Starting log collector... Press Ctrl+C to stop.")
    seen_ids = set()
    try:
        while True:
            all_logs = []
            for log_type in ["System", "Security", "Application"]:
                try:
                    logs = get_recent_events(log_type, 20)
                    all_logs.extend(logs)
                except Exception as e:
                    print(f"Could not read {log_type}: {e}")

            new_logs = []
            for log in all_logs:
                key = (log["source"], log["event_id"], log["time"])
                if key not in seen_ids:
                    seen_ids.add(key)
                    new_logs.append(log)

            if new_logs:
                write_logs(new_logs)
                print(f"Collected {len(new_logs)} new log entries...")

            time.sleep(5)
    except KeyboardInterrupt:
        print("Stopped log collector.")