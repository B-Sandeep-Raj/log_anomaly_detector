import win32evtlog
import csv

LOG_FILE = "collected_logs.csv"

def get_bulk_events(log_type, max_events=2000):
    server = "localhost"
    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    results = []
    total = win32evtlog.GetNumberOfEventLogRecords(hand)
    print(f"{log_type} log has {total} total records stored, pulling up to {max_events}...")

    while len(results) < max_events:
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        if not events:
            break
        for event in events:
            results.append({
                "log_type": log_type,
                "source": event.SourceName,
                "event_id": event.EventID,
                "time": event.TimeGenerated.Format(),
                "severity": event.EventType,
                "message": str(event.StringInserts)
            })
            if len(results) >= max_events:
                break
    return results

if __name__ == "__main__":
    all_logs = []
    for log_type in ["System", "Application", "Security"]:
        try:
            all_logs.extend(get_bulk_events(log_type, 2000))
        except Exception as e:
            print(f"Could not read {log_type}: {e}")

    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["log_type", "source", "event_id", "time", "severity", "message"])
        for log in all_logs:
            writer.writerow(log)

    print(f"Added {len(all_logs)} historical log entries to {LOG_FILE}")