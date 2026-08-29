import win32evtlog
import datetime

def get_recent_events(log_type="System", count=10):
    server = "localhost"
    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(hand, flags, 0)

    results = []
    for event in events[:count]:
        results.append({
            "source": event.SourceName,
            "event_id": event.EventID,
            "time": event.TimeGenerated.Format(),
            "type": event.EventType,
            "message": str(event.StringInserts)
        })
    return results

if __name__ == "__main__":
    logs = get_recent_events("System", 10)
    for log in logs:
        print(log)