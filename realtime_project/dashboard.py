import streamlit as st
import pandas as pd
import pickle
import win32evtlog
from scipy.sparse import hstack
from streamlit_autorefresh import st_autorefresh

st.set_page_config(page_title="Real-Time Log Anomaly Detection", page_icon="🔍", layout="wide")

# Auto-refresh every 5 seconds without a full page flash
st_autorefresh(interval=5000, key="log_refresh")

# Load model
with open("isolation_forest_model.pkl", "rb") as f:
    model = pickle.load(f)
with open("vectorizer.pkl", "rb") as f:
    vectorizer = pickle.load(f)

def get_recent_events(log_type="System", count=10):
    hand = win32evtlog.OpenEventLog("localhost", log_type)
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

def score_log(log):
    text = str(log["source"]) + " " + str(log["message"])
    text_feat = vectorizer.transform([text])
    numeric_feat = [[log["event_id"], log["severity"]]]
    X = hstack([text_feat, numeric_feat])
    pred = model.predict(X)[0]
    return "ANOMALY" if pred == -1 else "Normal"

SEVERITY_MAP = {1: "Error", 2: "Warning", 4: "Information", 8: "Success Audit", 16: "Failure Audit"}

if "log_history" not in st.session_state:
    st.session_state.log_history = pd.DataFrame(
        columns=["time", "log_type", "source", "event_id", "severity", "status"]
    )
if "seen_ids" not in st.session_state:
    st.session_state.seen_ids = set()

# --- Sidebar ---
st.sidebar.title("⚙️ Controls")
log_type_filter = st.sidebar.multiselect(
    "Show log types", ["System", "Application", "Security"],
    default=["System", "Application", "Security"]
)
status_filter = st.sidebar.radio("Show status", ["All", "Anomaly only", "Normal only"])
st.sidebar.markdown("---")
st.sidebar.caption("Model: Isolation Forest (unsupervised)")
st.sidebar.caption("Trained on real Windows Event Logs")

# --- Collect new logs ---
for log_type in ["System", "Application", "Security"]:
    try:
        logs = get_recent_events(log_type, 10)
    except Exception:
        continue
    for log in logs:
        key = (log["source"], log["event_id"], log["time"])
        if key in st.session_state.seen_ids:
            continue
        st.session_state.seen_ids.add(key)
        status = score_log(log)
        new_row = pd.DataFrame([{
            "time": log["time"],
            "log_type": log["log_type"],
            "source": log["source"],
            "event_id": log["event_id"],
            "severity": SEVERITY_MAP.get(log["severity"], log["severity"]),
            "status": status
        }])
        st.session_state.log_history = pd.concat(
            [new_row, st.session_state.log_history], ignore_index=True
        )

df = st.session_state.log_history.head(500)

# Apply filters
view_df = df[df["log_type"].isin(log_type_filter)]
if status_filter == "Anomaly only":
    view_df = view_df[view_df["status"] == "ANOMALY"]
elif status_filter == "Normal only":
    view_df = view_df[view_df["status"] == "Normal"]

# --- Header ---
st.title("🔍 Real-Time Log Anomaly Detection Dashboard")
st.caption("Live monitoring of Windows System, Application, and Security logs using Isolation Forest")

# --- Metrics ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Logs Processed", len(df))
col2.metric("Anomalies Detected", int((df["status"] == "ANOMALY").sum()))
col3.metric("Normal Logs", int((df["status"] == "Normal").sum()))
anomaly_rate = (df["status"] == "ANOMALY").sum() / len(df) * 100 if len(df) > 0 else 0
col4.metric("Anomaly Rate", f"{anomaly_rate:.1f}%")

st.markdown("---")

# --- Charts ---
chart_col1, chart_col2 = st.columns(2)
with chart_col1:
    st.subheader("Anomalies by Log Type")
    anomaly_counts = df[df["status"] == "ANOMALY"]["log_type"].value_counts()
    if not anomaly_counts.empty:
        st.bar_chart(anomaly_counts)
    else:
        st.info("No anomalies detected yet.")

with chart_col2:
    st.subheader("Logs by Type (All)")
    st.bar_chart(df["log_type"].value_counts())

st.markdown("---")

# --- Table ---
st.subheader(f"Recent Logs — showing {len(view_df)} of {len(df)}")

def highlight_anomaly(row):
    color = "background-color: #ff4b4b; color: white;" if row["status"] == "ANOMALY" else ""
    return [color] * len(row)

if not view_df.empty:
    st.dataframe(
        view_df.head(50).style.apply(highlight_anomaly, axis=1),
        use_container_width=True,
        height=400
    )
else:
    st.info("No logs match the current filters.")