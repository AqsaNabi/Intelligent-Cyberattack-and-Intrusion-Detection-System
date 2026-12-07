
import streamlit as st
import pandas as pd

from services.api_client import APIClient, APIError


def extract_items(response):

    if isinstance(response, list):
        return response

    if isinstance(response, dict):
        for key in ("items", "results", "sessions", "alerts", "data"):
            if isinstance(response.get(key), list):
                return response[key]

    return []


def show_overview():

    st.title("Security Overview")
    st.caption(
        "Monitor network traffic, intrusion detections and security incidents."
    )

    token = st.session_state.get("token")

    if not token:
        st.error("Authentication required. Please log in again.")
        return

    api = APIClient(token=token)

    sessions = []
    alerts = []

    try:
        response = api.get(
            "/analysis/my-sessions",
            params={"limit": 50, "offset": 0}
        )
        sessions = extract_items(response)

    except APIError as e:
        st.warning(f"Could not load analysis sessions: {e}")

    try:
        response = api.get("/alerts/")
        alerts = extract_items(response)

    except APIError as e:
        st.warning(f"Could not load alerts: {e}")

    total_sessions = len(sessions)

    total_records = sum(
        int(s.get("total_records") or 0) for s in sessions
    )

    suspicious_records = sum(
        int(s.get("suspicious_records") or 0) for s in sessions
    )

    normal_records = sum(
        int(s.get("normal_records") or 0) for s in sessions
    )

    active_alerts = sum(
        1 for a in alerts
        if a.get("status") in (
            "new", "acknowledged", "investigating"
        )
    )

    st.markdown("### System Summary")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Analysis Sessions", f"{total_sessions:,}")
    col2.metric("Traffic Records", f"{total_records:,}")
    col3.metric("Suspicious Records", f"{suspicious_records:,}")
    col4.metric("Active Alerts", f"{active_alerts:,}")

    st.divider()

    left, right = st.columns(2)

    with left:
        st.markdown("### Traffic Distribution")

        if total_records:
            traffic_df = pd.DataFrame({
                "Traffic Type": ["Normal", "Suspicious"],
                "Records": [normal_records, suspicious_records]
            })

            st.bar_chart(
                traffic_df.set_index("Traffic Type"),
                color="#A78373"
            )
        else:
            st.info("No analyzed traffic available yet.")

    with right:
        st.markdown("### Alert Overview")

        if alerts:
            counts = {}

            for alert in alerts:
                severity = alert.get("severity", "Unknown").title()
                counts[severity] = counts.get(severity, 0) + 1

            alert_df = pd.DataFrame(
                list(counts.items()),
                columns=["Severity", "Count"]
            )

            st.bar_chart(
                alert_df.set_index("Severity"),
                color="#A78373"
            )
        else:
            st.info("No security alerts recorded yet.")

    st.divider()

    st.markdown("### Recent Analysis Sessions")

    if sessions:
        rows = []

        for session in sessions[:10]:
            rows.append({
                "Dataset": session.get("dataset_name", "Unknown"),
                "Total Records": session.get("total_records", 0),
                "Suspicious": session.get("suspicious_records", 0),
                "Status": session.get("status", "Unknown").title()
            })

        st.dataframe(
            pd.DataFrame(rows),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("Your analysis sessions will appear here.")
