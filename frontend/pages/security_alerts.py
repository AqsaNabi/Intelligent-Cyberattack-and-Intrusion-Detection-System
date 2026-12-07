
import streamlit as st
import pandas as pd

from services.api_client import APIClient, APIError


STATUSES = [
    "new",
    "acknowledged",
    "investigating",
    "resolved"
]

SEVERITIES = [
    "low",
    "medium",
    "high",
    "critical"
]


def load_alerts(api):
    response = api.get("/alerts/")

    if isinstance(response, list):
        return response

    if isinstance(response, dict):
        for key in ["alerts", "items", "data"]:
            if isinstance(response.get(key), list):
                return response[key]

    return []


def show_security_alerts():

    st.title("Security Alerts")
    st.caption(
        "Monitor detected threats, review their severity, "
        "and manage security alert investigations."
    )

    token = st.session_state.get("token")

    if not token:
        st.error("Please log in again.")
        return

    api = APIClient(token=token)

    # --------------------------------------------------
    # LOAD ALERTS
    # --------------------------------------------------

    col_refresh, col_info = st.columns([1, 4])

    with col_refresh:
        refresh = st.button(
            "Refresh Alerts",
            use_container_width=True
        )

    if refresh:
        st.rerun()

    try:
        alerts = load_alerts(api)

    except APIError as e:
        st.error(f"Unable to load security alerts: {e}")
        return

    if not alerts:
        st.info("No security alerts have been generated yet.")
        return

    df = pd.DataFrame(alerts)

    # --------------------------------------------------
    # SUMMARY
    # --------------------------------------------------

    st.divider()
    st.subheader("Alert Overview")

    total_alerts = len(df)

    severity_series = (
        df["severity"].fillna("").str.lower()
        if "severity" in df.columns
        else pd.Series([], dtype=str)
    )

    status_series = (
        df["status"].fillna("").str.lower()
        if "status" in df.columns
        else pd.Series([], dtype=str)
    )

    critical_count = int(
        severity_series.eq("critical").sum()
    )

    high_count = int(
        severity_series.eq("high").sum()
    )

    active_count = int(
        (~status_series.isin(["resolved"])).sum()
    )

    new_count = int(
        status_series.eq("new").sum()
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Alerts", f"{total_alerts:,}")
    c2.metric("Critical Alerts", f"{critical_count:,}")
    c3.metric("High Alerts", f"{high_count:,}")
    c4.metric("Unresolved Alerts", f"{active_count:,}")

    st.caption(
        f"{new_count} alerts are currently awaiting acknowledgement."
    )

    # --------------------------------------------------
    # FILTERS
    # --------------------------------------------------

    st.divider()
    st.subheader("Filter Alerts")

    f1, f2, f3 = st.columns(3)

    with f1:
        available_severities = sorted(
            severity_series.unique().tolist()
        )

        selected_severities = st.multiselect(
            "Severity",
            options=available_severities,
            default=available_severities
        )

    with f2:
        available_statuses = sorted(
            status_series.unique().tolist()
        )

        selected_statuses = st.multiselect(
            "Status",
            options=available_statuses,
            default=available_statuses
        )

    with f3:
        search = st.text_input(
            "Search alerts",
            placeholder="Alert ID or attack type"
        )

    filtered = df.copy()

    if "severity" in filtered.columns:
        filtered = filtered[
            filtered["severity"]
            .fillna("")
            .str.lower()
            .isin(selected_severities)
        ]

    if "status" in filtered.columns:
        filtered = filtered[
            filtered["status"]
            .fillna("")
            .str.lower()
            .isin(selected_statuses)
        ]

    if search.strip():

        search_mask = pd.Series(
            False,
            index=filtered.index
        )

        for column in ["id", "attack_type", "title"]:
            if column in filtered.columns:
                search_mask |= (
                    filtered[column]
                    .fillna("")
                    .astype(str)
                    .str.contains(
                        search.strip(),
                        case=False,
                        regex=False
                    )
                )

        filtered = filtered[search_mask]

    st.caption(
        f"Displaying {len(filtered)} of {total_alerts} loaded alerts."
    )

    # --------------------------------------------------
    # ALERT TABLE
    # --------------------------------------------------

    st.divider()
    st.subheader("Alert Records")

    display_columns = [
        "id",
        "title",
        "attack_type",
        "severity",
        "status",
        "created_at",
        "updated_at"
    ]

    display_columns = [
        column for column in display_columns
        if column in filtered.columns
    ]

    if filtered.empty:
        st.info("No alerts match the selected filters.")

    else:
        st.dataframe(
            filtered[display_columns],
            use_container_width=True,
            hide_index=True
        )

    # --------------------------------------------------
    # ALERT DETAILS
    # --------------------------------------------------

    st.divider()
    st.subheader("Alert Investigation")

    if filtered.empty:
        return

    valid_alerts = {
        str(row["id"]): row
        for _, row in filtered.iterrows()
        if pd.notna(row.get("id"))
    }

    selected_alert_id = st.selectbox(
        "Select an alert",
        options=list(valid_alerts.keys()),
        format_func=lambda alert_id: (
            f"Alert #{alert_id} — "
            f"{valid_alerts[alert_id].get('attack_type') or 'Unknown attack'}"
        )
    )

    if st.button(
        "Load Alert Details",
        use_container_width=False
    ):

        try:
            details = api.get(
                f"/alerts/{selected_alert_id}"
            )

            st.session_state["selected_alert_details"] = details
            st.session_state["selected_alert_id"] = selected_alert_id

        except APIError as e:
            st.error(f"Unable to retrieve alert details: {e}")

    details = st.session_state.get("selected_alert_details")

    if (
        details
        and str(st.session_state.get("selected_alert_id"))
        == selected_alert_id
    ):

        st.markdown("### Alert Information")

        d1, d2 = st.columns(2)

        with d1:
            st.write("**Alert ID:**", details.get("id"))
            st.write("**Title:**", details.get("title"))
            st.write(
                "**Attack Type:**",
                details.get("attack_type") or "Unknown"
            )
            st.write(
                "**Severity:**",
                str(details.get("severity", "N/A")).title()
            )

        with d2:
            st.write(
                "**Status:**",
                str(details.get("status", "N/A")).title()
            )
            st.write(
                "**Detection Result ID:**",
                details.get("detection_result_id", "N/A")
            )
            st.write(
                "**Created At:**",
                details.get("created_at", "N/A")
            )
            st.write(
                "**Updated At:**",
                details.get("updated_at", "N/A")
            )

        st.markdown("### Description")

        st.write(
            details.get("description")
            or "No additional description is available."
        )

        st.markdown("### Update Alert Status")

        current_status = str(
            details.get("status", "new")
        ).lower()

        if current_status in STATUSES:
            default_index = STATUSES.index(current_status)
        else:
            default_index = 0

        new_status = st.selectbox(
            "Choose new status",
            options=STATUSES,
            index=default_index,
            format_func=lambda value: value.replace(
                "_", " "
            ).title(),
            key=f"alert_status_{selected_alert_id}"
        )

        if st.button(
            "Update Alert Status",
            use_container_width=False
        ):

            if new_status == current_status:
                st.info("The alert already has this status.")

            else:
                try:
                    updated = api.patch(
                        f"/alerts/{selected_alert_id}/status",
                        data={"status": new_status}
                    )

                    st.session_state[
                        "selected_alert_details"
                    ] = updated

                    st.success(
                        f"Alert #{selected_alert_id} updated to "
                        f"{new_status.replace('_', ' ').title()}."
                    )

                    st.rerun()

                except APIError as e:
                    st.error(f"Status update failed: {e}")
