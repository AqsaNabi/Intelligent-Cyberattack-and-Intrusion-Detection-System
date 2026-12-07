
import streamlit as st
import pandas as pd

from services.api_client import APIClient, APIError


INCIDENT_STATUSES = [
    "open",
    "investigating",
    "resolved",
    "closed"
]


def extract_records(response):
    if isinstance(response, list):
        return response

    if isinstance(response, dict):
        for key in ["items", "incidents", "alerts", "data"]:
            if isinstance(response.get(key), list):
                return response[key]

    return []


def show_incidents():

    st.title("Incident Management")
    st.caption(
        "Create, investigate, track and resolve cybersecurity incidents."
    )

    token = st.session_state.get("token")

    if not token:
        st.error("Please log in again.")
        return

    api = APIClient(token=token)

    # --------------------------------------------------
    # LOAD INCIDENTS
    # --------------------------------------------------

    try:
        incidents = extract_records(
            api.get("/incidents/")
        )

    except APIError as e:
        st.error(f"Could not load incidents: {e}")
        return

    df = pd.DataFrame(incidents)

    # --------------------------------------------------
    # SUMMARY
    # --------------------------------------------------

    st.divider()
    st.subheader("Incident Overview")

    total = len(df)

    statuses = (
        df["status"].fillna("").str.lower()
        if "status" in df.columns
        else pd.Series([], dtype=str)
    )

    open_count = int(statuses.eq("open").sum())
    investigating_count = int(
        statuses.eq("investigating").sum()
    )
    resolved_count = int(statuses.eq("resolved").sum())
    closed_count = int(statuses.eq("closed").sum())

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Incidents", total)
    c2.metric("Open", open_count)
    c3.metric("Investigating", investigating_count)
    c4.metric("Resolved / Closed", resolved_count + closed_count)

    # --------------------------------------------------
    # CREATE INCIDENT
    # --------------------------------------------------

    st.divider()
    st.subheader("Create New Incident")

    with st.expander("Create an incident from a security alert"):

        try:
            alerts = extract_records(
                api.get("/alerts/")
            )

        except APIError as e:
            st.error(f"Could not load security alerts: {e}")
            alerts = []

        if not alerts:
            st.info(
                "No security alerts are available. "
                "An incident must be linked to an existing alert."
            )

        else:
            alert_options = {
                str(alert["id"]): alert
                for alert in alerts
                if alert.get("id") is not None
            }

            if alert_options:

                selected_alert_id = st.selectbox(
                    "Select Security Alert",
                    options=list(alert_options.keys()),
                    format_func=lambda alert_id: (
                        f"Alert #{alert_id} | "
                        f"{alert_options[alert_id].get('attack_type') or 'Unknown attack'} | "
                        f"{str(alert_options[alert_id].get('severity', 'N/A')).title()}"
                    )
                )

                with st.form("create_incident_form"):

                    incident_title = st.text_input(
                        "Incident Title",
                        placeholder="Example: Investigation of suspicious DDoS traffic"
                    )

                    investigation_notes = st.text_area(
                        "Initial Investigation Notes",
                        placeholder="Describe the suspicious activity and initial observations..."
                    )

                    submitted = st.form_submit_button(
                        "Create Incident",
                        use_container_width=True
                    )

                    if submitted:

                        if not incident_title.strip():
                            st.error("Incident title is required.")

                        else:
                            payload = {
                                "alert_id": int(selected_alert_id),
                                "incident_title": incident_title.strip(),
                                "investigation_notes": (
                                    investigation_notes.strip() or None
                                )
                            }

                            try:
                                api.post(
                                    "/incidents/",
                                    data=payload
                                )

                                st.success(
                                    "Incident created successfully."
                                )

                                st.rerun()

                            except APIError as e:
                                st.error(
                                    f"Could not create incident: {e}"
                                )

    # --------------------------------------------------
    # FILTERS
    # --------------------------------------------------

    st.divider()
    st.subheader("Incident Records")

    if df.empty:
        st.info("No incidents have been created yet.")
        return

    col1, col2 = st.columns(2)

    available_statuses = sorted(
        statuses.unique().tolist()
    )

    with col1:
        selected_statuses = st.multiselect(
            "Filter by Status",
            options=available_statuses,
            default=available_statuses
        )

    with col2:
        search = st.text_input(
            "Search Incident",
            placeholder="Incident ID or title"
        )

    filtered = df.copy()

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

        for column in ["id", "incident_title", "alert_id"]:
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
        f"Showing {len(filtered)} of {total} incidents."
    )

    display_columns = [
        "id",
        "alert_id",
        "incident_title",
        "assigned_to",
        "status",
        "created_at",
        "updated_at"
    ]

    display_columns = [
        column for column in display_columns
        if column in filtered.columns
    ]

    if not filtered.empty:
        st.dataframe(
            filtered[display_columns],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No incidents match your filters.")
        return

    # --------------------------------------------------
    # INCIDENT DETAILS
    # --------------------------------------------------

    st.divider()
    st.subheader("Incident Investigation")

    incident_options = {
        str(row["id"]): row
        for _, row in filtered.iterrows()
        if pd.notna(row.get("id"))
    }

    selected_incident_id = st.selectbox(
        "Select Incident",
        options=list(incident_options.keys()),
        format_func=lambda incident_id: (
            f"Incident #{incident_id} — "
            f"{incident_options[incident_id].get('incident_title', 'Untitled')}"
        )
    )

    if st.button("Load Incident Details"):

        try:
            details = api.get(
                f"/incidents/{selected_incident_id}"
            )

            st.session_state["incident_details"] = details
            st.session_state["incident_details_id"] = (
                selected_incident_id
            )

        except APIError as e:
            st.error(f"Could not retrieve incident: {e}")

    details = st.session_state.get("incident_details")

    if (
        details
        and str(
            st.session_state.get("incident_details_id")
        ) == selected_incident_id
    ):

        st.markdown("### Incident Information")

        left, right = st.columns(2)

        with left:
            st.write("**Incident ID:**", details.get("id"))
            st.write(
                "**Title:**",
                details.get("incident_title")
            )
            st.write(
                "**Linked Alert ID:**",
                details.get("alert_id")
            )

        with right:
            st.write(
                "**Assigned User ID:**",
                details.get("assigned_to") or "Unassigned"
            )
            st.write(
                "**Status:**",
                str(details.get("status", "N/A")).title()
            )
            st.write(
                "**Created At:**",
                details.get("created_at", "N/A")
            )

        st.markdown("### Investigation Notes")

        current_notes = details.get(
            "investigation_notes"
        ) or ""

        with st.form(
            f"update_incident_{selected_incident_id}"
        ):

            updated_notes = st.text_area(
                "Investigation Notes",
                value=current_notes,
                height=150
            )

            current_status = str(
                details.get("status", "open")
            ).lower()

            status_index = (
                INCIDENT_STATUSES.index(current_status)
                if current_status in INCIDENT_STATUSES
                else 0
            )

            new_status = st.selectbox(
                "Incident Status",
                options=INCIDENT_STATUSES,
                index=status_index,
                format_func=lambda value: value.title()
            )

            update_submitted = st.form_submit_button(
                "Save Investigation Updates"
            )

            if update_submitted:

                payload = {
                    "status": new_status,
                    "investigation_notes": (
                        updated_notes.strip() or None
                    )
                }

                try:
                    updated = api.patch(
                        f"/incidents/{selected_incident_id}/status",
                        data=payload
                    )

                    st.session_state["incident_details"] = updated

                    st.success(
                        "Incident investigation updated successfully."
                    )

                    st.rerun()

                except APIError as e:
                    st.error(
                        f"Could not update incident: {e}"
                    )
