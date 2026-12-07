
import streamlit as st
import pandas as pd

from services.api_client import APIClient, APIError


def extract_items(response):
    """Normalize API responses into a list."""

    if isinstance(response, list):
        return response

    if isinstance(response, dict):
        for key in ["items", "results", "sessions", "data"]:
            if isinstance(response.get(key), list):
                return response[key]

    return []


def format_score(value):
    if value is None:
        return "N/A"

    try:
        return f"{float(value):.2%}"
    except (ValueError, TypeError):
        return "N/A"


def show_detection_results():

    st.title("Detection Results")
    st.caption(
        "Inspect network traffic predictions and suspicious activity "
        "identified by the intrusion detection system."
    )

    token = st.session_state.get("token")

    if not token:
        st.error("Please log in again.")
        st.stop()

    api = APIClient(token=token)

    # -------------------------------------------------
    # LOAD ANALYSIS SESSIONS
    # -------------------------------------------------

    try:
        sessions_response = api.get("/analysis/my-sessions")
        sessions = extract_items(sessions_response)

    except APIError as e:
        st.error(f"Could not load analysis sessions: {e}")
        return

    if not sessions:
        st.info("No analysis sessions are available yet.")
        return

    st.divider()

    st.subheader("Select Analysis Session")

    session_options = {
        str(session.get("id")): session
        for session in sessions
        if session.get("id") is not None
    }

    if not session_options:
        st.warning("No valid analysis session IDs were returned.")
        return

    session_ids = list(session_options.keys())

    preferred_session = st.session_state.get(
        "last_analysis_session_id"
    )

    default_index = 0

    if preferred_session is not None:
        preferred_session = str(preferred_session)

        if preferred_session in session_ids:
            default_index = session_ids.index(preferred_session)

    selected_session_id = st.selectbox(
        "Analysis Session",
        options=session_ids,
        index=default_index,
        format_func=lambda sid: (
            f"Session #{sid} — "
            f"{session_options[sid].get('dataset_name', 'Unnamed dataset')}"
        )
    )

    selected_session = session_options[selected_session_id]

    st.caption(
        f"Dataset: {selected_session.get('dataset_name', 'Unknown')} "
        f"| Status: {selected_session.get('status', 'Unknown')}"
    )

    # -------------------------------------------------
    # LOAD DETECTIONS
    # -------------------------------------------------

    try:
        detections_response = api.get(
            f"/detections/session/{selected_session_id}"
        )

        detections = extract_items(detections_response)

    except APIError as e:
        st.error(f"Could not load detection records: {e}")
        return

    if not detections:
        st.info("No detection records found for this session.")
        return

    df = pd.DataFrame(detections)

    # -------------------------------------------------
    # SUMMARY METRICS
    # -------------------------------------------------

    total = len(df)

    labels = (
        df["predicted_label"].fillna("Unknown").astype(str)
        if "predicted_label" in df.columns
        else pd.Series(["Unknown"] * total)
    )

    benign_count = int(
        labels.str.upper().eq("BENIGN").sum()
    )

    suspicious_count = total - benign_count

    critical_count = 0

    if "severity" in df.columns:
        critical_count = int(
            df["severity"].fillna("").str.lower().eq("critical").sum()
        )

    st.divider()
    st.subheader("Detection Summary")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Records Loaded", f"{total:,}")
    c2.metric("Normal Predictions", f"{benign_count:,}")
    c3.metric("Non-BENIGN Predictions", f"{suspicious_count:,}")
    c4.metric("Critical Severity", f"{critical_count:,}")

    st.caption(
        "These counts describe the records returned by the current API "
        "(up to 100). Non-BENIGN predictions are not necessarily the "
        "same as all suspicious records because anomaly detection can "
        "also flag a BENIGN prediction."
    )

    # -------------------------------------------------
    # FILTERS
    # -------------------------------------------------

    st.divider()
    st.subheader("Filter Detection Records")

    col1, col2, col3 = st.columns(3)

    filtered_df = df.copy()

    with col1:
        available_labels = sorted(
            labels.unique().tolist()
        )

        selected_labels = st.multiselect(
            "Predicted Attack",
            options=available_labels,
            default=available_labels
        )

    with col2:
        severity_values = (
            df["severity"].fillna("None").astype(str).unique().tolist()
            if "severity" in df.columns
            else []
        )

        available_severities = sorted(severity_values)

        selected_severities = st.multiselect(
            "Severity",
            options=available_severities,
            default=available_severities
        )

    with col3:
        search_text = st.text_input(
            "Search Detection ID or CSV Row",
            placeholder="Enter ID or row number"
        )

    if "predicted_label" in filtered_df.columns:
        filtered_df = filtered_df[
            filtered_df["predicted_label"]
            .fillna("Unknown")
            .astype(str)
            .isin(selected_labels)
        ]

    if "severity" in filtered_df.columns:
        filtered_df = filtered_df[
            filtered_df["severity"]
            .fillna("None")
            .astype(str)
            .isin(selected_severities)
        ]

    if search_text.strip():
        search_columns = [
            column for column in ["id", "source_row_number"]
            if column in filtered_df.columns
        ]

        if search_columns:
            search_mask = pd.Series(
                False,
                index=filtered_df.index
            )

            for column in search_columns:
                search_mask |= (
                    filtered_df[column]
                    .astype(str)
                    .str.contains(search_text.strip(), case=False)
                )

            filtered_df = filtered_df[search_mask]

    st.caption(
        f"Showing {len(filtered_df)} of {total} loaded records."
    )

    # -------------------------------------------------
    # DETECTION TABLE
    # -------------------------------------------------

    st.divider()
    st.subheader("Detection Records")

    display_columns = [
        "id",
        "source_row_number",
        "predicted_label",
        "confidence_score",
        "anomaly_score",
        "severity",
        "detected_at"
    ]

    display_columns = [
        column for column in display_columns
        if column in filtered_df.columns
    ]

    table_df = filtered_df[display_columns].copy()

    if "confidence_score" in table_df.columns:
        table_df["confidence_score"] = table_df[
            "confidence_score"
        ].apply(format_score)

    if "anomaly_score" in table_df.columns:
        table_df["anomaly_score"] = table_df[
            "anomaly_score"
        ].apply(
            lambda value: (
                f"{float(value):.6f}"
                if pd.notna(value)
                else "N/A"
            )
        )

    st.dataframe(
        table_df,
        use_container_width=True,
        hide_index=True
    )

    # -------------------------------------------------
    # INDIVIDUAL DETECTION DETAILS
    # -------------------------------------------------

    st.divider()
    st.subheader("Inspect Individual Detection")

    if filtered_df.empty:
        st.info("No records match your selected filters.")
        return

    detection_options = {
        str(row["id"]): row
        for _, row in filtered_df.iterrows()
        if pd.notna(row.get("id"))
    }

    if not detection_options:
        st.info("No valid detection IDs are available.")
        return

    selected_detection_id = st.selectbox(
        "Select Detection",
        options=list(detection_options.keys()),
        format_func=lambda detection_id: (
            f"Detection #{detection_id} — "
            f"CSV Row "
            f"{detection_options[detection_id].get('source_row_number', 'N/A')}"
        )
    )

    if st.button("View Full Detection Details"):

        try:
            details = api.get(
                f"/detections/{selected_detection_id}"
            )

            st.markdown("### Detection Information")

            detail_col1, detail_col2 = st.columns(2)

            with detail_col1:
                st.write(
                    "**Predicted Label:**",
                    details.get("predicted_label", "N/A")
                )

                st.write(
                    "**Confidence Score:**",
                    format_score(details.get("confidence_score"))
                )

                st.write(
                    "**Severity:**",
                    details.get("severity") or "None"
                )

            with detail_col2:
                st.write(
                    "**Detection ID:**",
                    details.get("id", "N/A")
                )

                st.write(
                    "**CSV Row:**",
                    details.get("source_row_number", "N/A")
                )

                anomaly_score = details.get("anomaly_score")

                st.write(
                    "**Anomaly Score:**",
                    f"{anomaly_score:.6f}"
                    if anomaly_score is not None
                    else "N/A"
                )

            st.markdown("### Original Network Features")

            features = details.get("record_features")

            if isinstance(features, dict) and features:

                features_df = pd.DataFrame(
                    features.items(),
                    columns=["Feature", "Value"]
                )

                st.dataframe(
                    features_df,
                    use_container_width=True,
                    hide_index=True
                )

            else:
                st.info("No network feature data was stored.")

        except APIError as e:
            st.error(f"Could not retrieve detection details: {e}")
