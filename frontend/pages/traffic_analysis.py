
import streamlit as st
import pandas as pd

from services.api_client import APIClient, APIError


MAX_UPLOAD_SIZE = 500 * 1024 * 1024


def extract_session_id(response):
    """Extract the session ID from the API response."""

    if not isinstance(response, dict):
        return None

    session_id = response.get("id") or response.get("session_id")

    if session_id is None and isinstance(response.get("data"), dict):
        session_id = (
            response["data"].get("id")
            or response["data"].get("session_id")
        )

    return session_id


def show_traffic_analysis():

    st.title("Traffic Analysis")
    st.caption(
        "Upload network traffic datasets and analyze them "
        "using the trained intrusion detection models."
    )

    token = st.session_state.get("token")

    if not token:
        st.error("Authentication token not found. Please log in again.")
        st.stop()

    api = APIClient(token=token)

    st.divider()

    st.subheader("Upload Network Dataset")

    st.write(
        "Upload a CIC-IDS2017 CSV file to start a new "
        "intrusion detection analysis."
    )

    with st.form("traffic_analysis_form"):

        dataset_name = st.text_input(
            "Dataset Name",
            placeholder="Example: Friday Afternoon DDoS"
        )

        uploaded_file = st.file_uploader(
            "Choose CSV Dataset",
            type=["csv"],
            help="Maximum upload size: 500 MB"
        )

        submitted = st.form_submit_button(
            "Start Analysis",
            use_container_width=True
        )

    if uploaded_file is not None:

        file_size_mb = uploaded_file.size / (1024 * 1024)

        col1, col2 = st.columns(2)

        with col1:
            st.metric("File Size", f"{file_size_mb:.2f} MB")

        with col2:
            st.metric("File Format", "CSV")

        st.markdown("#### Dataset Preview")

        try:
            uploaded_file.seek(0)
            preview = pd.read_csv(uploaded_file, nrows=5)

            st.dataframe(
                preview,
                use_container_width=True
            )

            st.caption(
                f"Previewing the first 5 rows and "
                f"{len(preview.columns)} columns."
            )

        except Exception as e:
            st.warning(f"Could not preview this CSV: {e}")

    if submitted:

        if not dataset_name.strip():
            st.error("Please enter a dataset name.")

        elif uploaded_file is None:
            st.error("Please select a CSV file.")

        elif uploaded_file.size > MAX_UPLOAD_SIZE:
            st.error("The uploaded file exceeds the 500 MB limit.")

        elif uploaded_file.size == 0:
            st.error("The selected CSV file is empty.")

        else:

            try:
                with st.spinner("Creating analysis session..."):

                    session_response = api.post(
                        "/analysis/start",
                        data={
                            "dataset_name": dataset_name.strip(),
                            "dataset_path": None
                        }
                    )

                session_id = extract_session_id(session_response)

                if session_id is None:
                    st.error(
                        "The backend created a response, but no session "
                        "ID was found. Check the response below."
                    )
                    st.json(session_response)
                    st.stop()

                st.success(
                    f"Analysis session #{session_id} created."
                )

                with st.spinner(
                    "Uploading and analyzing the dataset. "
                    "Large files may take several minutes..."
                ):

                    upload_response = api.upload_file(
                        f"/analysis/{session_id}/upload",
                        uploaded_file
                    )

                st.success("Dataset analysis completed successfully!")

                st.session_state["last_analysis_session_id"] = session_id
                st.session_state["last_analysis_response"] = upload_response

                st.markdown("### Analysis Results")

                if isinstance(upload_response, dict):

                    total = upload_response.get("total_records")
                    normal = upload_response.get("normal_records")
                    suspicious = upload_response.get("suspicious_records")

                    if total is not None:
                        c1, c2, c3 = st.columns(3)

                        c1.metric("Total Records", f"{total:,}")

                        if normal is not None:
                            c2.metric("Normal Records", f"{normal:,}")

                        if suspicious is not None:
                            c3.metric(
                                "Suspicious Records",
                                f"{suspicious:,}"
                            )

                    st.markdown("#### Backend Response")
                    st.json(upload_response)

                else:
                    st.write(upload_response)

                st.markdown("### Saved Analysis Session")

                try:
                    saved_session = api.get(
                        f"/analysis/{session_id}"
                    )
                    st.json(saved_session)

                except APIError as e:
                    st.warning(
                        f"Analysis completed, but session details "
                        f"could not be retrieved: {e}"
                    )

            except APIError as e:
                st.error(f"Analysis failed: {e}")

            except Exception as e:
                st.error(f"Unexpected error: {e}")

    st.divider()

    st.subheader("Previous Analysis Sessions")

    if st.button("Refresh Sessions"):

        try:
            sessions = api.get("/analysis/my-sessions")

            if isinstance(sessions, list) and sessions:
                st.dataframe(
                    pd.DataFrame(sessions),
                    use_container_width=True
                )

            elif isinstance(sessions, dict):
                st.json(sessions)

            else:
                st.info("No previous analysis sessions found.")

        except APIError as e:
            st.error(f"Could not retrieve sessions: {e}")
