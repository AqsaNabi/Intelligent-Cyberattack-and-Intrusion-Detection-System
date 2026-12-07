
import streamlit as st
import pandas as pd
import plotly.express as px

from services.api_client import APIClient, APIError


def extract_records(response):
    if isinstance(response, list):
        return response

    if isinstance(response, dict):
        for key in ["items", "sessions", "data", "results"]:
            if isinstance(response.get(key), list):
                return response[key]

    return []


def format_percentage(value):
    if value is None:
        return "N/A"

    try:
        return f"{float(value):.2%}"
    except (ValueError, TypeError):
        return "N/A"


def format_seconds(value):
    if value is None:
        return "N/A"

    try:
        return f"{float(value):.4f} sec"
    except (ValueError, TypeError):
        return "N/A"


def show_confusion_matrix(matrix):

    st.markdown("### Confusion Matrix")

    if matrix is None:
        st.info("No confusion matrix was saved for this evaluation.")
        return

    try:
        if isinstance(matrix, dict):

            matrix = matrix.get(
                "matrix",
                matrix.get("confusion_matrix", matrix)
            )

        if isinstance(matrix, list):

            matrix_df = pd.DataFrame(matrix)

            if (
                not matrix_df.empty
                and matrix_df.apply(
                    lambda column: pd.api.types.is_numeric_dtype(column)
                ).all()
            ):

                matrix_df.index = [
                    f"Actual {i + 1}"
                    for i in range(len(matrix_df))
                ]

                matrix_df.columns = [
                    f"Predicted {i + 1}"
                    for i in range(len(matrix_df.columns))
                ]

                fig = px.imshow(
                    matrix_df,
                    text_auto=True,
                    aspect="auto",
                    labels={
                        "x": "Predicted Class",
                        "y": "Actual Class",
                        "color": "Count"
                    }
                )

                fig.update_layout(
                    height=400,
                    margin=dict(l=20, r=20, t=30, b=20)
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                return

        st.json(matrix)

    except Exception:
        st.json(matrix)


def show_model_performance():

    st.title("Model Performance")
    st.caption(
        "Evaluate machine learning models using classification "
        "metrics, false-positive rates and execution time."
    )

    token = st.session_state.get("token")

    if not token:
        st.error("Please log in again.")
        return

    api = APIClient(token=token)

    # --------------------------------------------------
    # LOAD ANALYSIS SESSIONS
    # --------------------------------------------------

    try:
        sessions = extract_records(
            api.get("/analysis/my-sessions")
        )

    except APIError as e:
        st.error(f"Could not load analysis sessions: {e}")
        return

    if not sessions:
        st.info(
            "No analysis sessions are available. "
            "Upload and analyze a dataset first."
        )
        return

    session_options = {
        str(session["id"]): session
        for session in sessions
        if session.get("id") is not None
    }

    if not session_options:
        st.warning("No valid analysis session IDs were returned.")
        return

    st.divider()
    st.subheader("Select Analysis Session")

    session_ids = list(session_options.keys())

    preferred_session = st.session_state.get(
        "last_analysis_session_id"
    )

    default_index = (
        session_ids.index(str(preferred_session))
        if str(preferred_session) in session_ids
        else 0
    )

    selected_session_id = st.selectbox(
        "Analysis Session",
        options=session_ids,
        index=default_index,
        format_func=lambda sid: (
            f"Session #{sid} — "
            f"{session_options[sid].get('dataset_name', 'Unnamed dataset')}"
        )
    )

    session = session_options[selected_session_id]

    st.caption(
        f"Dataset: {session.get('dataset_name', 'Unknown')} "
        f"| Processing status: {session.get('status', 'Unknown')}"
    )

    # --------------------------------------------------
    # LOAD MODEL METRICS
    # --------------------------------------------------

    try:
        metrics = extract_records(
            api.get(f"/metrics/{selected_session_id}")
        )

    except APIError as e:
        st.error(f"Could not load model metrics: {e}")
        return

    if not metrics:
        st.info(
            "No evaluation metrics have been saved for this session yet."
        )
        st.caption(
            "Detection results and model evaluation metrics are "
            "different. Metrics appear here only after an evaluation "
            "record has been saved in the database."
        )
        return

    metrics_df = pd.DataFrame(metrics)

    st.divider()
    st.subheader("Available Model Evaluations")

    if "model_name" in metrics_df.columns:

        model_names = metrics_df["model_name"].fillna(
            "Unknown Model"
        ).astype(str).tolist()

        selected_index = st.selectbox(
            "Select Model Evaluation",
            options=list(range(len(metrics))),
            format_func=lambda index: (
                f"{model_names[index]} — "
                f"{metrics[index].get('evaluated_at', 'Unknown date')}"
            )
        )

    else:
        selected_index = 0

    selected_metrics = metrics[selected_index]

    # --------------------------------------------------
    # PERFORMANCE METRICS
    # --------------------------------------------------

    st.divider()
    st.subheader(
        selected_metrics.get("model_name", "Model Evaluation")
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Accuracy",
        format_percentage(selected_metrics.get("accuracy"))
    )

    c2.metric(
        "Precision",
        format_percentage(selected_metrics.get("precision_score"))
    )

    c3.metric(
        "Recall",
        format_percentage(selected_metrics.get("recall_score"))
    )

    c4.metric(
        "F1 Score",
        format_percentage(selected_metrics.get("f1_score"))
    )

    # --------------------------------------------------
    # ERROR AND EXECUTION METRICS
    # --------------------------------------------------

    st.divider()
    st.subheader("Additional Evaluation Metrics")

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "False Positive Rate",
        format_percentage(
            selected_metrics.get("false_positive_rate")
        )
    )

    c2.metric(
        "Training Time",
        format_seconds(
            selected_metrics.get("training_time_seconds")
        )
    )

    c3.metric(
        "Prediction Time",
        format_seconds(
            selected_metrics.get("prediction_time_seconds")
        )
    )

    st.caption(
        "Prediction time represents the value stored during evaluation. "
        "Its unit and measurement scope depend on the training/evaluation process."
    )

    # --------------------------------------------------
    # CONFUSION MATRIX
    # --------------------------------------------------

    st.divider()

    show_confusion_matrix(
        selected_metrics.get("confusion_matrix")
    )

    # --------------------------------------------------
    # EVALUATION HISTORY
    # --------------------------------------------------

    st.divider()
    st.subheader("Evaluation History")

    history_columns = [
        "model_name",
        "accuracy",
        "precision_score",
        "recall_score",
        "f1_score",
        "false_positive_rate",
        "evaluated_at"
    ]

    history_columns = [
        column for column in history_columns
        if column in metrics_df.columns
    ]

    history_df = metrics_df[history_columns].copy()

    percentage_columns = [
        "accuracy",
        "precision_score",
        "recall_score",
        "f1_score",
        "false_positive_rate"
    ]

    for column in percentage_columns:
        if column in history_df.columns:
            history_df[column] = history_df[column].apply(
                format_percentage
            )

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )
