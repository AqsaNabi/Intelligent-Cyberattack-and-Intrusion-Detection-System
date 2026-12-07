
from backend.repository import model_metrics_repository


def save_evaluation_metrics(
    model_name,
    session_id=None,
    accuracy=None,
    precision_score=None,
    recall_score=None,
    f1_score=None,
    false_positive_rate=None,
    training_time_seconds=None,
    prediction_time_seconds=None,
    confusion_matrix=None
):
    return model_metrics_repository.save_model_metrics(
        model_name=model_name,
        session_id=session_id,
        accuracy=accuracy,
        precision_score=precision_score,
        recall_score=recall_score,
        f1_score=f1_score,
        false_positive_rate=false_positive_rate,
        training_time_seconds=training_time_seconds,
        prediction_time_seconds=prediction_time_seconds,
        confusion_matrix=confusion_matrix
    )


def get_evaluation_metrics(session_id):
    return model_metrics_repository.get_model_metrics(session_id)
