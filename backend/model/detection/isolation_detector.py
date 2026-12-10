
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[3]

ARTIFACT_DIR = BASE_DIR / "backend" / "model" / "artifacts"

MODEL_PATH = ARTIFACT_DIR / "isolation_forest_model.joblib"
PREPROCESSOR_PATH = ARTIFACT_DIR / "isolation_forest_preprocessor.joblib"
FEATURES_PATH = ARTIFACT_DIR / "isolation_forest_features.joblib"


class IsolationDetector:

    def __init__(self):

        if not all([
            MODEL_PATH.exists(),
            PREPROCESSOR_PATH.exists(),
            FEATURES_PATH.exists()
        ]):
            raise FileNotFoundError(
                "Isolation Forest model artifacts are missing."
            )

        self.model = joblib.load(MODEL_PATH)
        self.preprocessor = joblib.load(PREPROCESSOR_PATH)
        self.feature_columns = joblib.load(FEATURES_PATH)

        print("Isolation Forest detector loaded successfully!")

    def predict(self, traffic_data):

        if isinstance(traffic_data, dict):
            traffic_data = pd.DataFrame([traffic_data])

        elif not isinstance(traffic_data, pd.DataFrame):
            raise TypeError(
                "Traffic data must be a DataFrame or dictionary."
            )

        if traffic_data.empty:
            raise ValueError("Traffic dataset cannot be empty.")

        traffic_data = traffic_data.copy()

        traffic_data.columns = (
            traffic_data.columns.astype(str).str.strip()
        )

        traffic_data = traffic_data.loc[
            :, ~traffic_data.columns.duplicated()
        ]

        traffic_data.drop(
            columns=[
                col for col in traffic_data.columns
                if col.lower() == "label"
            ],
            inplace=True,
            errors="ignore"
        )

        traffic_data = traffic_data.reindex(
            columns=self.feature_columns
        )

        traffic_data = traffic_data.replace(
            [np.inf, -np.inf],
            np.nan
        )

        processed_data = self.preprocessor.transform(
            traffic_data
        )

        predictions = self.model.predict(processed_data)

        # Higher scores indicate more unusual observations.
        anomaly_scores = -self.model.score_samples(processed_data)

        results = []

        for prediction, score in zip(
            predictions,
            anomaly_scores
        ):

            is_anomaly = int(prediction) == -1

            results.append({
                "is_anomaly": bool(is_anomaly),
                "anomaly_score": round(float(score), 6)
            })

        return results


detector = IsolationDetector()


def detect_anomalies(traffic_data):
    return detector.predict(traffic_data)
