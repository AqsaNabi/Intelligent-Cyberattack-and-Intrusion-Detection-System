"""Load the trained artifacts and score live flow features."""

from __future__ import annotations

import threading
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_DIR = PROJECT_ROOT / "backend" / "model" / "artifacts"

RF_MODEL_PATH = ARTIFACT_DIR / "random_forest_model.joblib"
RF_PREPROCESSOR_PATH = ARTIFACT_DIR / "random_forest_preprocessor.joblib"
RF_FEATURES_PATH = ARTIFACT_DIR / "random_forest_features.joblib"

IF_MODEL_PATH = ARTIFACT_DIR / "isolation_forest_model.joblib"
IF_PREPROCESSOR_PATH = ARTIFACT_DIR / "isolation_forest_preprocessor.joblib"
IF_FEATURES_PATH = ARTIFACT_DIR / "isolation_forest_features.joblib"


class LiveDetector:
    """Hybrid detector: Random Forest (attack type) + Isolation Forest."""

    def __init__(self):
        required = [
            RF_MODEL_PATH,
            RF_PREPROCESSOR_PATH,
            RF_FEATURES_PATH,
            IF_MODEL_PATH,
            IF_PREPROCESSOR_PATH,
            IF_FEATURES_PATH,
        ]

        missing = [str(path.name) for path in required if not path.exists()]

        if missing:
            raise FileNotFoundError(
                "Live detection model artifacts are missing: "
                + ", ".join(missing)
            )

        self.rf_model = joblib.load(RF_MODEL_PATH)
        self.rf_preprocessor = joblib.load(RF_PREPROCESSOR_PATH)
        self.rf_features = list(joblib.load(RF_FEATURES_PATH))
        self.rf_classes = [str(value) for value in self.rf_model.classes_]

        self.if_model = joblib.load(IF_MODEL_PATH)
        self.if_preprocessor = joblib.load(IF_PREPROCESSOR_PATH)
        self.if_features = list(joblib.load(IF_FEATURES_PATH))

        if self.rf_features != self.if_features:
            # The models were trained on the same CIC feature schema; keep the
            # union order if they ever diverge so both transforms still work.
            self.feature_columns = list(
                dict.fromkeys(self.rf_features + self.if_features)
            )
        else:
            self.feature_columns = self.rf_features

        self._lock = threading.Lock()

    @property
    def feature_count(self) -> int:
        return len(self.feature_columns)

    def describe(self) -> dict:
        return {
            "loaded": True,
            "engine": "Random Forest + Isolation Forest",
            "feature_count": self.feature_count,
            "attack_labels": self.rf_classes,
        }

    def predict(self, features: dict) -> dict:
        """Score one flow feature dictionary."""

        row = {}

        for column in self.feature_columns:
            try:
                value = float(features.get(column, np.nan))
            except (TypeError, ValueError):
                value = np.nan

            if not np.isfinite(value):
                value = np.nan

            row[column] = value

        frame = pd.DataFrame([row], columns=self.feature_columns)
        frame = frame.replace([np.inf, -np.inf], np.nan)

        with self._lock:
            rf_input = self.rf_preprocessor.transform(frame)
            probabilities = self.rf_model.predict_proba(rf_input)[0]
            class_index = int(np.argmax(probabilities))

            predicted_label = self.rf_classes[class_index]
            confidence = float(probabilities[class_index])

            if_input = self.if_preprocessor.transform(frame)
            if_prediction = int(self.if_model.predict(if_input)[0])
            anomaly_score = float(-self.if_model.score_samples(if_input)[0])

        return {
            "predicted_label": predicted_label,
            "confidence": round(confidence, 6),
            "is_anomaly": if_prediction == -1,
            "anomaly_score": round(anomaly_score, 6),
        }


_detector: LiveDetector | None = None
_detector_lock = threading.Lock()
_detector_error: str | None = None


def get_detector() -> LiveDetector:
    """Return a process-wide detector instance (lazy, thread-safe)."""

    global _detector, _detector_error

    if _detector is not None:
        return _detector

    with _detector_lock:
        if _detector is None:
            try:
                _detector = LiveDetector()
                _detector_error = None
            except Exception as exc:
                _detector_error = str(exc)
                raise

    return _detector


def detector_status() -> dict:
    try:
        detector = get_detector()
        return detector.describe()
    except Exception as exc:
        return {"loaded": False, "error": str(exc) or _detector_error}
