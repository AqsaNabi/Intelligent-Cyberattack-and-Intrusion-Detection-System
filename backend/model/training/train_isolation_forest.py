
import gc
import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest

from backend.model.config.model_config import (
    DATASET_DIR,
    ARTIFACT_DIR,
    RANDOM_STATE
)

from backend.model.preprocessing.feature_engineering import (
    prepare_features,
    build_preprocessing_pipeline
)


ISOLATION_FOREST_CONFIG = {
    "n_estimators": 200,
    "max_samples": 256,
    "contamination": 0.05,
    "max_features": 1.0,
    "random_state": RANDOM_STATE,
    "n_jobs": -1
}


def load_benign_training_data(sample_limit=100_000):

    files = list(DATASET_DIR.glob("*.csv"))

    if not files:
        raise FileNotFoundError(
            f"No CSV datasets found in {DATASET_DIR}"
        )

    benign_chunks = []
    remaining = sample_limit

    for file_path in files:

        if remaining <= 0:
            break

        for chunk in pd.read_csv(
            file_path,
            chunksize=50_000,
            low_memory=False
        ):

            label_column = next(
                (
                    col for col in chunk.columns
                    if col.strip().lower() == "label"
                ),
                None
            )

            if label_column is None:
                continue

            labels = (
                chunk[label_column]
                .astype(str)
                .str.strip()
                .str.upper()
            )

            benign = chunk[labels == "BENIGN"]

            if benign.empty:
                continue

            selected = benign.sample(
                n=min(remaining, len(benign)),
                random_state=RANDOM_STATE
            )

            benign_chunks.append(selected)

            remaining -= len(selected)

            if remaining <= 0:
                break

    if not benign_chunks:
        raise ValueError("No BENIGN records found.")

    data = pd.concat(benign_chunks, ignore_index=True)

    print("Benign training records:", len(data))

    return data


def train_isolation_forest():

    print("Loading benign network traffic...")

    data = load_benign_training_data()

    X = data.drop(
        columns=[
            col for col in data.columns
            if col.strip().lower() == "label"
        ]
    )

    del data
    gc.collect()

    print("Preparing network features...")

    X = prepare_features(X)

    preprocessing_pipeline = build_preprocessing_pipeline(X)

    processed_data = preprocessing_pipeline.fit_transform(X)

    print("Training Isolation Forest...")

    model = IsolationForest(
        **ISOLATION_FOREST_CONFIG
    )

    model.fit(processed_data)

    ARTIFACT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    joblib.dump(
        model,
        ARTIFACT_DIR / "isolation_forest_model.joblib"
    )

    joblib.dump(
        preprocessing_pipeline,
        ARTIFACT_DIR / "isolation_forest_preprocessor.joblib"
    )

    joblib.dump(
        X.columns.tolist(),
        ARTIFACT_DIR / "isolation_forest_features.joblib"
    )

    print("\nIsolation Forest training completed!")
    print("Model and preprocessing artifacts saved.")


if __name__ == "__main__":
    train_isolation_forest()

