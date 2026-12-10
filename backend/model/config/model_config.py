"""Central configuration for model training and evaluation.

Everything the training scripts need in one place: where the datasets live,
where artifacts are written, and the shared random seed.  Paths are resolved
from this file's location so training works regardless of the current
working directory (local machine, CI, or a server).
"""

from pathlib import Path


# backend/model/config/model_config.py -> parents[3] is the project root.
BASE_DIR = Path(__file__).resolve().parents[3]

DATA_DIR = BASE_DIR / "data"

# Raw CIC-IDS2017 CSV files used for training.
DATASET_DIR = DATA_DIR / "raw" / "cicids2017" / "MachineLearningCVE"

# Uploaded datasets processed by the API.
UPLOAD_DIR = DATA_DIR / "uploads"

# Trained models / preprocessors / feature lists are written here.
ARTIFACT_DIR = BASE_DIR / "backend" / "model" / "artifacts"

# Reproducibility seed shared by every training script.
RANDOM_STATE = 42

# Supervised training defaults.
TARGET_COLUMN = "Label"
TEST_SIZE = 0.2

# Isolation Forest defaults.
ISOLATION_FOREST_ESTIMATORS = 200
ISOLATION_FOREST_SAMPLE_LIMIT = 100_000
ISOLATION_FOREST_CONTAMINATION = 0.05


def ensure_directories() -> None:
    """Create the directories the training pipeline writes to."""

    for directory in (ARTIFACT_DIR, UPLOAD_DIR):
        directory.mkdir(parents=True, exist_ok=True)
