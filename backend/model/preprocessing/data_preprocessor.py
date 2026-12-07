
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split


def load_dataset(file_path: str) -> pd.DataFrame:
    """
    Load a network traffic dataset from a CSV file.

    CIC-IDS2017 CSV files may contain encoding inconsistencies,
    so Latin-1 is used as a fallback.
    """

    try:
        df = pd.read_csv(file_path, encoding="utf-8", low_memory=False)

    except UnicodeDecodeError:
        df = pd.read_csv(file_path, encoding="latin1", low_memory=False)

    if df.empty:
        raise ValueError("The uploaded dataset is empty.")

    return df


def clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """
    Clean network traffic data before model training.

    Operations:
    - Remove whitespace from column names.
    - Remove duplicate columns.
    - Replace infinite values with NaN.
    - Remove completely empty rows and columns.
    - Remove duplicate records.
    """

    if df.empty:
        raise ValueError("Dataset cannot be empty.")

    df = df.copy()

    # Clean column names
    df.columns = df.columns.astype(str).str.strip()

    # Check for duplicate column names after cleaning
    if df.columns.duplicated().any():
        duplicates = df.columns[df.columns.duplicated()].tolist()
        raise ValueError(
            f"Duplicate column names found: {duplicates}"
        )

    # Replace infinite values with NaN
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Remove completely empty rows and columns
    df.dropna(axis=0, how="all", inplace=True)
    df.dropna(axis=1, how="all", inplace=True)

    # Remove duplicate records
    df.drop_duplicates(inplace=True)

    if df.empty:
        raise ValueError("No usable records remain after cleaning.")

    return df


def separate_features_and_labels(
    df: pd.DataFrame,
    target_column: str = "Label"
):
    """
    Separate input features (X) and target labels (y).
    """

    df = df.copy()

    # Find target column without case sensitivity
    matching_columns = [
        col for col in df.columns
        if col.lower() == target_column.lower()
    ]

    if not matching_columns:
        raise ValueError(
            f"Target column '{target_column}' was not found. "
            f"Available columns: {df.columns.tolist()}"
        )

    actual_target_column = matching_columns[0]

    # Remove records without target labels
    df = df.dropna(subset=[actual_target_column])

    # Normalize label text
    y = df[actual_target_column].astype(str).str.strip()

    # Remove target column from input features
    X = df.drop(columns=[actual_target_column])

    if X.empty:
        raise ValueError("No input features found in the dataset.")

    if y.nunique() < 2:
        raise ValueError(
            "At least two different target classes are required."
        )

    return X, y


def split_dataset(
    X,
    y,
    test_size: float = 0.2,
    random_state: int = 42
):
    """
    Split dataset into training and testing sets.

    Stratification preserves the approximate distribution
    of attack categories in both sets.
    """

    if not 0 < test_size < 1:
        raise ValueError("test_size must be between 0 and 1.")

    class_counts = y.value_counts()

    if class_counts.min() < 2:
        raise ValueError(
            "At least two records per class are required "
            "for a stratified train/test split. "
            "Check rare attack categories in your dataset."
        )

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y
    )

    return X_train, X_test, y_train, y_test


def preprocess_dataset(
    file_path: str,
    target_column: str = "Label",
    test_size: float = 0.2,
    random_state: int = 42
):
    """
    Complete preprocessing workflow.

    Returns:
        X_train, X_test, y_train, y_test
    """

    df = load_dataset(file_path)

    df = clean_dataset(df)

    X, y = separate_features_and_labels(
        df,
        target_column
    )

    X_train, X_test, y_train, y_test = split_dataset(
        X,
        y,
        test_size,
        random_state
    )

    return X_train, X_test, y_train, y_test
