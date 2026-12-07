
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


# Columns that identify a particular flow rather than
# describe its general traffic behaviour.
IDENTIFIER_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Src IP",
    "Destination IP",
    "Dst IP",
    "Timestamp"
]


def prepare_features(X: pd.DataFrame) -> pd.DataFrame:
    """
    Remove identifier columns and prepare feature data.
    """

    X = X.copy()

    # Remove leading/trailing whitespace from column names
    X.columns = X.columns.astype(str).str.strip()

    # Remove known identifiers
    columns_to_drop = [
        col for col in X.columns
        if col.lower() in {
            name.lower() for name in IDENTIFIER_COLUMNS
        }
    ]

    X.drop(columns=columns_to_drop, inplace=True)

    # Convert numeric-looking text columns to numeric values
    for column in X.columns:
        if X[column].dtype == "object":
            converted = pd.to_numeric(X[column], errors="coerce")

            # Convert only if every non-null value is numeric
            if converted.notna().sum() > 0:
                original_non_null = X[column].notna().sum()

                if converted.notna().sum() == original_non_null:
                    X[column] = converted

    # Replace infinite values
    X.replace([np.inf, -np.inf], np.nan, inplace=True)

    return X


def build_preprocessing_pipeline(X: pd.DataFrame):
    """
    Build preprocessing transformations for numeric
    and categorical features.

    The pipeline is fitted only on training data.
    """

    numeric_features = X.select_dtypes(
        include=["number"]
    ).columns.tolist()

    categorical_features = X.select_dtypes(
        include=["object", "category", "bool"]
    ).columns.tolist()

    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median"))
        ]
    )

    categorical_pipeline = Pipeline(
        steps=[
            (
                "imputer",
                SimpleImputer(strategy="most_frequent")
            ),
            (
                "encoder",
                OneHotEncoder(
                    handle_unknown="ignore",
                    sparse_output=True
                )
            )
        ]
    )

    transformers = []

    if numeric_features:
        transformers.append(
            ("numeric", numeric_pipeline, numeric_features)
        )

    if categorical_features:
        transformers.append(
            ("categorical", categorical_pipeline,
             categorical_features)
        )

    if not transformers:
        raise ValueError("No usable features found.")

    preprocessor = ColumnTransformer(
        transformers=transformers,
        remainder="drop"
    )

    return preprocessor
