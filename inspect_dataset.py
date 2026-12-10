
from pathlib import Path
from collections import Counter

import pandas as pd
import numpy as np

DATASET_DIR = Path("data/raw/cicids2017/MachineLearningCVE")

files = sorted(DATASET_DIR.glob("*.csv"))

label_counts = Counter()
file_statistics = {}

duplicate_mismatches = 0
duplicate_comparisons = 0

print("Starting dataset quality inspection...\n")

for file in files:

    print("=" * 65)
    print("FILE:", file.name)

    file_rows = 0
    file_labels = Counter()

    # Read only the header first
    columns = pd.read_csv(file, nrows=0).columns.tolist()
    columns = [col.strip() for col in columns]

    has_duplicate_feature = (
        "Fwd Header Length" in columns
        and "Fwd Header Length.1" in columns
    )

    # Read the dataset in chunks to control memory usage
    for chunk in pd.read_csv(
        file,
        chunksize=100000,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()

        # Count labels
        labels = chunk["Label"].astype(str).str.strip()

        counts = labels.value_counts()

        file_labels.update(counts.to_dict())
        label_counts.update(counts.to_dict())

        file_rows += len(chunk)

        # Check whether the suspected duplicate columns
        # actually contain identical values
        if has_duplicate_feature:

            first = pd.to_numeric(
                chunk["Fwd Header Length"],
                errors="coerce"
            )

            second = pd.to_numeric(
                chunk["Fwd Header Length.1"],
                errors="coerce"
            )

            equal = (
                first.eq(second)
                | (first.isna() & second.isna())
            )

            duplicate_mismatches += (~equal).sum()
            duplicate_comparisons += len(chunk)

    file_statistics[file.name] = {
        "rows": file_rows,
        "labels": file_labels
    }

    print("Total records:", f"{file_rows:,}")
    print("Attack categories:", len(file_labels))

    print("\nLabel distribution:")
    for label, count in file_labels.most_common():
        print(f"  {label}: {count:,}")


print("\n" + "=" * 65)
print("COMBINED DATASET SUMMARY")

total_records = sum(
    stats["rows"] for stats in file_statistics.values()
)

print("Total CSV files:", len(files))
print("Total records:", f"{total_records:,}")
print("Total attack categories:", len(label_counts))

print("\nCombined label distribution:")

for label, count in label_counts.most_common():
    percentage = count / total_records * 100
    print(f"{label}: {count:,} ({percentage:.2f}%)")


print("\nDUPLICATE FEATURE INVESTIGATION")

if duplicate_comparisons:
    print("Compared records:", f"{duplicate_comparisons:,}")
    print("Mismatched values:", f"{duplicate_mismatches:,}")

    if duplicate_mismatches == 0:
        print("Both columns are identical in all checked records.")
    else:
        print("The columns differ. Do not remove either yet.")

else:
    print("The suspected duplicate columns were not found.")

print("\nDataset inspection completed.")
