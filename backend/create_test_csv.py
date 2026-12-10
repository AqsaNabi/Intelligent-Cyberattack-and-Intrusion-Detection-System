import pandas as pd
from pathlib import Path

source = Path("data/raw/cicids2017/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")

df = pd.read_csv(source, nrows=20)
df.to_csv("test_data/test_traffic.csv", index=False)

print("Test CSV created!")
print("Rows:", len(df))
print("Columns:", len(df.columns))
