
from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

OPEN_FILE = DATA_DIR / "claims_open.csv"
HISTORY_FILE = DATA_DIR / "claims_history.csv"


def inspect_file(file_path):
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    df = pd.read_csv(file_path)

    print(f"\n{'=' * 45}")
    print(f"FILE: {file_path.name}")
    print(f"{'=' * 45}")

    print("Rows:", len(df))
    print("Columns:", len(df.columns))

    print("\nColumn names:")
    for column in df.columns:
        print("-", column)

    print("\nMissing values:")
    print(df.isnull().sum().to_string())

    print("\nData types:")
    print(df.dtypes.to_string())

    if "claim_id" in df.columns:
        print("\nDuplicate claim IDs:", df["claim_id"].duplicated().sum())

    if "shipment_id" in df.columns:
        print("Duplicate shipment IDs:", df["shipment_id"].duplicated().sum())

    if "final_decision" in df.columns:
        print("\nHistorical decisions:")
        print(df["final_decision"].value_counts().to_string())


def main():
    inspect_file(OPEN_FILE)
    inspect_file(HISTORY_FILE)


if __name__ == "__main__":
    main()
