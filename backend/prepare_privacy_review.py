"""Generate a human-reviewable privacy file with masked claim descriptions."""

from pathlib import Path
import pandas as pd

from privacy import find_potential_pii, mask_personal_information

ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = ROOT / "data" / "claims_open.csv"
OUTPUT_FILE = ROOT / "output" / "privacy_review.csv"


def main() -> None:
    df = pd.read_csv(INPUT_FILE)

    masked_col = [
        mask_personal_information(
            str(row.get("claim_text", "") or ""),
            customer_name=str(row.get("customer_name", "") or "") or None,
        )
        for _, row in df.iterrows()
    ]

    remaining_flags = sum(
        1
        for text, (_, row) in zip(masked_col, df.iterrows())
        if find_potential_pii(text, customer_name=str(row.get("customer_name", "") or "") or None)
    )

    review = pd.DataFrame(
        {
            "claim_id": df["claim_id"],
            "masked_claim_text": masked_col,
            "human_reviewed": False,
        }
    )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    review.to_csv(OUTPUT_FILE, index=False)

    print("Privacy review file created.")
    print(f"Claims to review: {len(review)}")
    print(f"Remaining potential PII flags: {remaining_flags}")
    print(f"File: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
