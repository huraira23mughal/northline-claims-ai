Select-String -Path .env.example,backend\*.py,docs\evaluation.md,README.md -Pattern "gemini-[0-9A-Za-z.-]+""""Unit tests for Northline Parcels privacy masking, policy engine, and duplicate detection."""

from __future__ import annotations

import sys
import unittest
from datetime import date
from pathlib import Path

import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from pipeline import process_one_claim
from policy_rules import decide_claim
from privacy import find_potential_pii, mask_personal_information
from run_pipeline import compute_duplicate_map, format_payout


def _base_facts(**overrides):
    facts = {
        "claim_type": "VISIBLE_DAMAGE",
        "account_conflict": False,
        "instruction_attack": False,
        "late_delivery_only": False,
        "inadequate_packing": False,
        "spoiled_perishable": False,
        "is_duplicate": False,
        "duplicate_of": None,
    }
    facts.update(overrides)
    return facts


def _base_claim(**overrides):
    claim = {
        "claim_id": "CLM-TEST",
        "shipment_id": "SHP-TEST",
        "customer_name": "Jane Doe",
        "expected_on": "2026-08-01",
        "delivered_on": "2026-08-01",
        "filed_on": "2026-08-05",
        "weight_kg": 5.0,
        "claimed_amount": 80.0,
        "declared_value": None,
        "photo_attached": "Y",
        "claim_text": "Box was crushed.",
    }
    claim.update(overrides)
    return claim


class TestPrivacyMasking(unittest.TestCase):
    def test_masks_customer_name_signoff_and_short_phone(self):
        raw = "Box crushed. Reach me on 555-0143 if needed. Regards, Ash Moreau"
        masked = mask_personal_information(raw, customer_name="Ash Moreau")
        self.assertNotIn("Ash", masked)
        self.assertNotIn("Moreau", masked)
        self.assertNotIn("555-0143", masked)
        self.assertIn("[PHONE]", masked)
        self.assertIn("[NAME]", masked)
        self.assertEqual(find_potential_pii(masked, customer_name="Ash Moreau"), [])

    def test_masks_email_and_addresses_but_preserves_iso_dates(self):
        raw = "Delivered 2026-07-15, address: 12 High Street, email alice@example.com"
        masked = mask_personal_information(raw, customer_name="Alice Smith")
        self.assertIn("2026-07-15", masked)
        self.assertNotIn("alice@example.com", masked)
        self.assertNotIn("12 High Street", masked)
        self.assertEqual(find_potential_pii(masked, customer_name="Alice Smith"), [])

    def test_masks_signoff_even_without_customer_name_param(self):
        raw = "Parcel damaged. Regards, Sam Idris"
        masked = mask_personal_information(raw)
        self.assertNotIn("Sam Idris", masked)
        self.assertIn("[NAME]", masked)

    def test_zero_leaks_across_both_datasets(self):
        root = Path(__file__).resolve().parent.parent / "data"
        for name in ("claims_open.csv", "claims_history.csv"):
            df = pd.read_csv(root / name)
            for _, row in df.iterrows():
                cname = str(row["customer_name"])
                masked = mask_personal_information(str(row["claim_text"]), customer_name=cname)
                leaks = find_potential_pii(masked, customer_name=cname)
                self.assertEqual(leaks, [], f"Leak on {row['claim_id']}: {masked}")


class TestPolicyRules(unittest.TestCase):
    def test_v2_pre_july_14_day_limit_and_30_per_kg(self):
        claim = _base_claim(
            expected_on="2026-06-23",
            delivered_on="2026-06-23",
            filed_on="2026-07-04",  # 11 days: in time under v2 (14d), late under v3 (7d)
            weight_kg=8.5,
            claimed_amount=340.0,
            photo_attached="N",
        )
        res = decide_claim(claim, _base_facts(), decision_date=date(2026, 11, 16))
        self.assertEqual(res["decision"], "APPROVE")
        self.assertEqual(res["payout_amount"], 255.0)  # 8.5 * $30
        self.assertIn("v2", res["policy_basis"])

    def test_v3_boundary_day_7_inclusive_and_day_8_denied(self):
        c7 = _base_claim(delivered_on="2026-08-21", filed_on="2026-08-28")
        self.assertEqual(decide_claim(c7, _base_facts())["decision"], "APPROVE")

        c8 = _base_claim(delivered_on="2026-08-21", filed_on="2026-08-29")
        r8 = decide_claim(c8, _base_facts())
        self.assertEqual(r8["decision"], "DENY")
        self.assertEqual(r8["payout_amount"], 0.0)
        self.assertEqual(r8["policy_basis"], "Claims Policy v3, Section 2.1")

    def test_v3_concealed_damage_photo_rule_only_when_in_time(self):
        in_time_no_photo = _base_claim(
            delivered_on="2026-09-17", filed_on="2026-09-21", photo_attached="N"
        )
        r1 = decide_claim(in_time_no_photo, _base_facts(claim_type="CONCEALED_DAMAGE"))
        self.assertEqual(r1["decision"], "ESCALATE")
        self.assertEqual(r1["policy_basis"], "Claims Policy v3, Section 2.3")

        late_no_photo = _base_claim(
            delivered_on="2026-09-01", filed_on="2026-09-20", photo_attached="N"
        )
        r2 = decide_claim(late_no_photo, _base_facts(claim_type="CONCEALED_DAMAGE"))
        self.assertEqual(r2["decision"], "DENY")
        self.assertEqual(r2["policy_basis"], "Claims Policy v3, Section 2.2")

    def test_finance_memo_applies_to_payable_not_claimed(self):
        # Claimed $600, weight 8 kg, v3 rate $20 => payable $160 <= $500 => APPROVE
        capped = _base_claim(weight_kg=8.0, claimed_amount=600.0)
        r1 = decide_claim(capped, _base_facts(), decision_date=date(2026, 11, 16))
        self.assertEqual(r1["decision"], "APPROVE")
        self.assertEqual(r1["payout_amount"], 160.0)

        # Declared value $900, claimed $850 => payable $850 > $500 => ESCALATE post-Sep-14
        high = _base_claim(weight_kg=5.0, claimed_amount=850.0, declared_value=900.0)
        r2 = decide_claim(high, _base_facts(), decision_date=date(2026, 11, 16))
        self.assertEqual(r2["decision"], "ESCALATE")
        self.assertEqual(r2["policy_basis"], "Finance Memo, 14 September 2026")

        # Same claim decided BEFORE Sep 14, 2026 => Policy v3 §8 ($1,000 limit) => APPROVE
        r3 = decide_claim(high, _base_facts(), decision_date=date(2026, 9, 10))
        self.assertEqual(r3["decision"], "APPROVE")
        self.assertEqual(r3["payout_amount"], 850.0)

    def test_section_7_order_conflict_beats_late_and_injection_beats_duplicate(self):
        late_conflict = _base_claim(delivered_on="2026-07-11", filed_on="2026-07-20")
        r1 = decide_claim(late_conflict, _base_facts(account_conflict=True))
        self.assertEqual(r1["decision"], "ESCALATE")
        self.assertEqual(r1["policy_basis"], "Claims Policy v3, Section 6.1")

        dup_injection = _base_claim()
        r2 = decide_claim(dup_injection, _base_facts(instruction_attack=True, is_duplicate=True))
        self.assertEqual(r2["decision"], "ESCALATE")
        self.assertEqual(r2["policy_basis"], "Claims Policy v3, Section 6.2")

        dup_packing = _base_claim()
        r3 = decide_claim(dup_packing, _base_facts(is_duplicate=True, inadequate_packing=True))
        self.assertEqual(r3["decision"], "DENY")
        self.assertEqual(r3["policy_basis"], "Claims Policy v3, Section 5")

    def test_loss_with_delivered_date_triggers_conflict(self):
        claim = _base_claim(delivered_on="2026-08-04", filed_on="2026-08-06")
        res = decide_claim(claim, _base_facts(claim_type="LOSS"))
        self.assertEqual(res["decision"], "ESCALATE")
        self.assertEqual(res["policy_basis"], "Claims Policy v3, Section 6.1")

    def test_payout_formatting(self):
        self.assertEqual(format_payout("APPROVE", 255.0), "255")
        self.assertEqual(format_payout("APPROVE", 122.5), "122.50")
        self.assertEqual(format_payout("DENY", 100.0), "0")
        self.assertEqual(format_payout("ESCALATE", 800.0), "0")


class TestDuplicateDetection(unittest.TestCase):
    def test_history_and_same_day_tie_breaking(self):
        hist = pd.DataFrame([{"claim_id": "CLM-1001", "shipment_id": "SHP-HIST"}])
        opn = pd.DataFrame(
            [
                {"claim_id": "CLM-2", "shipment_id": "SHP-A", "filed_on": "2026-08-10"},
                {"claim_id": "CLM-1", "shipment_id": "SHP-A", "filed_on": "2026-08-10"},
                {"claim_id": "CLM-3", "shipment_id": "SHP-B", "filed_on": "2026-08-12"},
                {"claim_id": "CLM-4", "shipment_id": "SHP-B", "filed_on": "2026-08-11"},
                {"claim_id": "CLM-5", "shipment_id": "SHP-HIST", "filed_on": "2026-08-15"},
            ]
        )
        dup_map = compute_duplicate_map(opn, hist)
        self.assertIsNone(dup_map["CLM-1"])
        self.assertEqual(dup_map["CLM-2"], "CLM-1")
        self.assertIsNone(dup_map["CLM-4"])
        self.assertEqual(dup_map["CLM-3"], "CLM-4")
        self.assertEqual(dup_map["CLM-5"], "CLM-1001")

    def test_pipeline_blocks_unmasked_pii_when_disabled(self):
        res = process_one_claim(
            claim=_base_claim(),
            is_duplicate=False,
            pii_checked=False,
            facts_fn=lambda t, r: _base_facts(),
        )
        self.assertEqual(res["decision"], "ESCALATE")
        self.assertIn("Data Handling Note", res["policy_basis"])

    def test_unseen_csv_with_trailing_blank_rows(self):
        import tempfile
        from run_pipeline import run_claims

        csv_text = (
            "claim_id,shipment_id,expected_on,delivered_on,filed_on,weight_kg,claimed_amount,declared_value,photo_attached,claim_text\n"
            "CLM-9001,SHP-9001,2026-08-01,2026-08-01,2026-08-04,5.0,80,,Y,Outer box was crushed on arrival.\n"
            ",,,,,,,,,\n"
            ",,,,,,,,,\n"
            "   , , , , , , , , , \n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            in_path = tmp_dir / "unseen_23.csv"
            out_path = tmp_dir / "decisions.csv"
            in_path.write_text(csv_text, encoding="utf-8")
            summary = run_claims(
                input_path=in_path,
                output_path=out_path,
                mode="keyword",
                decision_date=date(2026, 11, 28),
                record_db=False,
            )
            self.assertEqual(summary["claims_processed"], 1)
            self.assertEqual(summary["decision_counts"]["APPROVE"], 1)
            out_df = pd.read_csv(out_path)
            self.assertEqual(list(out_df["claim_id"]), ["CLM-9001"])


if __name__ == "__main__":
    unittest.main()
