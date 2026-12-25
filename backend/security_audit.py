"""Security & dependency scan script for Northline Parcels Claims AI.

Checks:
1. .env is ignored by .gitignore and no hardcoded API keys exist in source files.
2. Zero PII leaks in output/ and docs/.
3. Audit DB hash-chain integrity check (if claims_audit.db exists).
4. Optional `pip-audit` vulnerability scan (honestly reports if not installed).

Usage:
    python backend/security_audit.py
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent
ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from audit_db import AuditDB, DEFAULT_DB_PATH


def run_security_audit() -> dict[str, Any]:
    # 1. Check .gitignore covers .env
    gi_path = ROOT / ".gitignore"
    gi_text = gi_path.read_text(encoding="utf-8") if gi_path.exists() else ""
    env_gitignored = ".env" in gi_text.splitlines()

    # 2. Scan source files for hardcoded Google/Gemini keys or obvious secrets
    key_pat = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")
    hardcoded_hits: list[str] = []
    for folder in ("backend", "frontend", "tests", "docs"):
        base = ROOT / folder
        if not base.exists():
            continue
        for f in base.rglob("*"):
            if f.is_file() and f.suffix in (".py", ".js", ".html", ".css", ".md", ".json"):
                txt = f.read_text(encoding="utf-8", errors="ignore")
                if key_pat.search(txt):
                    hardcoded_hits.append(str(f.relative_to(ROOT)))

    # 3. Check PII leaks in output/ and docs/
    known_names: set[str] = set()
    for csv_name in ("claims_open.csv", "claims_history.csv"):
        p = ROOT / "data" / csv_name
        if p.exists():
            known_names.update(pd.read_csv(p)["customer_name"].dropna().astype(str).tolist())

    pii_leaks: list[dict[str, Any]] = []
    phone_pat = re.compile(r"\b555-\d{4}\b")
    for folder in ("output", "docs"):
        base = ROOT / folder
        if not base.exists():
            continue
        for f in base.glob("*"):
            if f.is_file() and f.suffix in (".csv", ".json", ".md", ".log"):
                txt = f.read_text(encoding="utf-8", errors="ignore")
                nh = [n for n in known_names if n in txt]
                ph = phone_pat.findall(txt)
                if nh or ph:
                    pii_leaks.append({"file": str(f.relative_to(ROOT)), "names": nh, "phones": len(ph)})

    # 4. Hash-chain integrity check on SQLite audit DB
    chain_status: dict[str, Any] = {"present": DEFAULT_DB_PATH.exists()}
    if DEFAULT_DB_PATH.exists():
        chain_status.update(AuditDB(DEFAULT_DB_PATH).verify_chain())

    # 5. Optional dependency vulnerability scan (pip-audit)
    dep_scan: dict[str, Any] = {"tool": "pip-audit", "available": False, "vulnerabilities": None}
    pip_audit = shutil.which("pip-audit")
    if pip_audit:
        dep_scan["available"] = True
        try:
            proc = subprocess.run(
                [pip_audit, "-r", str(ROOT / "requirements.txt"), "-f", "json"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            dep_scan["exit_code"] = proc.returncode
            try:
                parsed = json.loads(proc.stdout)
                vulns = [
                    d for d in parsed.get("dependencies", []) if d.get("vulns")
                ]
                dep_scan["vulnerabilities"] = len(vulns)
            except Exception:
                dep_scan["raw_note"] = (proc.stdout or proc.stderr)[:300]
        except Exception as err:
            dep_scan["raw_note"] = f"{type(err).__name__}: {err}"
    else:
        dep_scan["raw_note"] = "pip-audit not installed; run `pip install pip-audit && pip-audit -r requirements.txt` in CI."

    report = {
        "env_gitignored": env_gitignored,
        "hardcoded_api_keys_found": hardcoded_hits,
        "pii_leaks_found": pii_leaks,
        "audit_db_chain": chain_status,
        "dependency_scan": dep_scan,
        "overall_ok": env_gitignored and not hardcoded_hits and not pii_leaks and chain_status.get("valid", True),
    }

    out = ROOT / "output" / "security_scan_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    report = run_security_audit()
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["overall_ok"] else 1)


if __name__ == "__main__":
    main()
