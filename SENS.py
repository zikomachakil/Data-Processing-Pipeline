"""
GDPR pipeline: SHA-256 hashing + data minimization + DSAR handling
Input columns: first_name, last_name, email, gender, ip_address, user_residency_country,
               server_host_region, transfer_mechanism, encryption_in_transit,
               last_login_at, request_type
"""
import os
import json
import hashlib
import logging
from datetime import datetime

import pandas as pd

# ====================== SETTINGS ======================
INPUT_FILE = r"C:\Users\hp\Downloads\MOOOOCKR.csv"
OUT_DIR    = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gdpr_output")

# Secret salt: set it as an environment variable (setx GDPR_SALT "your-long-random-secret")
SALT       = os.environ.get("GDPR_SALT", "CHANGE_THIS_SECRET")

RETENTION_CUTOFF = pd.Timestamp("2026-01-01")   # logins BEFORE this date = retention expired
DATE_FORMAT      = "%m/%d/%Y"                    # your file uses 3/29/2024

HASH_COLS  = ["first_name", "last_name", "email", "ip_address"]   # direct identifiers -> SHA-256
DROP_COLS  = ["gender"]                                           # Art. 5(1)(c) minimization

EU_COUNTRIES = {"Greece", "Germany", "Luxembourg", "Belgium", "France", "Spain", "Italy",
                "Netherlands", "Portugal", "Ireland", "Austria", "Sweden", "Finland",
                "Denmark", "Poland"}
EU_REGIONS   = {"eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1", "eu-south-1"}
# ======================================================

os.makedirs(OUT_DIR, exist_ok=True)
logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(message)s",
                    handlers=[logging.FileHandler(os.path.join(OUT_DIR, "audit_log.txt"), "w", "utf-8"),
                              logging.StreamHandler()])
log = logging.info


def sha256(value):
    """Salted SHA-256. Lower-cased/trimmed so the same person always gets the same hash."""
    if pd.isna(value) or str(value).strip() == "":
        return value
    return hashlib.sha256((SALT + str(value).strip().lower()).encode("utf-8")).hexdigest()


def save(frame, name):
    path = os.path.join(OUT_DIR, name)
    frame.to_csv(path, index=False, encoding="utf-8-sig")
    log(f"{len(frame):>5} rows -> {name}")


# ---------------- 1. LOAD ----------------
if SALT == "CHANGE_THIS_SECRET":
    log("WARNING: default salt in use. Set the GDPR_SALT environment variable.")

df = pd.read_csv(INPUT_FILE, dtype=str, keep_default_na=False, encoding="utf-8-sig")
df.columns = [c.strip() for c in df.columns]
log(f"Rows loaded: {len(df)} | Columns: {list(df.columns)}")

# ---------------- 2. CLEAN + FLAGS (computed BEFORE hashing) ----------------
df["last_login_at"] = pd.to_datetime(df["last_login_at"], format=DATE_FORMAT, errors="coerce")
df["invalid_login_date"] = df["last_login_at"].isna() | (df["last_login_at"] > pd.Timestamp.today())
df["retention_expired"]  = df["last_login_at"] < RETENTION_CUTOFF            # Art. 5(1)(e)

df["request_type"] = df["request_type"].str.strip().str.title()
df["transfer_mechanism"] = df["transfer_mechanism"].str.strip().replace({"None": "", "none": ""})

# Chapter V: EU resident data hosted outside the EU needs a transfer mechanism
eu_resident = df["user_residency_country"].isin(EU_COUNTRIES)
outside_eu  = ~df["server_host_region"].isin(EU_REGIONS)
df["illegal_transfer"] = eu_resident & outside_eu & (df["transfer_mechanism"] == "")

# Art. 32: no encryption in transit
df["no_encryption"] = df["encryption_in_transit"].str.strip().str.lower() != "true"

# ---------------- 3. DSAR DECISION (Art. 15-21) ----------------
DSAR_ACTIONS = {
    "Erasure":     "ERASE - delete all personal data (Art. 17)",
    "Restriction": "RESTRICT - store only, stop processing (Art. 18)",
    "Objection":   "STOP_PROCESSING - object to processing (Art. 21)",
    "Access":      "FULFIL_ACCESS - send copy within 1 month (Art. 15)",
    "Portability": "EXPORT - machine-readable copy (Art. 20)",
    "Correction":  "RECTIFY - correct the data (Art. 16)",
}

def decide(r):
    action = DSAR_ACTIONS.get(r["request_type"], "REVIEW - unknown request type")
    if r["request_type"] in ("Access", "Portability", "Correction"):
        return action + (" | retention expired but HOLD deletion until fulfilled" if r["retention_expired"] else "")
    if r["request_type"] in DSAR_ACTIONS:
        return action
    return action

df["gdpr_action"] = df.apply(decide, axis=1)
df["dsar_hold"] = df["request_type"].isin(["Access", "Portability", "Correction"])

# Retention: expired logins with no open request that needs the data -> erase / anonymise
df["retention_erase"] = df["retention_expired"] & ~df["dsar_hold"] & (df["request_type"] != "Erasure")

# ---------------- 4. HASHING + MINIMIZATION ----------------
for c in HASH_COLS:
    df[c] = df[c].apply(sha256)
df = df.drop(columns=[c for c in DROP_COLS if c in df.columns])
df["last_login_at"] = df["last_login_at"].dt.strftime("%Y-%m-%d")

# Erasure: keep only a non-personal audit stub, remove the person from the main dataset
erasure_mask = df["request_type"] == "Erasure"
stub_cols = ["request_type", "gdpr_action"]
erasure_stub = df.loc[erasure_mask, stub_cols].assign(erased_on=datetime.now().strftime("%Y-%m-%d"))

# Final dataset: no erased rows, no retention-expired rows without an open DSAR
final = df[~erasure_mask & ~df["retention_erase"]]

# ---------------- 5. EXPORT ----------------
save(final,                                     "1_final_hashed_minimized.csv")
for t, fname in [("Access", "2_dsar_access.csv"), ("Portability", "3_dsar_portability.csv"),
                 ("Correction", "4_dsar_correction.csv"), ("Restriction", "5_dsar_restriction.csv"),
                 ("Objection", "6_dsar_objection.csv")]:
    save(df[df["request_type"] == t], fname)
save(erasure_stub,                              "7_dsar_erasure_audit_stub.csv")
save(df[df["retention_expired"]],               "8_retention_expired.csv")
save(df[df["illegal_transfer"] | df["no_encryption"]], "9_compliance_violations.csv")

# ---------------- 6. AUDIT REPORT ----------------
report = {
    "generated": datetime.now().isoformat(timespec="seconds"),
    "rows_input": int(len(df)),
    "rows_final": int(len(final)),
    "columns_hashed": HASH_COLS,
    "columns_dropped": DROP_COLS,
    "retention_cutoff": str(RETENTION_CUTOFF.date()),
    "retention_expired": int(df["retention_expired"].sum()),
    "invalid_or_future_login_dates": int(df["invalid_login_date"].sum()),
    "dsar_by_type": df["request_type"].value_counts().to_dict(),
    "erased_rows_removed": int(erasure_mask.sum()),
    "illegal_transfers_chapter_V": int(df["illegal_transfer"].sum()),
    "no_encryption_in_transit": int(df["no_encryption"].sum()),
}
with open(os.path.join(OUT_DIR, "audit_report.json"), "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
log("=== AUDIT REPORT ===\n" + json.dumps(report, indent=2))
log(f"Output folder: {OUT_DIR}")

try:
    os.startfile(OUT_DIR)
except AttributeError:
    pass