"""
Step 1 - Parse Windows attack logs (.evtx) into one clean table.

Reads every .evtx file in the EVTX-ATTACK-SAMPLES dataset, flattens each
event into a row, and attaches the ground-truth labels we will use later
to evaluate the AI:
  - tactic    -> from the folder name (e.g. "Credential Access")
  - technique -> MITRE ATT&CK ID found in the file name (e.g. T1098), if any

Output: data/processed/events.parquet

Usage:
    python src/parse_logs.py --dataset data/raw/EVTX-ATTACK-SAMPLES
"""

import argparse
import json
import re
from pathlib import Path

import pandas as pd
from evtx import PyEvtxParser
from tqdm import tqdm

# Fields that SOC analysts look at most often. Everything else stays
# available in the "event_data" JSON column.
KEY_FIELDS = [
    "Image", "CommandLine", "ParentImage", "ParentCommandLine", "User",
    "TargetUserName", "SubjectUserName", "IpAddress", "LogonType",
    "TargetFilename", "TargetObject", "DestinationIp", "DestinationPort",
    "ServiceName", "ScriptBlockText", "GrantedAccess", "SourceImage", "TargetImage",
]

TACTIC_FOLDERS = {
    "Command and Control", "Credential Access", "Defense Evasion", "Discovery",
    "Execution", "Lateral Movement", "Persistence", "Privilege Escalation", "Other",
}

TECHNIQUE_RE = re.compile(r"[Tt](\d{4})(?:[._](\d{3}))?")


def _text(value):
    """EVTX JSON sometimes wraps values as {'#text': ..., '#attributes': ...}."""
    if isinstance(value, dict):
        return value.get("#text")
    return value


def flatten_event_data(event: dict) -> dict:
    """Turn EventData / UserData into a simple {field: value} dict."""
    data = event.get("EventData") or {}
    if not isinstance(data, dict):
        return {"raw": str(data)}

    # Named fields (most Sysmon / Security events)
    flat = {k: _text(v) for k, v in data.items() if k not in ("#attributes", "Data")}

    # Unnamed positional fields: {"Data": {"#text": [...]}}
    if "Data" in data:
        raw = _text(data["Data"])
        if isinstance(raw, list):
            flat.update({f"param{i + 1}": v for i, v in enumerate(raw)})
        elif raw is not None:
            flat["param1"] = raw

    # Some events store their payload under UserData instead
    user_data = event.get("UserData")
    if isinstance(user_data, dict):
        for section in user_data.values():
            if isinstance(section, dict):
                flat.update({k: _text(v) for k, v in section.items() if k != "#attributes"})
    return flat


def parse_record(record_json: str, source_file: Path, tactic: str, technique: str | None) -> dict:
    event = json.loads(record_json)["Event"]
    system = event.get("System", {})
    event_data = flatten_event_data(event)

    row = {
        "timestamp": system.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime"),
        "event_id": _text(system.get("EventID")),
        "channel": system.get("Channel") or "ETW trace (no channel)",
        "provider": system.get("Provider", {}).get("#attributes", {}).get("Name"),
        "computer": system.get("Computer"),
        "record_id": system.get("EventRecordID"),
        "source_file": source_file.name,
        "label_tactic": tactic,
        "label_technique": technique,
    }
    for field in KEY_FIELDS:
        row[field] = event_data.get(field)
    row["event_data"] = json.dumps(event_data, default=str)
    return row


def label_from_path(path: Path, dataset_root: Path) -> tuple[str, str | None]:
    """Tactic = first folder under the dataset; technique = Txxxx in the file name."""
    parts = path.relative_to(dataset_root).parts
    tactic = parts[0] if parts and parts[0] in TACTIC_FOLDERS else "Unknown"
    match = TECHNIQUE_RE.search(path.stem)
    technique = None
    if match:
        technique = f"T{match.group(1)}" + (f".{match.group(2)}" if match.group(2) else "")
    return tactic, technique


def main():
    parser = argparse.ArgumentParser(description="Parse EVTX attack samples into a table")
    parser.add_argument("--dataset", default="data/raw/EVTX-ATTACK-SAMPLES")
    parser.add_argument("--out", default="data/processed/events.parquet")
    args = parser.parse_args()

    root = Path(args.dataset)
    files = sorted(root.rglob("*.evtx"))
    if not files:
        raise SystemExit(f"No .evtx files found in {root}. Did you clone the dataset?")

    rows, failed = [], []
    for path in tqdm(files, desc="Parsing EVTX files"):
        tactic, technique = label_from_path(path, root)
        try:
            for rec in PyEvtxParser(str(path)).records_json():
                try:
                    rows.append(parse_record(rec["data"], path, tactic, technique))
                except Exception:
                    pass  # skip a single corrupted record, keep the file
        except Exception as exc:
            failed.append((path.name, str(exc)))

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["event_id"] = pd.to_numeric(df["event_id"], errors="coerce").astype("Int64")
    df["LogonType"] = df["LogonType"].astype("string")
    df["DestinationPort"] = df["DestinationPort"].astype("string")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)

    print(f"\nParsed {len(df):,} events from {len(files) - len(failed)} files -> {out}")
    if failed:
        print(f"Could not read {len(failed)} files: {[f for f, _ in failed]}")


if __name__ == "__main__":
    main()
