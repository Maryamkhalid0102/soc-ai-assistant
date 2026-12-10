"""
Step 2 - Detection: run Sigma rules over the attack logs with Chainsaw.

Raw events are not alerts. In a SOC, detection rules decide which events
deserve an analyst's attention. Here we use:
  - Chainsaw (WithSecure)  -> fast hunting engine for Windows event logs
  - Sigma rules (SigmaHQ)  -> 3,000+ community detection rules, each tagged
                              with a severity level and MITRE ATT&CK IDs

This script:
  1. runs Chainsaw over the dataset (unless --skip-hunt),
  2. turns every detection into one row in an alerts table,
  3. prints a detection report, including coverage: how many attack files
     triggered at least one alert.

Output: data/processed/alerts.parquet

Usage:
    python src/run_detection.py               # run Chainsaw, then parse
    python src/run_detection.py --skip-hunt   # only re-parse existing results
"""

import argparse
import json
import re
import subprocess
from pathlib import Path

import pandas as pd

from parse_logs import KEY_FIELDS, TACTIC_FOLDERS, _text, flatten_event_data

CHAINSAW_DIR = Path("tools/chainsaw")
DATASET = Path("data/raw/EVTX-ATTACK-SAMPLES")
HITS_FILE = Path("data/processed/chainsaw_hits.json")
OUT_FILE = Path("data/processed/alerts.parquet")

LEVEL_ORDER = ["critical", "high", "medium", "low", "info"]
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# 1. Run Chainsaw
# --------------------------------------------------------------------------- #
def find_chainsaw() -> Path:
    candidates = sorted(CHAINSAW_DIR.rglob("chainsaw*.exe")) + sorted(
        p for p in CHAINSAW_DIR.rglob("chainsaw*") if p.is_file() and p.suffix == ""
    )
    if not candidates:
        raise SystemExit(
            f"Chainsaw not found in {CHAINSAW_DIR}/. Download the release zip and "
            f"extract it there (see README, Step 2)."
        )
    return candidates[0]


def find_dir(name: str) -> Path:
    """Find a folder such as 'sigma' or 'mappings' inside the Chainsaw download."""
    for path in sorted(CHAINSAW_DIR.rglob(name)):
        if path.is_dir():
            return path
    raise SystemExit(f"Could not find a '{name}' folder inside {CHAINSAW_DIR}/")


def run_chainsaw():
    exe = find_chainsaw()
    sigma_rules = find_dir("sigma") / "rules" / "windows"
    if not sigma_rules.exists():  # some downloads put rules directly in sigma/
        sigma_rules = find_dir("sigma")
    mapping = find_dir("mappings") / "sigma-event-logs-all.yml"
    builtin_rules = find_dir("rules") / "evtx"

    HITS_FILE.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(exe), "hunt", str(DATASET),
        "-s", str(sigma_rules),
        "--mapping", str(mapping),
        "-r", str(builtin_rules),
        "--json", "-o", str(HITS_FILE),
        "--skip-errors", "-q",
    ]
    print("Running:", " ".join(cmd), "\n")
    subprocess.run(cmd, check=True)


# --------------------------------------------------------------------------- #
# 2. Parse Chainsaw output into an alerts table
# --------------------------------------------------------------------------- #
def load_hits(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]  # jsonl


def tactic_from_path(path: str) -> str:
    parts = Path(path.replace("\\", "/")).parts
    for part in parts:
        if part in TACTIC_FOLDERS:
            return part
    return "Unknown"


def detection_to_rows(det: dict) -> list[dict]:
    tags = det.get("tags") or []
    techniques = sorted({m.group(1).upper() for t in tags if (m := TECHNIQUE_TAG.match(t))})
    tactics = sorted({t.split(".", 1)[1].replace("_", " ").replace("-", " ").title()
                      for t in tags if t.lower().startswith("attack.") and not TECHNIQUE_TAG.match(t)
                      and not re.match(r"attack\.(g|s)\d{4}", t, re.IGNORECASE)})

    # "individual" detections have one document; "aggregate" ones have several
    documents = det.get("documents") or ([det["document"]] if det.get("document") else [])

    rows = []
    for doc in documents:
        event = (doc.get("data") or {}).get("Event", {})
        system = event.get("System", {})
        event_data = flatten_event_data(event)
        path = doc.get("path", "")
        row = {
            "alert_name": det.get("name"),
            "level": (det.get("level") or "").lower(),
            "rule_source": det.get("source"),          # "sigma" or "chainsaw"
            "rule_id": det.get("id"),
            "alert_group": det.get("group"),
            "mitre_techniques": ", ".join(techniques),
            "mitre_tactics": ", ".join(tactics),
            "false_positives": "; ".join(det.get("falsepositives") or []),
            "timestamp": det.get("timestamp"),
            "event_id": _text(system.get("EventID")),
            "channel": system.get("Channel"),
            "computer": system.get("Computer"),
            "source_file": Path(path.replace("\\", "/")).name,
            "label_tactic": tactic_from_path(path),
        }
        for field in KEY_FIELDS:
            row[field] = event_data.get(field)
        row["event_data"] = json.dumps(event_data, default=str)
        rows.append(row)
    return rows


def build_alerts(hits: list[dict]) -> pd.DataFrame:
    rows = [row for det in hits for row in detection_to_rows(det)]
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["event_id"] = pd.to_numeric(df["event_id"], errors="coerce").astype("Int64")
    for col in ("LogonType", "DestinationPort"):
        df[col] = df[col].astype("string")
    df["level"] = pd.Categorical(df["level"], categories=LEVEL_ORDER, ordered=True)
    return df.sort_values(["level", "timestamp"]).reset_index(drop=True)


# --------------------------------------------------------------------------- #
# 3. Report
# --------------------------------------------------------------------------- #
def section(title):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def report(alerts: pd.DataFrame):
    events = pd.read_parquet("data/processed/events.parquet", columns=["source_file", "label_tactic"])

    section("1. Alerts overview")
    print(f"Alerts (rule hits on events): {len(alerts):,}")
    print(f"Distinct rules that fired:    {alerts['alert_name'].nunique()}")
    print(f"Files with at least 1 alert:  {alerts['source_file'].nunique()} "
          f"of {events['source_file'].nunique()}")

    section("2. Alerts by severity")
    print(alerts["level"].value_counts(sort=False).to_string())

    section("3. Top 15 rules that fired")
    top = (alerts.groupby(["alert_name", "level"], observed=True).size()
           .rename("hits").sort_values(ascending=False).head(15))
    print(top.to_string())

    section("4. Detection coverage per tactic (files with >= 1 alert)")
    all_files = events.drop_duplicates("source_file").groupby("label_tactic")["source_file"].nunique()
    hit_files = alerts.drop_duplicates("source_file").groupby("label_tactic")["source_file"].nunique()
    cov = pd.DataFrame({"files": all_files, "detected": hit_files}).fillna(0).astype(int)
    cov["coverage_%"] = (100 * cov["detected"] / cov["files"]).round(1)
    print(cov.sort_values("coverage_%", ascending=False).to_string())
    total = 100 * cov["detected"].sum() / cov["files"].sum()
    print(f"\nOverall: {total:.1f}% of attack files triggered at least one alert")

    section("5. Attacks that were NOT detected (blind spots)")
    missed = sorted(set(events["source_file"]) - set(alerts["source_file"]))
    print(f"{len(missed)} files with no alert. First 15:")
    for name in missed[:15]:
        print("  -", name)

    section("6. Sample high/critical alerts")
    hot = alerts[alerts["level"].isin(["critical", "high"])].drop_duplicates("alert_name")
    print(hot[["level", "alert_name", "mitre_techniques", "source_file"]].head(12).to_string(index=False))


def main():
    parser = argparse.ArgumentParser(description="Run Sigma detections with Chainsaw")
    parser.add_argument("--skip-hunt", action="store_true", help="re-use existing Chainsaw output")
    args = parser.parse_args()

    if not args.skip_hunt:
        run_chainsaw()

    hits = load_hits(HITS_FILE)
    alerts = build_alerts(hits)
    if alerts.empty:
        raise SystemExit("Chainsaw produced no detections - check the paths above.")
    alerts.to_parquet(OUT_FILE, index=False)
    print(f"Parsed {len(hits):,} detections into {len(alerts):,} alert rows -> {OUT_FILE}")
    report(alerts)


if __name__ == "__main__":
    main()
