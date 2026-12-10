"""
Step 3 - Correlation: group alerts into incidents.

A SOC analyst never investigates 1,000 alerts one by one. Related alerts are
correlated into incidents: "everything suspicious that happened on this host
in this time window". This is the unit we will hand to the AI in Step 4.

Grouping logic:
  - same computer
  - alerts closer than --gap minutes to the previous one stay in the same
    incident; a longer quiet period starts a new incident

Each incident gets:
  - a risk score (sum of alert severities) and its highest severity
  - the rules that fired, ATT&CK techniques/tactics from the rule tags
  - key entities: users, processes, command lines, IPs
  - a short list of evidence events (deduplicated) for the AI to read
  - the ground-truth tactic label(s), used only for evaluation in Step 6

Output: data/processed/incidents.parquet

Usage:
    python src/build_incidents.py            # default 30-minute window
    python src/build_incidents.py --gap 60
"""

import argparse
import json
from collections import Counter

import pandas as pd

ALERTS_FILE = "data/processed/alerts.parquet"
OUT_FILE = "data/processed/incidents.parquet"

LEVEL_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MAX_EVIDENCE = 12  # events per incident shown to the AI (keeps prompts small)

EVIDENCE_FIELDS = [
    "event_id", "channel", "Image", "CommandLine", "ParentImage", "ParentCommandLine",
    "SourceImage", "TargetImage", "GrantedAccess", "User", "TargetUserName",
    "SubjectUserName", "IpAddress", "LogonType", "TargetFilename", "TargetObject",
    "DestinationIp", "DestinationPort", "ServiceName", "ScriptBlockText",
]


def split_list(series: pd.Series) -> list[str]:
    """'T1003, T1055' strings -> sorted unique list."""
    items = set()
    for value in series.dropna():
        items.update(v.strip() for v in str(value).split(",") if v.strip())
    return sorted(items)


def uniq(series: pd.Series, limit: int = 10) -> list[str]:
    values = [str(v) for v in series.dropna() if str(v).strip() not in ("", "-", "None")]
    return [v for v, _ in Counter(values).most_common(limit)]


def assign_incidents(alerts: pd.DataFrame, gap_minutes: int) -> pd.DataFrame:
    df = alerts.copy()
    df["computer"] = df["computer"].fillna("unknown-host")
    df = df.sort_values(["computer", "timestamp"]).reset_index(drop=True)

    gap = pd.Timedelta(minutes=gap_minutes)
    new_incident = (
        (df["computer"] != df["computer"].shift())          # different host
        | (df["timestamp"] - df["timestamp"].shift() > gap)  # long quiet period
        | df["timestamp"].isna()                             # no time: own incident
    )
    df["incident_seq"] = new_incident.cumsum()
    return df


def summarize(group: pd.DataFrame) -> dict:
    levels = group["level"].astype(str)
    rule_counts = group.groupby("alert_name").size().sort_values(ascending=False)
    first = group.drop_duplicates("alert_name").set_index("alert_name")
    rule_levels = first["level"].astype(str)
    rule_techs = first["mitre_techniques"].fillna("").astype(str)

    # Evidence: one example event per (rule, event content), most severe first
    ev = group.assign(_rank=levels.map(LEVEL_RANK)).sort_values("_rank", ascending=False)
    ev = ev.drop_duplicates(subset=["alert_name", "event_id", "Image", "CommandLine", "TargetImage"])
    evidence = []
    for _, row in ev.head(MAX_EVIDENCE).iterrows():
        item = {"time": str(row["timestamp"]), "alert": row["alert_name"], "level": str(row["level"])}
        for field in EVIDENCE_FIELDS:
            value = row.get(field)
            if pd.notna(value) and str(value).strip() not in ("", "-"):
                item[field] = str(value)[:500]  # cap very long script blocks
        evidence.append(item)

    labels = Counter(group["label_tactic"])
    return {
        "computer": group["computer"].iloc[0],
        "start": group["timestamp"].min(),
        "end": group["timestamp"].max(),
        "n_alerts": len(group),
        "n_rules": group["alert_name"].nunique(),
        "max_level": max(levels, key=lambda l: LEVEL_RANK.get(l, -1)),
        "risk_score": int(levels.map(LEVEL_WEIGHT).fillna(0).sum()),
        "rules": json.dumps([{"name": n, "level": rule_levels[n], "hits": int(c),
                              "techniques": [t.strip() for t in rule_techs[n].split(",") if t.strip()]}
                             for n, c in rule_counts.items()]),
        "rule_techniques": ", ".join(split_list(group["mitre_techniques"])),
        "rule_tactics": ", ".join(split_list(group["mitre_tactics"])),
        "users": ", ".join(uniq(pd.concat([group["User"], group["TargetUserName"],
                                           group["SubjectUserName"]]))),
        "processes": ", ".join(uniq(pd.concat([group["Image"], group["SourceImage"],
                                               group["ParentImage"]]).dropna().astype(str)
                                    .str.split("\\").str[-1])),
        "ips": ", ".join(uniq(pd.concat([group["IpAddress"], group["DestinationIp"]]))),
        "evidence": json.dumps(evidence),
        "source_files": ", ".join(sorted(group["source_file"].unique())),
        # Ground truth - never shown to the AI, only used for evaluation
        "label_tactic": labels.most_common(1)[0][0],
        "label_purity": round(labels.most_common(1)[0][1] / len(group), 2),
    }


def build(alerts: pd.DataFrame, gap_minutes: int) -> pd.DataFrame:
    df = assign_incidents(alerts, gap_minutes)
    rows = [summarize(g) for _, g in df.groupby("incident_seq", sort=False)]
    incidents = pd.DataFrame(rows)
    incidents["duration_min"] = ((incidents["end"] - incidents["start"])
                                 .dt.total_seconds().div(60).round(1))
    incidents = incidents.sort_values("risk_score", ascending=False).reset_index(drop=True)
    incidents.insert(0, "incident_id", [f"INC-{i + 1:04d}" for i in range(len(incidents))])
    return incidents


def section(title):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def report(alerts: pd.DataFrame, incidents: pd.DataFrame):
    section("1. From alerts to incidents")
    print(f"Alerts:     {len(alerts):,}")
    print(f"Incidents:  {len(incidents):,}")
    print(f"Reduction:  {100 * (1 - len(incidents) / len(alerts)):.1f}% fewer items for the analyst")

    section("2. Incidents by highest severity")
    order = ["critical", "high", "medium", "low", "info"]
    print(incidents["max_level"].value_counts().reindex(order).fillna(0).astype(int).to_string())

    section("3. Correlation quality")
    single_file = (~incidents["source_files"].str.contains(",")).mean() * 100
    print(f"Incidents built from a single attack recording: {single_file:.1f}%")
    print(f"Average label purity: {incidents['label_purity'].mean():.2f} "
          f"(1.0 = every alert in the incident belongs to the same attack tactic)")

    section("4. Top 10 incidents by risk score (the analyst's queue)")
    cols = ["incident_id", "computer", "max_level", "risk_score", "n_alerts", "n_rules", "rule_techniques"]
    print(incidents[cols].head(10).to_string(index=False))

    section("5. Example: incident INC-0001 in detail")
    top = incidents.iloc[0]
    print(f"Host: {top['computer']}   Window: {top['start']} -> {top['end']} ({top['duration_min']} min)")
    print(f"Processes: {top['processes']}")
    print(f"Users:     {top['users']}")
    print("Rules fired:")
    for rule in json.loads(top["rules"])[:10]:
        print(f"  [{rule['level']:>8}] x{rule['hits']:<3} {rule['name']}")


def main():
    parser = argparse.ArgumentParser(description="Correlate alerts into incidents")
    parser.add_argument("--gap", type=int, default=30, help="minutes of quiet that close an incident")
    args = parser.parse_args()

    alerts = pd.read_parquet(ALERTS_FILE)
    incidents = build(alerts, args.gap)
    incidents.to_parquet(OUT_FILE, index=False)
    print(f"Built {len(incidents)} incidents from {len(alerts):,} alerts -> {OUT_FILE}")
    report(alerts, incidents)


if __name__ == "__main__":
    main()
