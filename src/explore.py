"""
Step 1b - Explore the parsed events like a SOC analyst would.

Answers the first questions you ask about any new log source:
  - How much data is there, and from which log channels?
  - Which event IDs are most common?
  - What does each attack tactic look like in the logs?
  - Which processes and command lines appear?

Usage:
    python src/explore.py
"""

import pandas as pd

pd.set_option("display.width", 160)
pd.set_option("display.max_colwidth", 90)

# A few event IDs every SOC analyst should know by heart
EVENT_NAMES = {
    1: "Sysmon: Process creation",
    3: "Sysmon: Network connection",
    7: "Sysmon: Image loaded",
    8: "Sysmon: CreateRemoteThread",
    10: "Sysmon: Process access (e.g. LSASS)",
    11: "Sysmon: File created",
    12: "Sysmon: Registry object added/deleted",
    13: "Sysmon: Registry value set",
    4103: "PowerShell: Module logging",
    4104: "PowerShell: Script block logging",
    4624: "Security: Successful logon",
    4625: "Security: Failed logon",
    4648: "Security: Logon with explicit credentials",
    4662: "Security: Operation on AD object (DCSync)",
    4672: "Security: Special privileges assigned",
    4688: "Security: Process creation",
    4697: "Security: Service installed",
    4698: "Security: Scheduled task created",
    4720: "Security: User account created",
    4732: "Security: Member added to local group",
    4769: "Security: Kerberos service ticket (Kerberoasting)",
    5140: "Security: Network share accessed",
    5145: "Security: Share object access check",
    7045: "System: Service installed",
}


def section(title):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def main():
    df = pd.read_parquet("data/processed/events.parquet")

    section("1. Overview")
    print(f"Events:        {len(df):,}")
    print(f"Source files:  {df['source_file'].nunique()}")
    print(f"Computers:     {df['computer'].nunique()}")
    print(f"Time range:    {df['timestamp'].min()}  ->  {df['timestamp'].max()}")
    print(f"Files with a MITRE technique ID in the name: "
          f"{df.loc[df['label_technique'].notna(), 'source_file'].nunique()}")

    section("2. Events per log channel")
    print(df["channel"].value_counts().head(10).to_string())
    print("\nNote: one raw ETW trace file holds most events. Biggest files:")
    print(df["source_file"].value_counts().head(3).to_string())

    section("3. Top 15 event IDs")
    top = df["event_id"].value_counts().head(15).rename("count").to_frame()
    top["meaning"] = [EVENT_NAMES.get(int(i), "") for i in top.index]
    print(top.to_string())

    section("4. Attack tactics (labels) - files and events")
    summary = df.groupby("label_tactic").agg(
        files=("source_file", "nunique"), events=("event_id", "size")
    ).sort_values("files", ascending=False)
    print(summary.to_string())

    section("5. Most common processes (Sysmon event 1 / Security 4688)")
    procs = df[df["event_id"].isin([1, 4688])]["Image"].dropna()
    print(procs.str.split("\\").str[-1].str.lower().value_counts().head(15).to_string())

    section("6. Example: suspicious-looking command lines")
    keywords = "mimikatz|-enc|downloadstring|invoke-|rundll32|regsvr32|certutil|vssadmin|bypass"
    cmds = df[df["CommandLine"].fillna("").str.contains(keywords, case=False)]
    print(cmds[["label_tactic", "source_file", "CommandLine"]].drop_duplicates("CommandLine")
          .head(10).to_string(index=False))

    section("7. Who opened LSASS? (Sysmon event 10 - credential dumping)")
    # Sysmon event 10 = one process opening another. A non-system process
    # opening lsass.exe with high access rights is a classic credential-dumping sign.
    lsass = df[(df["event_id"] == 10) & df["TargetImage"].fillna("").str.contains("lsass", case=False)]
    print(lsass[["source_file", "SourceImage", "GrantedAccess"]].drop_duplicates()
          .head(10).to_string(index=False))


if __name__ == "__main__":
    main()
