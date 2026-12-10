"""
Step 4a - MITRE ATT&CK knowledge base + retrieval (the "R" in RAG).

Downloads the official MITRE ATT&CK Enterprise dataset (STIX format),
keeps the active techniques, and builds a small TF-IDF search index.

Why RAG here?
  - LLMs know ATT&CK, but they sometimes invent technique IDs or mix up
    sub-techniques. We retrieve real candidate techniques for each incident
    and put them in the prompt, so Claude chooses from official definitions.
  - Afterwards, every ID Claude returns is checked against this knowledge
    base. Unknown IDs are flagged as hallucinations.

TF-IDF (keyword search) is used instead of an embeddings API: it is free,
runs offline, and works well on security text full of exact terms such as
"lsass", "regsvr32" or "scheduled task".

Usage:
    python src/mitre_kb.py            # download + build, then run a test search
"""

import json
import re
import urllib.request
from pathlib import Path

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")
STIX_FILE = Path("data/raw/enterprise-attack.json")
KB_FILE = Path("data/processed/mitre_techniques.parquet")


def download_stix():
    if STIX_FILE.exists():
        return
    STIX_FILE.parent.mkdir(parents=True, exist_ok=True)
    print("Downloading MITRE ATT&CK Enterprise data (~55 MB, one time only)...")
    urllib.request.urlretrieve(STIX_URL, STIX_FILE)


def clean(text: str) -> str:
    """Remove ATT&CK citation markers and markdown links from descriptions."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return re.sub(r"\s+", " ", text).strip()


def build_kb() -> pd.DataFrame:
    download_stix()
    bundle = json.loads(STIX_FILE.read_text(encoding="utf-8"))
    rows = []
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        tactics = [p["phase_name"].replace("-", " ").title()
                   for p in obj.get("kill_chain_phases", [])
                   if p.get("kill_chain_name") == "mitre-attack"]
        rows.append({
            "technique_id": ext["external_id"],
            "name": obj["name"],
            "tactics": ", ".join(tactics),
            "platforms": ", ".join(obj.get("x_mitre_platforms", [])),
            "description": clean(obj.get("description", "")),
            "detection": clean(obj.get("x_mitre_detection", "")),
            "url": ext.get("url", ""),
        })
    kb = pd.DataFrame(rows).sort_values("technique_id").reset_index(drop=True)

    # Sub-techniques read better with their parent name: "OS Credential Dumping: LSASS Memory"
    names = dict(zip(kb["technique_id"], kb["name"]))
    kb["full_name"] = [f"{names.get(t.split('.')[0], '')}: {n}" if "." in t else n
                       for t, n in zip(kb["technique_id"], kb["name"])]

    KB_FILE.parent.mkdir(parents=True, exist_ok=True)
    kb.to_parquet(KB_FILE, index=False)
    return kb


class MitreKB:
    """Load the knowledge base and search it."""

    def __init__(self):
        self.kb = pd.read_parquet(KB_FILE) if KB_FILE.exists() else build_kb()
        self.kb = self.kb[self.kb["platforms"].str.contains("Windows", na=False)].reset_index(drop=True)
        self.by_id = self.kb.set_index("technique_id")
        corpus = (self.kb["full_name"] + ". " + self.kb["full_name"] + ". "  # name counts double
                  + self.kb["description"] + " " + self.kb["detection"])
        self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2),
                                          sublinear_tf=True, min_df=1, max_df=0.5)
        self.matrix = self.vectorizer.fit_transform(corpus)

    def exists(self, technique_id: str) -> bool:
        return technique_id.upper() in self.by_id.index

    def get(self, technique_id: str) -> dict | None:
        tid = technique_id.upper()
        if tid not in self.by_id.index:
            return None
        row = self.by_id.loc[tid]
        return {"technique_id": tid, "name": row["full_name"], "tactics": row["tactics"],
                "description": row["description"][:400]}

    def search(self, query: str, k: int = 8) -> list[dict]:
        scores = linear_kernel(self.vectorizer.transform([query]), self.matrix).ravel()
        top = scores.argsort()[::-1][:k]
        return [self.get(self.kb.loc[i, "technique_id"]) | {"score": round(float(scores[i]), 3)}
                for i in top if scores[i] > 0]

    def candidates_for_incident(self, incident: dict, k: int = 10) -> list[dict]:
        """Candidate techniques, most relevant first.

        1. Techniques tagged on the detection rules, ranked by how much those rules
           matter: severity weight x hits (capped), summed over all rules carrying them.
           A technique behind a critical rule outranks one behind an info rule.
        2. Then techniques found by TF-IDF search over rules, processes and commands.
        """
        weight = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0.5}
        rules = json.loads(incident["rules"])
        evidence = json.loads(incident["evidence"])

        commands = " ".join(e.get("CommandLine", "") + " " + e.get("ScriptBlockText", "")
                            for e in evidence)
        rule_names = " ".join(r["name"] for r in rules)
        query = f"{rule_names} {rule_names} {incident.get('processes', '')} {commands}"
        query = re.sub(r"[\\/:\"'.,=_-]+", " ", query)  # split paths into words
        relevance = linear_kernel(self.vectorizer.transform([query]), self.matrix).ravel()
        rel_by_id = dict(zip(self.kb["technique_id"], relevance))

        scores: dict[str, float] = {}
        if any("techniques" in r for r in rules):
            for r in rules:
                for tid in r.get("techniques", []):
                    scores[tid.upper()] = scores.get(tid.upper(), 0) + weight.get(r["level"], 1) * min(r["hits"], 5)
        else:  # incidents built by an older version: rank tags by search relevance
            for tid in str(incident.get("rule_techniques") or "").split(","):
                if tid.strip():
                    scores[tid.strip().upper()] = rel_by_id.get(tid.strip().upper(), 0)

        found = {}
        for tid in sorted(scores, key=scores.get, reverse=True):
            info = self.get(tid)
            if info:
                found[tid] = info | {"source": "detection rule tag"}
        for hit in self.search(query, k=k):
            found.setdefault(hit["technique_id"], hit | {"source": "ATT&CK search"})
        return list(found.values())

if __name__ == "__main__":
    kb = MitreKB()
    print(f"Knowledge base: {len(kb.kb)} Windows techniques and sub-techniques -> {KB_FILE}\n")
    for q in ["procdump lsass memory dump", "regsvr32 scrobj.dll remote sct script",
              "vssadmin delete shadows", "schtasks create scheduled task"]:
        print(f"Search: {q}")
        for hit in kb.search(q, k=3):
            print(f"   {hit['technique_id']:<10} {hit['name']}  (score {hit['score']})")
        print()
