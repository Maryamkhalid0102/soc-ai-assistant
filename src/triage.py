"""
Step 4b - AI triage: Claude analyzes each incident like a Tier-1 SOC analyst.

For every incident:
  1. Retrieve candidate ATT&CK techniques (rule tags + TF-IDF search)  -> RAG
  2. Send Claude the incident facts, evidence events and candidates
  3. Claude returns a structured triage (forced JSON via tool use):
     verdict, severity, confidence, summary, timeline, ATT&CK mapping,
     IOCs, recommended actions, false-positive considerations
  4. Guardrails: every technique ID is checked against the official
     ATT&CK knowledge base; unknown IDs are flagged as hallucinations
  5. Results are saved (triage.jsonl) and an incident report is written
     for each incident (reports/INC-xxxx.md)

Already-triaged incidents are skipped, so re-running never pays twice.
The ground-truth labels are never sent to the model.

Two model providers:
  - ollama : free local open-source model (default when no API key is set)
  - claude : Claude API (needs ANTHROPIC_API_KEY in .env)

Usage:
    python src/triage.py --limit 1                     # local model (Ollama), 1 incident
    python src/triage.py --provider ollama --model qwen2.5:7b --limit 3
    python src/triage.py --provider claude --limit 10  # Claude Haiku
    python src/triage.py --dry-run                     # print the prompt, no model call
"""

import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv

from mitre_kb import MitreKB

INCIDENTS_FILE = Path("data/processed/incidents.parquet")
TRIAGE_FILE = Path("data/processed/triage.jsonl")
REPORTS_DIR = Path("reports")
DEFAULT_MODELS = {"claude": "claude-haiku-5-5", "ollama": "qwen2.5:3b"}
OLLAMA_URL = "http://localhost:11434/api/chat"
# Local models on a laptop CPU are slow: send a smaller prompt to them
PROMPT_SIZE = {"claude": {"evidence": 12, "candidates": 20},
               "ollama": {"evidence": 6, "candidates": 12}}

SYSTEM_PROMPT = """You are an experienced Tier-2 SOC analyst triaging Windows security incidents.
You receive one incident: detection alerts correlated on one host, sample evidence events
(Sysmon / Windows Security logs), and candidate MITRE ATT&CK techniques retrieved from the
official ATT&CK knowledge base.

How to work:
- Base every statement on the evidence provided. Quote exact process names, command lines,
  users and paths. If the evidence is insufficient, say so instead of guessing.
- Detection rule severities are often miscalibrated. Judge severity yourself from what
  actually happened (e.g. a normal logon is not critical; LSASS memory access by an
  unknown tool is).
- Consider benign explanations (admin activity, software installers, system processes)
  before concluding the activity is malicious.
- Map to ATT&CK using ONLY technique IDs from the candidate list, unless you are certain
  of an ID that is missing from it. Each mapped technique must cite the evidence for it.
- Recommended actions must be concrete SOC steps (isolate host X, reset credentials of
  user Y, collect memory, block hash, hunt for Z on other hosts).

Always answer by calling the submit_triage tool."""

TRIAGE_TOOL = {
    "name": "submit_triage",
    "description": "Submit the structured triage result for one incident.",
    "input_schema": {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["true_positive", "benign", "needs_investigation"],
                        "description": "Is this malicious activity?"},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
            "confidence": {"type": "number", "description": "0.0 - 1.0 confidence in the verdict"},
            "title": {"type": "string", "description": "Short incident title, max 12 words"},
            "summary": {"type": "string", "description": "3-5 sentence executive summary"},
            "attack_timeline": {"type": "array", "items": {"type": "string"},
                                "description": "Chronological steps of what happened"},
            "mitre_techniques": {
                "type": "array",
                "items": {"type": "object", "properties": {
                    "technique_id": {"type": "string"},
                    "name": {"type": "string"},
                    "tactic": {"type": "string"},
                    "evidence": {"type": "string", "description": "Which event proves it"}},
                    "required": ["technique_id", "name", "tactic", "evidence"]},
            },
            "primary_tactic": {"type": "string",
                               "description": "The single ATT&CK tactic that best describes the incident's goal"},
            "iocs": {"type": "array", "items": {"type": "string"},
                     "description": "Indicators: file paths, hashes, IPs, accounts, registry keys"},
            "affected_assets": {"type": "array", "items": {"type": "string"}},
            "recommended_actions": {"type": "array", "items": {"type": "string"}},
            "false_positive_considerations": {"type": "string"},
        },
        "required": ["verdict", "severity", "confidence", "title", "summary", "attack_timeline",
                     "mitre_techniques", "primary_tactic", "iocs", "affected_assets",
                     "recommended_actions", "false_positive_considerations"],
    },
}


# --------------------------------------------------------------------------- #
# Prompt
# --------------------------------------------------------------------------- #
def build_prompt(incident: dict, candidates: list[dict], max_evidence: int = 12,
                 max_candidates: int = 20) -> str:
    rules = json.loads(incident["rules"])
    evidence = json.loads(incident["evidence"])[:max_evidence]
    candidates = candidates[:max_candidates]
    lines = [
        f"## Incident {incident['incident_id']}",
        f"- Host: {incident['computer']}",
        f"- Time window: {incident['start']} -> {incident['end']} ({incident['duration_min']} min)",
        f"- Alerts: {incident['n_alerts']} from {incident['n_rules']} detection rules",
        f"- Users seen: {incident['users'] or 'none'}",
        f"- Processes seen: {incident['processes'] or 'none'}",
        f"- IPs seen: {incident['ips'] or 'none'}",
        "",
        "## Detection rules that fired (rule severity, hit count)",
        *[f"- [{r['level']}] x{r['hits']} {r['name']}" for r in rules[:25]],
        "",
        f"## Evidence events (up to {len(evidence)}, most severe first)",
        "```json",
        json.dumps(evidence, indent=1),
        "```",
        "",
        "## Candidate MITRE ATT&CK techniques (from the official knowledge base)",
        *[f"- {c['technique_id']} {c['name']} [{c['tactics']}] (source: {c['source']})"
          for c in candidates],
        "",
        "Triage this incident.",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Claude call
# --------------------------------------------------------------------------- #
def call_claude(client, model: str, prompt: str, retries: int = 3) -> tuple[dict, dict]:
    for attempt in range(retries):
        try:
            response = client.messages.create(
                model=model,
                max_tokens=4000,
                system=SYSTEM_PROMPT,
                tools=[TRIAGE_TOOL],
                tool_choice={"type": "tool", "name": "submit_triage"},
                messages=[{"role": "user", "content": prompt}],
            )
            block = next((b for b in response.content if b.type == "tool_use"), None)
            if block is None:
                raise ValueError("Model did not return a submit_triage call")
            usage = {"input_tokens": response.usage.input_tokens,
                     "output_tokens": response.usage.output_tokens}
            return block.input, usage
        except Exception as exc:  # rate limits, overload, network
            if attempt == retries - 1:
                raise
            wait = 5 * (attempt + 1)
            print(f"   API error ({exc.__class__.__name__}: {exc}); retrying in {wait}s")
            time.sleep(wait)


def call_ollama(model: str, prompt: str) -> tuple[dict, dict]:
    """Free local model via Ollama, forced to answer in the same JSON schema."""
    schema = TRIAGE_TOOL["input_schema"]
    body = {
        "model": model,
        "stream": False,
        "format": schema,  # structured output: Ollama constrains the answer to this schema
        "options": {"num_ctx": 8192, "temperature": 0.1},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT.replace(
                "Always answer by calling the submit_triage tool.",
                "Answer ONLY with a JSON object matching this schema:\n" + json.dumps(schema))},
            {"role": "user", "content": prompt},
        ],
    }
    request = urllib.request.Request(OLLAMA_URL, data=json.dumps(body).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=1800) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise SystemExit(f"Cannot reach Ollama at {OLLAMA_URL} ({exc}). "
                         f"Is Ollama installed and running?") from exc
    if "error" in data:
        raise RuntimeError(data["error"])
    content = data["message"]["content"]
    usage = {"input_tokens": data.get("prompt_eval_count", 0),
             "output_tokens": data.get("eval_count", 0)}
    return json.loads(content), usage


def normalize(t: dict) -> dict:
    """Small local models sometimes skip fields or use odd types: fill safe defaults."""
    defaults = {"verdict": "needs_investigation", "severity": "medium", "confidence": 0.5,
                "title": "Untitled incident", "summary": "", "attack_timeline": [],
                "mitre_techniques": [], "primary_tactic": "Unknown", "iocs": [],
                "affected_assets": [], "recommended_actions": [],
                "false_positive_considerations": ""}
    t = {**defaults, **{k: v for k, v in t.items() if v is not None}}
    for key in ("attack_timeline", "iocs", "affected_assets", "recommended_actions"):
        if isinstance(t[key], str):
            t[key] = [t[key]]
        t[key] = [str(x) for x in t[key]]
    try:
        t["confidence"] = float(t["confidence"])
        if t["confidence"] > 1:  # some models answer 85 instead of 0.85
            t["confidence"] /= 100
    except (TypeError, ValueError):
        t["confidence"] = 0.5
    techniques = []
    for m in t["mitre_techniques"]:
        if isinstance(m, str):
            m = {"technique_id": m.split()[0]}
        if isinstance(m, dict):
            techniques.append({"technique_id": str(m.get("technique_id", "")), "name": m.get("name", ""),
                               "tactic": m.get("tactic", ""), "evidence": m.get("evidence", "")})
    t["mitre_techniques"] = techniques
    for key in ("verdict", "severity"):
        t[key] = str(t[key]).lower().replace(" ", "_") if key == "verdict" else str(t[key]).lower()
    return t


# --------------------------------------------------------------------------- #
# Guardrails
# --------------------------------------------------------------------------- #
def validate(triage: dict, kb: MitreKB, candidates: list[dict]) -> dict:
    candidate_ids = {c["technique_id"] for c in candidates}
    checked = []
    for t in triage.get("mitre_techniques", []):
        tid = str(t.get("technique_id", "")).strip().upper()
        official = kb.get(tid)
        checked.append(t | {
            "technique_id": tid,
            "valid_id": official is not None,
            "official_name": official["name"] if official else None,
            "from_candidates": tid in candidate_ids,
        })
    triage["mitre_techniques"] = checked
    triage["guardrails"] = {
        "hallucinated_ids": [t["technique_id"] for t in checked if not t["valid_id"]],
        "outside_candidates": [t["technique_id"] for t in checked if t["valid_id"] and not t["from_candidates"]],
        "confidence_in_range": 0 <= float(triage.get("confidence", -1)) <= 1,
    }
    return triage


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def write_report(incident: dict, t: dict, model: str) -> Path:
    REPORTS_DIR.mkdir(exist_ok=True)
    icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(t["severity"], "⚪")
    lines = [
        f"# {incident['incident_id']}: {t['title']}",
        "",
        f"| Field | Value |", "|---|---|",
        f"| Verdict | **{t['verdict'].replace('_', ' ')}** (confidence {t['confidence']:.0%}) |",
        f"| AI severity | {icon} **{t['severity']}** (rule severity: {incident['max_level']}) |",
        f"| Primary tactic | {t['primary_tactic']} |",
        f"| Host | {incident['computer']} |",
        f"| Time window | {incident['start']} → {incident['end']} |",
        f"| Alerts | {incident['n_alerts']} from {incident['n_rules']} rules |",
        "",
        "## Summary", t["summary"], "",
        "## Attack timeline", *[f"{i + 1}. {step}" for i, step in enumerate(t["attack_timeline"])], "",
        "## MITRE ATT&CK mapping",
        "| Technique | Tactic | Evidence | Check |", "|---|---|---|---|",
        *[f"| {m['technique_id']} {m['official_name'] or m['name']} | {m['tactic']} | {m['evidence']} | "
          f"{'✅' if m['valid_id'] else '❌ unknown ID'} |" for m in t["mitre_techniques"]],
        "",
        "## Indicators of compromise", *([f"- `{i}`" for i in t["iocs"]] or ["- none"]), "",
        "## Affected assets", *([f"- {a}" for a in t["affected_assets"]] or ["- none"]), "",
        "## Recommended actions", *[f"- [ ] {a}" for a in t["recommended_actions"]], "",
        "## False-positive considerations", t["false_positive_considerations"], "",
        "---",
        f"*Generated by AI SOC Triage Assistant with {model}. AI output must be reviewed by an analyst.*",
    ]
    path = REPORTS_DIR / f"{incident['incident_id']}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def load_done() -> set[str]:
    if not TRIAGE_FILE.exists():
        return set()
    return {json.loads(line)["incident_id"] for line in TRIAGE_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()}


def main():
    parser = argparse.ArgumentParser(description="AI triage of incidents with Claude")
    parser.add_argument("--limit", type=int, default=10, help="triage the top N incidents by risk")
    parser.add_argument("--ids", nargs="*", help="triage specific incident IDs")
    parser.add_argument("--provider", choices=["ollama", "claude"],
                        help="default: claude if ANTHROPIC_API_KEY is set, otherwise ollama")
    parser.add_argument("--model", help="model name (default depends on provider)")
    parser.add_argument("--dry-run", action="store_true", help="show the first prompt, no API call")
    parser.add_argument("--redo", action="store_true", help="re-triage incidents already done")
    args = parser.parse_args()

    incidents = pd.read_parquet(INCIDENTS_FILE)
    if args.ids:
        incidents = incidents[incidents["incident_id"].isin(args.ids)]
    else:
        incidents = incidents.head(args.limit)

    load_dotenv()
    provider = args.provider or ("claude" if os.getenv("ANTHROPIC_API_KEY") else "ollama")
    model = args.model or DEFAULT_MODELS[provider]
    size = PROMPT_SIZE[provider]

    kb = MitreKB()
    done = set() if args.redo else load_done()
    todo = [r for r in incidents.to_dict("records") if r["incident_id"] not in done]
    print(f"{len(todo)} incidents to triage with {provider}:{model} "
          f"({len(incidents) - len(todo)} already done)\n")

    if args.dry_run:
        inc = todo[0] if todo else incidents.iloc[0].to_dict()
        print(build_prompt(inc, kb.candidates_for_incident(inc), size["evidence"], size["candidates"]))
        return

    client = None
    if provider == "claude":
        if not os.getenv("ANTHROPIC_API_KEY"):
            raise SystemExit("ANTHROPIC_API_KEY not set. Copy .env.example to .env and add your key.")
        import anthropic
        client = anthropic.Anthropic()

    total_in = total_out = 0
    TRIAGE_FILE.parent.mkdir(parents=True, exist_ok=True)
    for i, inc in enumerate(todo, 1):
        candidates = kb.candidates_for_incident(inc)
        prompt = build_prompt(inc, candidates, size["evidence"], size["candidates"])
        print(f"[{i}/{len(todo)}] {inc['incident_id']} ({inc['computer']}, {inc['n_alerts']} alerts)...",
              flush=True)
        started = time.time()
        try:
            if provider == "claude":
                triage, usage = call_claude(client, model, prompt)
            else:
                triage, usage = call_ollama(model, prompt)
        except SystemExit:
            raise
        except Exception as exc:
            print(f"   FAILED: {exc}")
            continue
        triage = validate(normalize(triage), kb, candidates[: size["candidates"]])
        total_in += usage["input_tokens"]
        total_out += usage["output_tokens"]

        record = {"incident_id": inc["incident_id"], "model": f"{provider}:{model}", "usage": usage,
                  "seconds": round(time.time() - started, 1),
                  "candidates": [c["technique_id"] for c in candidates], **triage}
        with TRIAGE_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        report = write_report(inc, triage, f"{provider}:{model}")

        g = triage["guardrails"]
        flag = f"  ⚠ unknown IDs: {g['hallucinated_ids']}" if g["hallucinated_ids"] else ""
        print(f"   -> {triage['verdict']} | {triage['severity']} | {triage['title']}{flag}")
        print(f"      took {time.time() - started:.0f}s")
        print(f"      report: {report}")

    print(f"\nDone. Tokens used: {total_in:,} input + {total_out:,} output")
    print(f"Results: {TRIAGE_FILE}   Reports: {REPORTS_DIR}/")


if __name__ == "__main__":
    main()
