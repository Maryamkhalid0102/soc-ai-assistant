# AI SOC Triage Assistant

An LLM-powered assistant that helps SOC analysts triage Windows attack telemetry:
it runs Sigma detections over Windows/Sysmon event logs, groups hits into incidents,
maps them to **MITRE ATT&CK**, and drafts an incident report with an **LLM** (local open-source model or Claude),
then measures how accurate the AI's analysis is against labeled attack data.

> Steps 1-4 are complete and run end to end. See the roadmap for what's next, and [`reports/`](reports/) for example AI triage reports.

## Architecture

```
 Windows / Sysmon attack logs (.evtx)
              │
              ▼
 [1] Parse & normalize ──► events.parquet
              │
              ▼
 [2] Sigma detection (Chainsaw) ──► alerts
              │
              ▼
 [3] Group alerts into incidents
              │
              ▼
 [4] AI triage (local LLM via Ollama, or Claude + RAG over MITRE ATT&CK)
     summary · severity · ATT&CK mapping · next steps · report
              │
              ▼
 [5] Streamlit dashboard  +  accuracy evaluation
```

## Dataset

[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) by Samir Bousseaden:
278 Windows event log files recorded during real attack techniques
(credential dumping, lateral movement, persistence, UAC bypass…), organized by ATT&CK tactic.
About 37,000 events and 50 MB in total, so no lab VMs are needed.

## Setup

```bash
git clone https://github.com/Maryamkhalid0102/soc-ai-assistant.git
cd soc-ai-assistant
python -m venv .venv
.venv\Scripts\activate          # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt

git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git data/raw/EVTX-ATTACK-SAMPLES
```

## Usage

```bash
python src/parse_logs.py     # parse all .evtx files -> data/processed/events.parquet
python src/explore.py        # first look at the data, SOC-analyst style
python src/run_detection.py  # run Sigma rules with Chainsaw -> data/processed/alerts.parquet
python src/build_incidents.py # correlate alerts into incidents -> data/processed/incidents.parquet
python src/mitre_kb.py        # build the MITRE ATT&CK knowledge base (one time)
python src/triage.py --limit 1   # AI triage -> reports/INC-xxxx.md
```

**Model providers:** the triage runs on a **free local open-source model via [Ollama](https://ollama.com)**
by default (`ollama pull qwen2.5:3b`), or on the **Claude API** (`--provider claude`, needs
`ANTHROPIC_API_KEY` in `.env`). Both return the same structured JSON, so the evaluation step can compare them.
Local models keep log data on the machine, which matters for SOCs with strict data-handling rules.

**Chainsaw setup (Step 2):** download the latest release zip that includes rules from
[WithSecureLabs/chainsaw releases](https://github.com/WithSecureLabs/chainsaw/releases)
and extract it to `tools/chainsaw/`. The script finds the executable, the Sigma rules and the
mapping file automatically.

## Roadmap

- [x] **Step 1:** Parse and normalize EVTX attack logs, label by tactic, explore
- [x] **Step 2:** Run Sigma rules with Chainsaw, build an alerts table, measure detection coverage
- [x] **Step 3:** Correlate alerts into incidents (host + time window), risk-score and rank them
- [x] **Step 4:** RAG over MITRE ATT&CK (TF-IDF) + LLM triage (local Ollama model or Claude) with structured output, hallucination guardrails, incident reports
- [ ] **Step 5:** Streamlit dashboard
- [ ] **Step 6:** Evaluation: ATT&CK mapping accuracy, hallucination checks
- [ ] **Step 7:** Demo video and write-up

## Findings so far

- **Detection coverage:** 3,247 Sigma rules + Chainsaw built-in rules fired 1,208 alerts (338 distinct rules)
  and detected **72.6%** of attack samples. Coverage ranges from 88% (Privilege Escalation) to 36% (Discovery):
  discovery commands look like normal admin activity.
- **AI triage (local `qwen2.5:3b` on a laptop CPU, ~3-6 min per incident):** on the largest incident
  (140 alerts, 62 rules: sticky-key backdoor, SAM hive dumping, shadow-copy deletion, BITS downloads),
  the model extracted accurate IOCs (IFEO `magnify.exe` Debugger key, Winlogon Userinit, startup shortcut).
- **Retrieval bug found and fixed:** the first version passed candidate techniques in ID order and cut the
  list at 12, so the correct ones (T1546.008, T1547.001, T1490) never reached the model. Ranking candidates by
  rule severity x hits raised correct ATT&CK mappings on that incident from 1 of 3 to about 8 of 11.
- **Limitation:** the small model still underrates severity (it called that incident *medium*, echoing rule
  severities). A deterministic severity floor and a larger-model comparison are next.
- **Severity is noisy:** some rules rate routine events (e.g. a successful authentication) as *critical*,
  and built-in rules carry no ATT&CK tags. Both are gaps the AI triage step addresses.

- One raw ETW trace (PetitPotam RPC) holds ~78% of all events. Volume does not equal importance,
  so per-file grouping matters for triage.
- Sysmon event 10 (process access) on `lsass.exe` immediately surfaces credential-dumping tools:
  `procdump.exe`, `Outflank-Dumpert.exe`, `PPLdump.exe`, and PowerShell running Mimikatz.
