# SIEM Detection Engineering

[![CI](https://github.com/mizanurhtx/SIEM-Detection-Engineering/actions/workflows/ci.yml/badge.svg)](https://github.com/mizanurhtx/SIEM-Detection-Engineering/actions/workflows/ci.yml)

## 1. Title

**SIEM Detection Engineering** — a portfolio project by Mizanur Rahman demonstrating
end-to-end detection engineering: Sigma rules, threat hunts, synthetic log datasets,
and SIEM query development for Windows, Sysmon, and Microsoft Entra (Azure AD) telemetry.

## 2. Overview

This project builds a small, auditable detection capability from scratch. It contains
15 Sigma detection rules covering credential access, execution, persistence, lateral
movement, command-and-control, exfiltration, and defence evasion; six hypothesis-driven
threat hunts; five synthetic JSONL log datasets; and SIEM queries (CrowdStrike LogScale /
CQL and generic Splunk-style examples) that implement the same logic in query form.

All logs in this repository are **synthetic** — generated for this project on
2026-11-30, using TEST-NET IP addresses (`203.0.113.0/24`, RFC 5737) and example
domains (`evil-example.com`, `data-exfil-example.net`). No real user, host, or
organisational data is present. No live SIEM tenant was available for this project,
so **no rule was executed in a production SIEM**. See §15 Known Limitations and
`tests/TESTING.md` for the honest testing status.

Verification date: **2026-12-01**.

## 3. Problem Statement

Small security teams often rely on vendor-default detections and have no documented,
version-controlled detection logic of their own. That creates three problems:

1. **No coverage map** — nobody can say which MITRE ATT&CK techniques are actually
   detected, and which are blind spots.
2. **No testability** — a rule that has never been run against known-good and
   known-bad logs cannot be trusted; tuning is guesswork.
3. **No hunt capability** — without hypotheses, data requirements, and investigation
   steps, analysts re-run the same ad-hoc searches instead of hunting systematically.

This project addresses all three: every rule is mapped to ATT&CK, every rule is
parsed and structurally validated, and every hunt states its data requirements up front.

## 4. Objectives

- Write 15 production-shaped Sigma rules, one per detection category, each mapped
  to a real MITRE ATT&CK technique.
- Provide synthetic datasets containing both true-positive and benign events so
  each rule's logic can be exercised offline.
- Write six threat hunts that an analyst can run without prior knowledge of the
  environment.
- Translate the Sigma logic into SIEM queries (LogScale/CQL and generic Splunk-style),
  clearly labelled where a construct could not be verified against a live tenant.
- Document coverage, limitations, and a roadmap so the next engineer can extend
  the work without re-deriving it.

## 5. Key Features

- **15 Sigma rules** in `sigma/` — brute force, password spraying, suspicious and
  encoded PowerShell, unusual process execution, privilege escalation, scheduled
  tasks, persistence, lateral movement, suspicious DNS, data exfiltration, unusual
  cloud sign-in, MFA abuse, suspicious account creation, endpoint tampering.
- **MITRE ATT&CK mapping** — every rule carries `attack.*` tags and a reference
  URL; `mitre-coverage.md` and `coverage-matrix.md` summarise coverage.
- **6 threat hunts** in `hunts/` — hypothesis, adversary behaviour, data
  requirements, query, investigation steps, expected findings, benign
  explanations, and escalation criteria.
- **5 synthetic datasets** in `datasets/` — 20+ events each, labelled
  true-positive vs. benign, in JSONL.
- **Automated structural tests** in `tests/` — YAML parsing, required-field
  checks, and dataset match counts (validates structure, *not* SIEM execution).
- **SIEM queries** in `logscale/` — LogScale/CQL translations plus generic
  Splunk-style examples, with verification status labelled per query.

## 6. Technical Architecture

```mermaid
flowchart TD
    A[Synthetic Logs<br/>datasets/*.jsonl] --> B[Sigma Rules<br/>sigma/*.yml]
    A --> C[SIEM Queries<br/>logscale/]
    B --> D[Tests<br/>tests/test_detections.py]
    A --> D
    B --> E[Coverage<br/>mitre-coverage.md<br/>coverage-matrix.md]
    C --> F[Threat Hunts<br/>hunts/*.md]
    D --> G[Validation Report<br/>tests/TESTING.md]
```

Detection flow:

```mermaid
flowchart LR
    Log[Windows / Sysmon / Entra log] --> Parse[Parse & normalise] --> Match[Sigma selection + condition] --> Alert[Alert with severity] --> Triage[Analyst triage / hunt]
```

Full detection pipeline, from log source to feedback:

```mermaid
flowchart TD
    A[Log sources<br/>Windows Security, Sysmon, Entra sign-in logs] --> B[Normalise<br/>Synthetic JSONL in datasets/]
    B --> C[Sigma rules<br/>sigma/*.yml — selection + condition]
    C --> D{Match?}
    D -->|Yes| E[Alert<br/>level: low / medium / high]
    D -->|No| F[Benign — no alert]
    E --> G[Triage<br/>False positives listed per rule]
    G --> H[Hunt<br/>hunts/*.md for behaviour the rules miss]
    H --> I[New or tuned rule]
    I --> C
    C --> J[Coverage<br/>mitre-coverage.md, coverage-matrix.md]
    C --> K[Validate<br/>tools/sigma_validate.py + tests/]
```

The Sigma rules are the source of truth. Queries in `logscale/` are translations
of the same selections for a SIEM; hunts in `hunts/` use the same data sources
to look for behaviour the rules may have missed.

## 7. Tech Stack

| Component | Technology | Notes |
|---|---|---|
| Detection format | Sigma (YAML) | SigmaHQ specification; see `SOURCES.md` |
| Query language | CrowdStrike LogScale CQL | Translated from Sigma; not executed — no tenant available |
| Generic queries | Splunk-style SPL / pseudo-SQL | Labelled as illustrative |
| Datasets | JSON Lines (JSONL) | Synthetic, 2026-11-30 timestamps |
| Tests | Python 3 stdlib + pytest (if available) | `tests/test_detections.py`, `tests/test_sigma_validate.py`, `tools/sigma_validate.py` |
| Validation | `python3 -c "yaml.safe_load(...)"` / `json.loads` | PyYAML required for the Sigma checks |
| Documentation | Markdown + Mermaid | This README, `mitre-coverage.md`, `coverage-matrix.md` |

## 8. Repo Structure

```text
SIEM-Detection-Engineering/
├── README.md
├── LICENSE
├── SOURCES.md
├── CHANGELOG.md
├── SECURITY.md
├── CONTRIBUTING.md
├── mitre-coverage.md
├── coverage-matrix.md
├── sigma/                  # 15 Sigma rules (one per category)
│   ├── brute-force.yml
│   ├── password-spraying.yml
│   ├── suspicious-powershell.yml
│   ├── encoded-powershell.yml
│   ├── unusual-process-execution.yml
│   ├── privilege-escalation.yml
│   ├── scheduled-tasks.yml
│   ├── persistence.yml
│   ├── lateral-movement.yml
│   ├── suspicious-dns.yml
│   ├── data-exfiltration.yml
│   ├── unusual-cloud-sign-in.yml
│   ├── mfa-abuse.yml
│   ├── suspicious-account-creation.yml
│   └── endpoint-tampering.yml
├── logscale/
│   ├── logscale-queries.md
│   ├── brute-force.txt
│   ├── password-spraying.txt
│   ├── suspicious-powershell.txt
│   ├── encoded-powershell.txt
│   ├── lateral-movement.txt
│   └── suspicious-dns.txt
├── hunts/
│   ├── hunt-01-password-spraying.md
│   ├── hunt-02-encoded-powershell.md
│   ├── hunt-03-persistence-scheduled-tasks.md
│   ├── hunt-04-lateral-movement.md
│   ├── hunt-05-dns-tunnelling.md
│   └── hunt-06-mfa-fatigue.md
├── datasets/
│   ├── README.md
│   ├── auth.log.jsonl
│   ├── powershell.log.jsonl
│   ├── dns.log.jsonl
│   ├── process.log.jsonl
│   └── cloud-signin.log.jsonl
├── tools/
│   ├── sigma_validate.py
│   └── validate.py
├── docs/
│   └── images/
│       ├── coverage.png  # §6 architecture diagram, rendered from Mermaid
│       └── tests.png     # validate.py + test_detections.py + pytest output (real run)
├── .github/
│   └── workflows/
│       └── ci.yml
├── .gitignore
├── requirements-dev.txt
└── tests/
    ├── test_detections.py
    ├── test_sigma_validate.py
    └── TESTING.md
```

## 9. Installation

No installation is required to read the rules or hunts. To run the validation
tests, use a virtual environment (system `pip install` is blocked on
externally-managed Python installs — a venv works):

```bash
# Python 3.8+ required
python3 --version
cd SIEM-Detection-Engineering
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt   # pytest + PyYAML
.venv/bin/python -m pytest tests/ -q
# or without pytest:
python3 tests/test_detections.py
```

No SIEM tenant, API key, or cloud account is needed — and none is used.

## 10. Configuration

There is no runtime configuration. The only values an operator would tune
before deploying a rule to a real SIEM are documented in each rule file:

- **Thresholds** — e.g. brute force is written as a selection on Event ID 4625;
  a production deployment should add an aggregation (e.g. `count() by
  TargetUserName, IpAddress > 10 in 5 minutes`). The Sigma `detection`
  sections in this project deliberately keep the selection simple and note
  the intended aggregation in the rule description / hunt, so the logic is
  readable without a SIEM-specific aggregation syntax.
- **Allow-lists** — add known admin hosts, service accounts, and deployment
  tooling to the `filter` selections before enabling alerting, or the
  false positives listed in each rule will fire.
- **Log sources** — each rule declares a standard `logsource` (e.g.
  `product: windows, service: security`). Map these to your SIEM's index /
  sourcetype before import (Sigma backends such as `sigmac` / `pySigma`
  do this conversion; that conversion was not run here — see §15).

## 11. Usage Examples

### Read a rule

```bash
cat sigma/brute-force.yml
```

### Validate all Sigma rules parse as YAML

```bash
python3 -c "
import yaml, glob
for f in sorted(glob.glob('sigma/*.yml')):
    yaml.safe_load(open(f))
    print('OK', f)
"
```

### Count true-positive vs. benign events in a dataset

```bash
python3 -c "
import json
for line in open('datasets/auth.log.jsonl'):
    e = json.loads(line)
    print(e['timestamp'], e.get('label'), e.get('event_id'), e.get('user'))
" | head -25
```

### Run a hunt query (generic Splunk-style)

```text
index=windows EventCode=4625
| stats count by TargetUserName, IpAddress
| where count > 10
| sort -count
```

See `hunts/` for the full query, investigation steps, and escalation criteria
for each hunt, and `logscale/logscale-queries.md` for the LogScale translations.

## 12. Screenshots / Diagrams

There are no screenshots of a live SIEM — no live SIEM tenant was available
to screenshot. The images below are renders of things that do exist in this
repo: the §6 architecture diagram (Mermaid, rendered to PNG) and real
validation output captured 2026-12-01. A future version deployed to a real
tenant should add screenshots of a triggered alert and of the coverage
dashboard (see §16 Future Roadmap).

### Technical architecture (§6)

![Technical architecture — synthetic logs to Sigma rules, queries, hunts and tests](docs/images/coverage.png)

*Rendered verbatim from the Mermaid diagram in §6.*

### Validation output (real run)

![validate.py, test_detections.py and pytest output](docs/images/tests.png)

*`python tools/validate.py` (15/15 Sigma rules, 5/5 datasets),
`python tests/test_detections.py` (all structural tests passed) and
`python -m pytest tests/test_sigma_validate.py -q` (7 passed), run
2026-12-01. This validates structure only — no SIEM execution.*

## 13. Testing Instructions

See `tests/TESTING.md` for the full testing statement. Summary:

```bash
.venv/bin/python -m pytest tests/ -q
# or
python3 tests/test_detections.py
```

**Sigma validator.** `tools/sigma_validate.py` checks each rule's required
fields, UUID, level, log source, detection selection/condition, and that
every `attack.*` tag is well-formed with a matching MITRE reference URL.
Run it directly, or through the pytest suite (`tests/test_sigma_validate.py`):

```bash
.venv/bin/python tools/sigma_validate.py
```

Last run (2026-12-01): `15/15 Sigma rules passed`, pytest `10 passed`
(7 validator tests + the 3 pre-existing structural tests).

**Continuous Integration.** Every push and pull request runs
`.github/workflows/ci.yml`: it installs PyYAML and runs
`tools/validate.py` (all 15 Sigma rules parse as YAML with the required
fields and unique UUIDs; all 5 datasets parse as JSONL with at least 20
events and both true-positive and benign labels) followed by
`tests/test_detections.py`. Run the validator locally with:

```bash
python tools/validate.py
```

What the tests check (and what they do **not** check):

| Check | Status |
|---|---|
| Every Sigma file parses as YAML | Implemented and tested |
| Every rule has title, id, logsource, detection, level, tags | Implemented and tested |
| Rule IDs are unique UUIDs | Implemented and tested |
| Datasets parse as JSONL, ≥ 20 events each | Implemented and tested |
| Datasets contain both true-positive and benign events | Implemented and tested |
| Simple Python match counts per dataset | Implemented and tested |
| Rule fires in a live SIEM (Sigma backend conversion + execution) | **Not tested — no SIEM tenant** |
| Alert fidelity / false-positive rate in production | **Not tested — no production data** |

## Detection Validation

Three rules are demonstrated end-to-end against the synthetic datasets,
with real commands and real output, in
[`docs/demonstrations/detection-validation.md`](docs/demonstrations/detection-validation.md)
(runner: `tools/demo_detection.py`; negative events:
`docs/demonstrations/negative-events.jsonl`):

- **Encoded PowerShell Command** (`sigma/encoded-powershell.yml`,
  T1059.001) — 3 of 20 PowerShell events match; a near-miss event that
  matches the flag-based rule instead correctly does not match this one.
- **Suspicious DNS - Query to Known-Bad Domain**
  (`sigma/suspicious-dns.yml`, T1071.004) — 6 of 20 DNS events match;
  no benign event matches.
- **Unusual Cloud Sign-In - Success from High-Risk Country**
  (`sigma/unusual-cloud-sign-in.yml`, T1078) — 3 of 20 sign-ins match;
  a failed sign-in from RU correctly does not match (the rule requires a
  success).
- **Negative tests: 9 of 9 benign events correctly produced no alert.**
- The three rules also convert cleanly with the Sigma CLI
  (pySigma 2.2.0, Splunk backend 3.0.1) to Splunk SPL.

This is **static validation, not SIEM execution**: the demo runner
re-implements each rule's selection logic in Python against synthetic
events. No rule was executed in CrowdStrike Falcon LogScale, Splunk,
Sentinel, or any other SIEM — the LogScale CQL in `logscale/` is
illustrative and was never run against a real tenant.

One genuine defect is documented in the demonstration file and left
unfixed with the reason stated: `sigma/brute-force.yml` and
`sigma/password-spraying.yml` use a bare `EventID: 4625` condition that
fires on every single failed logon, although both rules' own descriptions
require an aggregation (>10 failures for one account, >10 distinct
accounts from one source, each in 5 minutes). The dataset was measured
against those thresholds (heaviest pattern: 4 distinct accounts and 8
failures for one account in 5 minutes) and cannot validate a corrected
condition yet, so the fix — count aggregation plus a synthetic burst
dataset — is recorded as follow-up work, not claimed as done.

## 14. Security Considerations

- **Synthetic data only.** All IPs are TEST-NET (`203.0.113.0/24`, RFC 5737)
  and all malicious domains are `example.com` / `example.net` placeholders.
  No real credentials, hostnames, usernames of real people, or organisational
  data appear anywhere.
- **No secrets.** No API keys, tokens, passwords, or certificates are in this
  repo. See `SECURITY.md` for reporting guidance.
- **Rules are dual-use in principle.** Sigma rules describe attacker behaviour;
  they are published here as *detections*, for defenders, in the same spirit
  as the public SigmaHQ repository. They contain no exploit code.
- **Do not deploy unreviewed.** Before enabling any rule in production,
  review its false positives, add allow-lists for your admin tooling, and
  run it in log-only / shadow mode first.
- **MFA / sign-in rules use Entra result codes** (`500121` for MFA failure)
  as documented in Microsoft's public sign-in error-code reference; verify
  the codes against your tenant before alerting.

## 15. Known Limitations

1. **No live SIEM tenant was tested.** Detections are Sigma rules plus
   synthetic datasets. No rule was converted with a Sigma backend and executed
   in Splunk, LogScale, Sentinel, or any other SIEM.
2. **LogScale CQL was not executed.** Queries in `logscale/` are translations
   based on public CrowdStrike LogScale documentation knowledge. Constructs
   that could not be verified are labelled
   *"Generic SIEM / illustrative — verify against your LogScale tenant"*.
   See the limitation note at the top of `logscale/logscale-queries.md`.
3. **Thresholds are not encoded as aggregations.** Several rules (brute force,
   password spraying, MFA abuse) are inherently count-based; the Sigma files
   express the selection and state the intended threshold in prose, rather
   than embedding a SIEM-specific aggregation that would only be valid for
   one backend.
4. **Synthetic datasets are small and stylised.** 20–24 events per file cannot
   measure false-positive rates or detection precision. They validate structure
   and logic, not production fidelity.
5. **Coverage is partial.** 15 rules cover 14 distinct ATT&CK techniques (12 base techniques) across 9 tactics.
   Many techniques (e.g. credential dumping, Kerberoasting, cloud persistence)
   are not covered — see `mitre-coverage.md` for the gaps.
6. **Status is `test` on every rule.** No rule has been through a production
   tuning cycle, so none is promoted to `stable`.

## 16. Future Roadmap

- [ ] Convert rules with `pySigma` backends (Splunk, LogScale, Sentinel) and
      record the generated queries.
- [ ] Execute rules against a real tenant / test SIEM and promote tuned rules
      from `test` to `stable`, with measured false-positive rates.
- [ ] Expand coverage: credential dumping (T1003), Kerberoasting (T1558.003),
      cloud persistence, and container / Kubernetes detections.
- [ ] Add aggregation (`count` / timeframe) conditions to the count-based rules.
- [x] Add a CI workflow that validates YAML + JSONL on every commit —
      done 2026-12-01 (`.github/workflows/ci.yml` runs `tools/validate.py`
      and `tests/test_detections.py`).
- [ ] Add screenshots of triggered alerts once a tenant is available.
- [ ] Grow synthetic datasets to 500+ events with realistic benign noise.

## 17. References

Full source list with URLs, access dates, and what each source supports is in
`SOURCES.md`. Key sources: SigmaHQ Sigma specification, MITRE ATT&CK,
NIST SP 800-61 Rev. 2 and SP 800-53 Rev. 5, CISA guidance, and CrowdStrike
LogScale public documentation.

## 18. License

MIT License — see `LICENSE`. Copyright 2026 Mizanur Rahman.

## Run it — Sigma validator

`tools/sigma_validate.py` validates the rules in `sigma/` — required
fields, UUID ids, log source, detection selection/condition, and ATT&CK
tag format with a matching MITRE reference URL for each technique tag.
It needs PyYAML (`pip install pyyaml` in the venv).

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tools/sigma_validate.py
```

Real output from this repository (2026-12-01):

```text
OK   brute-force.yml
OK   data-exfiltration.yml
OK   encoded-powershell.yml
OK   endpoint-tampering.yml
OK   lateral-movement.yml
OK   mfa-abuse.yml
OK   password-spraying.yml
OK   persistence.yml
OK   privilege-escalation.yml
OK   scheduled-tasks.yml
OK   suspicious-account-creation.yml
OK   suspicious-dns.yml
OK   suspicious-powershell.yml
OK   unusual-cloud-sign-in.yml
OK   unusual-process-execution.yml
15/15 Sigma rules passed
```

Exit code 0 when all pass, 1 when any rule fails. Check a single rule:

```bash
.venv/bin/python tools/sigma_validate.py sigma/brute-force.yml
```

To run the validator's own tests:

```bash
.venv/bin/python -m pytest tests/test_sigma_validate.py -q
# 7 passed
```
