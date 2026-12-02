# Testing

Verification date: 2026-12-01.

## How to Run

```bash
# Recommended: virtual environment (system pip is externally managed,
# PEP 668 — a venv works fine)
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt   # pytest + PyYAML
.venv/bin/python -m pytest tests/ -q

# Or without pytest (stdlib only, plus PyYAML for the Sigma checks):
python3 tests/test_detections.py
```

## Sigma Validator

`tools/sigma_validate.py` validates each rule file individually: required
fields, UUID id, status, level, log source product, detection selection
and condition, and `attack.*` tag format — with a cross-check that every
technique tag (`attack.tNNNN[.SSS]`) has a matching MITRE reference URL
in the rule. Its tests live in `tests/test_sigma_validate.py` (7 tests).
Last run (2026-12-01): `15/15 Sigma rules passed`; full suite
`10 passed` (7 validator tests + 3 structural tests in
`tests/test_detections.py`).

## Honest Classification

| Check | Classification | Evidence |
|---|---|---|
| Every Sigma file parses as YAML (`yaml.safe_load`) | Implemented and tested | `test_sigma_rules_parse_and_have_required_fields` |
| Every rule has title, id, logsource, detection, level, tags | Implemented and tested | Same test |
| Rule IDs are unique UUIDs | Implemented and tested | Same test |
| Every dataset parses as JSONL, ≥ 20 events each | Implemented and tested | `test_datasets_parse_and_have_both_labels` |
| Datasets contain both true-positive and benign events | Implemented and tested | Same test |
| Simple Python match counts mirror the Sigma selections | Implemented and tested | `test_dataset_match_counts` |
| Rule fires in a live SIEM (Sigma backend conversion + execution) | **Not tested — Blocked** | No SIEM tenant was available |
| Alert fidelity / false-positive rate in production | **Not tested — Blocked** | No production data; datasets are synthetic and small (20–24 events each) |
| LogScale CQL executes correctly | **Not tested — Blocked** | No CrowdStrike tenant; queries are labelled illustrative in `logscale/` |

## What the Tests Mean

A passing run proves the rules are well-formed Sigma YAML with the required
fields, unique IDs, and ATT&CK tags, and that the synthetic datasets contain
the events the rules are written to match. It does **not** prove the rules
detect real attacks, fire correctly in any SIEM, or have an acceptable
false-positive rate. Those claims require a live tenant and real (or
realistic, large-scale) log data, neither of which was available for this
project.

## Actual Results (2026-12-01)

Command: `python3 tests/test_detections.py` — exit code 0. Output:

```text
PASS: 15 Sigma rules parse, required fields present, ids unique
PASS: auth.log.jsonl: 24 events (12 true_positive, 12 benign)
PASS: powershell.log.jsonl: 20 events (6 true_positive, 14 benign)
PASS: dns.log.jsonl: 20 events (6 true_positive, 14 benign)
PASS: process.log.jsonl: 20 events (8 true_positive, 12 benign)
PASS: cloud-signin.log.jsonl: 20 events (7 true_positive, 13 benign)
PASS: auth 4625 failures = 16
PASS: powershell suspicious/encoded = 6
PASS: dns suspicious queries = 6
PASS: process Office-spawned shells = 3
PASS: cloud MFA failures = 4, unusual-country sign-ins = 7
All structural tests PASSED (validates structure, NOT SIEM execution)
```

All 15 Sigma files also validated individually with
`yaml.safe_load`, and all 5 datasets validated with `json.loads` per line.
pytest is available through a virtual environment
(`python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt`);
system-wide `pip install` is blocked by the externally-managed Python
environment (PEP 668), which is why the plain-`python3` path is also
kept — the test file is written to work both ways.
