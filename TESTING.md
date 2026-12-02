# Testing — SIEM Detection Engineering

Verification date: 2026-12-01.

Full test documentation lives in [`tests/TESTING.md`](tests/TESTING.md).
Run the suite with:

```bash
python3 tests/test_detections.py
# or, with pytest installed:
python3 -m pytest tests/test_detections.py -v
```

## Actual results (2026-12-01)

Command `python3 tests/test_detections.py` — exit code 0, all PASS:

- 15 Sigma rules parse as YAML, required fields present, IDs unique
- Datasets parse as JSONL: auth 24, powershell 20, dns 20, process 20, cloud-signin 20 events, each with true-positive and benign labels
- Match counts: auth 4625 failures 16, PowerShell suspicious/encoded 6, DNS suspicious 6, Office-spawned shells 3, cloud MFA failures 4, unusual-country sign-ins 7

## Sigma validator — `tools/sigma_validate.py` (2026-12-01)

Stricter per-rule checks on top of the structural tests: required fields,
UUID ids, level, log source product, detection selection/condition, and
`attack.*` tag format with a matching MITRE reference URL for each
technique tag. Tests in `tests/test_sigma_validate.py`.

```bash
.venv/bin/python tools/sigma_validate.py
# 15/15 Sigma rules passed (exit code 0)
.venv/bin/python -m pytest tests/ -q
# 10 passed (7 validator tests + 3 pre-existing structural tests)
```

## Honest classification

| Check | Classification |
|---|---|
| Sigma YAML structure, fields, unique IDs | Implemented and tested |
| Dataset structure and match counts | Implemented and tested |
| Rule fires in a live SIEM | **Not tested — Blocked** (no SIEM tenant) |
| False-positive rate in production | **Not tested — Blocked** (synthetic data only) |
| LogScale CQL executes correctly | **Not tested — Blocked** (no CrowdStrike tenant; queries labelled illustrative in `logscale/`) |

A passing run proves the rules are well-formed Sigma with the required fields
and that the synthetic datasets contain the events the rules match. It does
not prove the rules detect real attacks or fire correctly in any SIEM.
