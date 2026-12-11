# SIEM Detection Engineering

A detection library for Windows, Sysmon, and Microsoft Entra telemetry. It pairs Sigma rules with synthetic events, analyst hunts, a coverage matrix, and example LogScale queries.

## Walkthrough

Open the [brute-force rule](sigma/brute-force.yml) and the [authentication fixture](datasets/auth.log.jsonl). Identify the fields the rule needs, compare suspicious and benign events, and write down what would need tuning before enabling the rule in your SIEM. The [coverage matrix](coverage-matrix.md) maps the broader rule set.

Run these commands from the repository root with a Python virtual environment active.

```bash
python -m pip install -r requirements-dev.txt
python tools/sigma_validate.py
```

## Validation and scope

Local checks cover rule structure and selected fixture assertions. Backend field mappings, aggregation behavior, and false-positive rates still need verification in the target SIEM.

[Testing notes](tests/TESTING.md) · [CI runs](https://github.com/mizanurhtx/SIEM-Detection-Engineering/actions) · [Sources](SOURCES.md) · [License](LICENSE)
