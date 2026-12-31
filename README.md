# SIEM Detection Engineering

A detection library for Windows, Sysmon, and Microsoft Entra telemetry. It pairs Sigma rules with synthetic events, analyst hunts, a coverage matrix, and example LogScale queries.

## Replay the five-minute rule

Install `requirements-dev.txt` in a Python 3.12 virtual environment and run both controls from the repository root.

```bash
python tools/replay_auth.py --expect 0
python tools/replay_auth.py datasets/controls/threshold.jsonl --expect 1
```

The first dataset peaks at five failures for one account and source. A row label describes a single event. The second dataset crosses the 11-event threshold exactly five minutes after the first failure. Change the last timestamp to `10:05:01Z` in a copy and expect zero alerts.

The replayer checks the specific Windows 4625 Sigma selection, sorts by event time and records the first crossing per user and source. Map your redacted export to `timestamp`, integer `event_id`, `user` and `source_ip`. Deduplicate upstream. Exit 1 indicates a count mismatch and 2 indicates invalid input. This exercise does not compile other Sigma rules or connect to a SIEM.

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
