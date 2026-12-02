#!/usr/bin/env python3
"""Validate the SIEM detection content: Sigma rules parse, datasets parse.

What this checks:
  - Every file in sigma/ parses as YAML and has the required fields
    (title, id, logsource, detection, level, tags), with unique UUID ids.
  - Every file in datasets/ parses as JSON Lines, has at least 20 events,
    and contains both true_positive and benign events.

What this does NOT check:
  - SIEM execution. No rule was converted with a Sigma backend or run in
    Splunk, LogScale, Sentinel, or any other SIEM — no tenant was
    available. See tests/TESTING.md for the honest testing classification.

Usage:
    python tools/validate.py
Exit code 0 when everything validates, 1 otherwise.
Requires PyYAML: pip install pyyaml
"""

import json
import os
import re
import sys

try:
    import yaml
except ImportError:
    print("FAIL: PyYAML is not installed (pip install pyyaml)")
    sys.exit(1)

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGMA_DIR = os.path.join(BASE, "sigma")
DATASET_DIR = os.path.join(BASE, "datasets")

REQUIRED_FIELDS = ["title", "id", "logsource", "detection", "level", "tags"]
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)


def check_sigma():
    files = sorted(f for f in os.listdir(SIGMA_DIR) if f.endswith(".yml"))
    if len(files) != 15:
        print(f"FAIL: expected 15 Sigma rules in sigma/, found {len(files)}")
        return 1
    seen_ids = set()
    for name in files:
        path = os.path.join(SIGMA_DIR, name)
        try:
            with open(path, encoding="utf-8") as f:
                rule = yaml.safe_load(f)
        except yaml.YAMLError as e:
            print(f"FAIL {name}: YAML parse error: {e}")
            return 1
        if not isinstance(rule, dict):
            print(f"FAIL {name}: top level is not a mapping")
            return 1
        for field in REQUIRED_FIELDS:
            if field not in rule:
                print(f"FAIL {name}: missing required field '{field}'")
                return 1
        rule_id = str(rule["id"])
        if not UUID_RE.match(rule_id):
            print(f"FAIL {name}: id '{rule_id}' is not a UUID")
            return 1
        if rule_id in seen_ids:
            print(f"FAIL {name}: duplicate rule id {rule_id}")
            return 1
        seen_ids.add(rule_id)
        print(f"OK   {name} ({rule['title']})")
    print(f"PASS: 15 Sigma rules parse, required fields present, ids unique")
    return 0


def check_datasets():
    files = sorted(f for f in os.listdir(DATASET_DIR) if f.endswith(".jsonl"))
    if len(files) != 5:
        print(f"FAIL: expected 5 datasets in datasets/, found {len(files)}")
        return 1
    for name in files:
        path = os.path.join(DATASET_DIR, name)
        events = []
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        events.append(json.loads(line))
        except json.JSONDecodeError as e:
            print(f"FAIL {name}: JSON parse error: {e}")
            return 1
        if len(events) < 20:
            print(f"FAIL {name}: {len(events)} events, expected at least 20")
            return 1
        labels = {e.get("label") for e in events}
        if "true_positive" not in labels or "benign" not in labels:
            print(f"FAIL {name}: needs both true_positive and benign events")
            return 1
        tp = sum(1 for e in events if e.get("label") == "true_positive")
        print(f"OK   {name}: {len(events)} events ({tp} true_positive, "
              f"{len(events) - tp} benign)")
    print("PASS: 5 datasets parse as JSONL with both labels present")
    return 0


def main():
    if check_sigma():
        return 1
    if check_datasets():
        return 1
    print("\nAll detection content validated (structure only — no SIEM execution).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
