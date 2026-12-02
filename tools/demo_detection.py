#!/usr/bin/env python3
"""Reproducible detection demonstration for the SIEM Detection Engineering project.

What this does:
  - Loads three Sigma rules from sigma/ (encoded PowerShell, suspicious DNS,
    unusual cloud sign-in) and prints the rule as stored on disk.
  - Applies each rule's selection logic, re-implemented in Python, to the
    synthetic datasets in datasets/ and to the hand-written benign events in
    docs/demonstrations/negative-events.jsonl.
  - Prints, for each demonstration: the input event, the rule, the matching
    conditions, the expected alert, and the actual result.
  - Evaluates the aggregation thresholds that the brute-force and
    password-spraying rules describe in their own text (more than 10 failures
    for one account, more than 10 distinct accounts from one source IP, each
    in 5 minutes) against datasets/auth.log.jsonl and reports whether the
    dataset actually reaches them.

What this does NOT do:
  - It is NOT a Sigma backend conversion and NOT SIEM execution. The
    matching logic below is a Python re-implementation of the rules'
    selections, using the explicit field map in FIELD_MAP. A real deployment
    would convert the rules with a Sigma backend (see the `sigma convert`
    output quoted in docs/demonstrations/detection-validation.md) and run
    them in a SIEM; no tenant was available, so no rule was executed in
    CrowdStrike Falcon LogScale, Splunk, Sentinel, or any other SIEM.

Field map (Sigma field name -> synthetic dataset field name):
  Sigma uses PascalCase field names; the synthetic datasets use snake_case.
  A deployment pipeline maps these to the SIEM's real field names.

Usage:
    python tools/demo_detection.py
Exit code 0 when every positive demonstration matches and every negative
event does not match; exit code 1 otherwise.
Requires PyYAML: pip install pyyaml
"""

import json
import os
import sys
from datetime import datetime, timedelta

try:
    import yaml
except ImportError:
    print("FAIL: PyYAML is not installed (pip install pyyaml)")
    sys.exit(1)

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGMA_DIR = os.path.join(BASE, "sigma")
DATASET_DIR = os.path.join(BASE, "datasets")
NEGATIVES = os.path.join(BASE, "docs", "demonstrations", "negative-events.jsonl")

FIELD_MAP = {
    "EventID": "event_id",
    "ScriptBlockText": "script_block_text",
    "QueryName": "query_name",
    "resultType": "result_type",
    "locationDetails.countryOrRegion": "country",
}

DEMOS = [
    {
        "rule_file": "encoded-powershell.yml",
        "dataset": "powershell.log.jsonl",
        "positive_ts": "2026-11-30T08:11:00Z",
        "near_miss_ts": "2026-11-30T08:10:00Z",
    },
    {
        "rule_file": "suspicious-dns.yml",
        "dataset": "dns.log.jsonl",
        "positive_ts": "2026-11-30T08:00:00Z",
        "near_miss_ts": None,
    },
    {
        "rule_file": "unusual-cloud-sign-in.yml",
        "dataset": "cloud-signin.log.jsonl",
        "positive_ts": "2026-11-30T08:05:00Z",
        "near_miss_ts": None,
    },
]


def load_rule(name):
    with open(os.path.join(SIGMA_DIR, name), encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def match_encoded_powershell(event):
    """sigma/encoded-powershell.yml selection, re-implemented in Python.

    Sigma `contains` is case-insensitive in most backends, so the check
    below lowercases both sides.
    """
    if event.get("event_id") != 4104:
        return False
    text = str(event.get("script_block_text", "")).lower()
    return any(t.lower() in text for t in
               ("-EncodedCommand", "-enc ", "FromBase64String"))


def match_suspicious_dns(event):
    """sigma/suspicious-dns.yml selection, re-implemented in Python."""
    if event.get("event_id") != 22:
        return False
    query = str(event.get("query_name", "")).lower()
    return any(d.lower() in query for d in
               ("evil-example.com", "data-exfil-example.net"))


def match_unusual_cloud_signin(event):
    """sigma/unusual-cloud-sign-in.yml selection, re-implemented in Python."""
    if event.get("result_type") != 0:
        return False
    return str(event.get("country", "")) in ("RU", "KP", "IR")


MATCHERS = {
    "encoded-powershell.yml": match_encoded_powershell,
    "suspicious-dns.yml": match_suspicious_dns,
    "unusual-cloud-sign-in.yml": match_unusual_cloud_signin,
}


def show_event(event):
    return json.dumps(event, sort_keys=True)


def run_demo(demo):
    rule = load_rule(demo["rule_file"])
    matcher = MATCHERS[demo["rule_file"]]
    events = load_jsonl(os.path.join(DATASET_DIR, demo["dataset"]))
    print("=" * 78)
    print(f"RULE: {rule['title']}  ({demo['rule_file']})")
    print(f"  id: {rule['id']}  level: {rule['level']}")
    print(f"  tags: {', '.join(rule['tags'])}")
    print(f"  condition: {rule['detection']['condition']}  "
          f"selection: {rule['detection']['selection']}")
    print(f"  dataset: datasets/{demo['dataset']} ({len(events)} events)")

    positive = next(e for e in events if e["timestamp"] == demo["positive_ts"])
    print(f"\n  INPUT EVENT (label: {positive['label']}):")
    print(f"    {show_event(positive)}")
    result = matcher(positive)
    print(f"  EXPECTED: alert (rule matches)")
    print(f"  ACTUAL:   {'MATCH — alert fires' if result else 'NO MATCH — FAILED'}")

    if demo["near_miss_ts"]:
        near = next(e for e in events if e["timestamp"] == demo["near_miss_ts"])
        print(f"\n  NEAR-MISS EVENT (label: {near['label']}):")
        print(f"    {show_event(near)}")
        near_result = matcher(near)
        print("  EXPECTED: no match for THIS rule "
              "(it matches 'Suspicious PowerShell Execution' instead)")
        print(f"  ACTUAL:   {'MATCH — FAILED' if near_result else 'NO MATCH — correct'}")
        result = result and not near_result

    total = sum(1 for e in events if matcher(e))
    print(f"\n  DATASET TOTAL: {total} of {len(events)} events match this rule")
    return result


def run_negatives():
    print("=" * 78)
    print("NEGATIVE TESTS — benign events that must NOT match any demo rule")
    print(f"  source: docs/demonstrations/negative-events.jsonl")
    negatives = load_jsonl(NEGATIVES)
    failures = 0
    for event in negatives:
        hits = [name for name, fn in MATCHERS.items() if fn(event)]
        ok = not hits
        if not ok:
            failures += 1
        print(f"  [{event['timestamp']}] {event['expected']}")
        print(f"      event: {show_event(event)}")
        print(f"      actual: {'NO MATCH — correct' if ok else 'MATCHED ' + str(hits) + ' — FAILED'}")
    print(f"\n  NEGATIVE TOTAL: {len(negatives) - failures} of {len(negatives)} "
          f"correctly produced no alert")
    return failures == 0


def run_aggregation_check():
    print("=" * 78)
    print("AGGREGATION CHECK — brute-force / password-spraying thresholds")
    print("  The two 4625 rules describe aggregation thresholds in their own")
    print("  text but their Sigma conditions are a bare 'EventID: 4625'.")
    print("  This measures what the dataset actually contains:")
    auth = load_jsonl(os.path.join(DATASET_DIR, "auth.log.jsonl"))
    failed = [e for e in auth if e.get("event_id") == 4625]
    print(f"  4625 failures in dataset: {len(failed)}")
    for ip in sorted({e["source_ip"] for e in failed}):
        evs = sorted((e for e in failed if e["source_ip"] == ip),
                     key=lambda e: e["timestamp"])
        best = 0
        for e in evs:
            t = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            window = {x["user"] for x in evs
                      if t <= datetime.fromisoformat(
                          x["timestamp"].replace("Z", "+00:00"))
                      < t + timedelta(minutes=5)}
            best = max(best, len(window))
        print(f"  {ip}: max distinct users in any 5-min window = {best} "
              f"(spraying threshold in rule text: >10) -> "
              f"{'THRESHOLD MET' if best > 10 else 'threshold NOT met'}")
        per_user = max(
            sum(1 for x in evs if x["user"] == u)
            for u in {x["user"] for x in evs})
        print(f"  {ip}: max failures for one account = {per_user} "
              f"(brute-force threshold in rule text: >10) -> "
              f"{'THRESHOLD MET' if per_user > 10 else 'threshold NOT met'}")
    print("  Single-event condition as written matches all "
          f"{len(failed)} failures (over-alerts); the documented thresholds "
          "match none of this dataset (see detection-validation.md).")
    return True


def main():
    print("SIEM detection demonstration — static validation only, "
          "no SIEM execution")
    print("Environment: local Python, validator + pytest, synthetic data")
    ok = True
    for demo in DEMOS:
        if not run_demo(demo):
            ok = False
    if not run_negatives():
        ok = False
    run_aggregation_check()
    print("=" * 78)
    if ok:
        print("DEMO RESULT: PASS — all positives matched, all negatives did not")
        return 0
    print("DEMO RESULT: FAIL — see failures above")
    return 1


if __name__ == "__main__":
    sys.exit(main())
