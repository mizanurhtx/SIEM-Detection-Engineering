#!/usr/bin/env python3
"""Structural validation for the SIEM Detection Engineering project.

What this validates:
  - Every Sigma rule in sigma/ parses as YAML and has the required fields
    (title, id, logsource, detection, level, tags), with unique UUID ids.
  - Every dataset in datasets/ parses as JSONL, has >= 20 events, and
    contains both true_positive and benign events.
  - Simple Python match counts per dataset, using the same field logic
    as the corresponding Sigma rules.

What this does NOT validate:
  - SIEM execution. No rule was converted with a Sigma backend or run in
    Splunk, LogScale, Sentinel, or any other SIEM — no tenant was available.
    See tests/TESTING.md for the honest testing classification.
"""
import json
import os
import re
import sys
import uuid

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGMA_DIR = os.path.join(BASE, "sigma")
DATASET_DIR = os.path.join(BASE, "datasets")

REQUIRED_FIELDS = ["title", "id", "logsource", "detection", "level", "tags"]
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def load_sigma_files():
    files = sorted(f for f in os.listdir(SIGMA_DIR) if f.endswith(".yml"))
    assert len(files) >= 15, f"expected >=15 Sigma rules, found {len(files)}"
    return files


def test_sigma_rules_parse_and_have_required_fields():
    if not HAVE_YAML:
        print("SKIP: PyYAML not installed — install pyyaml for full validation")
        return
    files = load_sigma_files()
    seen_ids = set()
    for fname in files:
        path = os.path.join(SIGMA_DIR, fname)
        with open(path) as f:
            rule = yaml.safe_load(f)
        assert isinstance(rule, dict), f"{fname}: top level is not a mapping"
        for field in REQUIRED_FIELDS:
            assert field in rule, f"{fname}: missing required field '{field}'"
        assert UUID_RE.match(str(rule["id"])), f"{fname}: id is not a UUID: {rule['id']}"
        assert str(rule["id"]) not in seen_ids, f"{fname}: duplicate id {rule['id']}"
        seen_ids.add(str(rule["id"]))
        assert "product" in rule["logsource"], f"{fname}: logsource missing 'product'"
        assert "selection" in rule["detection"], f"{fname}: detection missing 'selection'"
        assert "condition" in rule["detection"], f"{fname}: detection missing 'condition'"
        assert rule["level"] in ("low", "medium", "high", "critical"), f"{fname}: bad level {rule['level']}"
        assert any(str(t).startswith("attack.") for t in rule["tags"]), f"{fname}: no attack.* tag"
        assert rule.get("status") == "test", f"{fname}: status should be 'test'"
        assert rule.get("author") == "Mizanur Rahman", f"{fname}: author mismatch"
        assert str(rule.get("date")) == "2026-12-01", f"{fname}: date mismatch"
    print(f"PASS: {len(files)} Sigma rules parse, required fields present, ids unique")


def load_dataset(name):
    path = os.path.join(DATASET_DIR, name)
    events = []
    with open(path) as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))
    return events


def test_datasets_parse_and_have_both_labels():
    expected = ["auth.log.jsonl", "powershell.log.jsonl", "dns.log.jsonl",
                "process.log.jsonl", "cloud-signin.log.jsonl"]
    for name in expected:
        events = load_dataset(name)
        assert len(events) >= 20, f"{name}: only {len(events)} events, need >=20"
        labels = {e.get("label") for e in events}
        assert "true_positive" in labels, f"{name}: no true_positive events"
        assert "benign" in labels, f"{name}: no benign events"
        tp = sum(1 for e in events if e.get("label") == "true_positive")
        print(f"PASS: {name}: {len(events)} events ({tp} true_positive, {len(events)-tp} benign)")


def test_dataset_match_counts():
    """Simple Python logic mirroring the Sigma selections, counted per dataset."""
    auth = load_dataset("auth.log.jsonl")
    failed = [e for e in auth if e.get("event_id") == 4625]
    assert len(failed) >= 12, f"auth: expected >=12 failed logons, got {len(failed)}"
    print(f"PASS: auth 4625 failures = {len(failed)}")

    ps = load_dataset("powershell.log.jsonl")
    suspicious = [e for e in ps if any(k in str(e.get("script_block_text", "")) for k in
                                       ("ExecutionPolicy Bypass", "EncodedCommand", "-enc", "FromBase64String"))]
    assert len(suspicious) >= 6, f"powershell: expected >=6 suspicious, got {len(suspicious)}"
    print(f"PASS: powershell suspicious/encoded = {len(suspicious)}")

    dns = load_dataset("dns.log.jsonl")
    # Stricter than the Sigma rule's `QueryName|contains`: a query matches
    # only if it is exactly a watchlisted domain or a subdomain of it.
    # Under `contains`, `not-evil-example.com.evil.com` would match; here it
    # must not. (CodeQL flagged the bare substring check as
    # py/incomplete-url-substring-sanitization; this form also keeps the
    # count identical on this dataset: 6/20.)
    bad_domains = ("evil-example.com", "data-exfil-example.net")
    def _is_bad_domain(query):
        q = str(query).lower()
        return any(q == d or q.endswith("." + d) for d in bad_domains)
    bad_dns = [e for e in dns if _is_bad_domain(e.get("query_name", ""))]
    assert len(bad_dns) >= 6, f"dns: expected >=6 suspicious queries, got {len(bad_dns)}"
    print(f"PASS: dns suspicious queries = {len(bad_dns)}")

    proc = load_dataset("process.log.jsonl")
    office_shell = [e for e in proc if e.get("event_id") == 1 and
                    ("WINWORD.EXE" in str(e.get("parent_image", "")) or "EXCEL.EXE" in str(e.get("parent_image", "")) or
                     "POWERPNT.EXE" in str(e.get("parent_image", "")))]
    assert len(office_shell) >= 3, f"process: expected >=3 Office-spawned shells, got {len(office_shell)}"
    print(f"PASS: process Office-spawned shells = {len(office_shell)}")

    cloud = load_dataset("cloud-signin.log.jsonl")
    mfa_fail = [e for e in cloud if e.get("result_type") == 500121]
    assert len(mfa_fail) >= 4, f"cloud: expected >=4 MFA failures, got {len(mfa_fail)}"
    unusual = [e for e in cloud if e.get("country") in ("RU", "KP")]
    assert len(unusual) >= 3, f"cloud: expected >=3 unusual-country sign-ins, got {len(unusual)}"
    print(f"PASS: cloud MFA failures = {len(mfa_fail)}, unusual-country sign-ins = {len(unusual)}")


def main():
    tests = [test_sigma_rules_parse_and_have_required_fields,
             test_datasets_parse_and_have_both_labels,
             test_dataset_match_counts]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failed += 1
            print(f"FAIL: {t.__name__}: {e}")
    if failed:
        print(str(failed)+" test(s) FAILED")
        return 1
    print("All structural tests PASSED (validates structure, NOT SIEM execution)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
