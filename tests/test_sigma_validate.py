"""Tests for tools/sigma_validate.py."""
import os
import sys

import pytest

yaml = pytest.importorskip("yaml")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import sigma_validate

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

GOOD_RULE = """title: Multiple Failed Logons - Possible Brute Force
id: 619c810a-b604-4819-9ab7-c8196519793b
status: test
description: Multiple failed logons for one account.
author: Mizanur Rahman
date: 2026-12-01
references:
    - https://attack.mitre.org/techniques/T1110/001/
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
level: high
tags:
    - attack.credential_access
    - attack.t1110.001
"""


def write_rule(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    return str(path)


def test_good_rule_passes(tmp_path):
    path = write_rule(tmp_path, "good.yml", GOOD_RULE)
    rule = sigma_validate.load_rule(path)
    assert sigma_validate.validate_rule(rule, path) == []


def test_missing_field_reported(tmp_path):
    text = GOOD_RULE.replace("level: high\n", "")
    rule = sigma_validate.load_rule(write_rule(tmp_path, "bad.yml", text))
    problems = sigma_validate.validate_rule(rule, "bad.yml")
    assert "missing required field: level" in problems


def test_bad_uuid_reported(tmp_path):
    text = GOOD_RULE.replace(
        "619c810a-b604-4819-9ab7-c8196519793b", "not-a-uuid"
    )
    rule = sigma_validate.load_rule(write_rule(tmp_path, "bad.yml", text))
    problems = sigma_validate.validate_rule(rule, "bad.yml")
    assert any("id is not a UUID" in p for p in problems)


def test_bad_tag_format_reported(tmp_path):
    text = GOOD_RULE.replace("attack.credential_access", "attack.Credential-Access")
    rule = sigma_validate.load_rule(write_rule(tmp_path, "bad.yml", text))
    problems = sigma_validate.validate_rule(rule, "bad.yml")
    assert any("tag does not match attack.* format" in p for p in problems)


def test_technique_tag_without_reference_reported(tmp_path):
    text = GOOD_RULE.replace(
        "https://attack.mitre.org/techniques/T1110/001/",
        "https://attack.mitre.org/techniques/T1078/",
    )
    rule = sigma_validate.load_rule(write_rule(tmp_path, "bad.yml", text))
    problems = sigma_validate.validate_rule(rule, "bad.yml")
    assert any("has no matching MITRE reference URL" in p for p in problems)


def test_duplicate_id_reported(tmp_path):
    a = write_rule(tmp_path, "a.yml", GOOD_RULE)
    b = write_rule(tmp_path, "b.yml", GOOD_RULE)
    failures = sigma_validate.validate_files([a, b])
    assert b in failures
    assert any("duplicate id" in p for p in failures[b])


def test_real_rules_pass():
    sigma_dir = os.path.join(REPO_ROOT, "sigma")
    files = sigma_validate.collect_files(sigma_dir)
    assert len(files) == 15
    assert sigma_validate.validate_files(files) == {}
