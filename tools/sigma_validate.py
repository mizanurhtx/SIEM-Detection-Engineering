#!/usr/bin/env python3
"""Validate the Sigma rules in sigma/.

Checks every .yml file parses as YAML and has the fields a rule needs to
be usable: title, id, status, logsource, detection, level, plus ATT&CK
tags in the format this repo uses (attack.<tactic> and attack.tNNNN[.SSS])
with a matching MITRE reference URL for each technique tag.

Usage:
    python3 tools/sigma_validate.py                 # check sigma/
    python3 tools/sigma_validate.py sigma/brute-force.yml

PyYAML is required (pip install pyyaml). Exit code 0 when all rules pass,
1 when any rule fails. This validates rule structure only — it does not
run the rules in a SIEM.
"""
import argparse
import os
import re
import sys

try:
    import yaml
except ImportError:
    yaml = None

REQUIRED_FIELDS = ["title", "id", "status", "logsource", "detection", "level"]
LEVELS = {"low", "medium", "high", "critical"}
# Statuses from the Sigma specification.
STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
# attack.<tactic> or attack.tNNNN or attack.tNNNN.SSS
TAG_RE = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|[a-z][a-z0-9_]*)$")
TECHNIQUE_TAG_RE = re.compile(r"^attack\.t(\d{4})(?:\.(\d{3}))?$")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def technique_reference(rule, technique, subtechnique):
    """True if the rule's references contain the MITRE URL for a technique."""
    if subtechnique:
        want = f"/techniques/T{technique}/{subtechnique}/"
    else:
        want = f"/techniques/T{technique}/"
    refs = " ".join(str(r) for r in rule.get("references") or [])
    return want.lower() in refs.lower()


def validate_rule(rule, filename):
    """Return a list of problems found in one parsed rule (empty = pass)."""
    problems = []
    if not isinstance(rule, dict):
        return [f"{filename}: top level is not a mapping"]
    for field in REQUIRED_FIELDS:
        if field not in rule:
            problems.append(f"missing required field: {field}")
    rule_id = str(rule.get("id", ""))
    if "id" in rule and not UUID_RE.match(rule_id):
        problems.append(f"id is not a UUID: {rule_id}")
    if "status" in rule and rule["status"] not in STATUSES:
        problems.append(f"unknown status: {rule['status']}")
    if "level" in rule and rule["level"] not in LEVELS:
        problems.append(f"unknown level: {rule['level']}")
    logsource = rule.get("logsource")
    if "logsource" in rule:
        if not isinstance(logsource, dict) or "product" not in logsource:
            problems.append("logsource is missing 'product'")
    detection = rule.get("detection")
    if "detection" in rule:
        if not isinstance(detection, dict):
            problems.append("detection is not a mapping")
        else:
            if "selection" not in detection:
                problems.append("detection is missing 'selection'")
            if "condition" not in detection:
                problems.append("detection is missing 'condition'")
    tags = rule.get("tags")
    if "tags" in rule:
        if not isinstance(tags, list) or not tags:
            problems.append("tags is empty or not a list")
        else:
            for tag in tags:
                tag = str(tag)
                if not TAG_RE.match(tag):
                    problems.append(f"tag does not match attack.* format: {tag}")
                    continue
                match = TECHNIQUE_TAG_RE.match(tag)
                if match and not technique_reference(
                    rule, match.group(1), match.group(2)
                ):
                    problems.append(
                        f"technique tag {tag} has no matching MITRE reference URL"
                    )
    return problems


def load_rule(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def validate_files(paths):
    """Validate a list of rule files. Returns {path: [problems]} for failures."""
    failures = {}
    seen_ids = {}
    for path in paths:
        try:
            rule = load_rule(path)
        except Exception as exc:  # YAML parse error, unreadable file
            failures[path] = [f"could not parse as YAML: {exc}"]
            continue
        problems = validate_rule(rule, path)
        rule_id = str(rule.get("id", "")) if isinstance(rule, dict) else ""
        if rule_id:
            if rule_id in seen_ids:
                problems.append(f"duplicate id {rule_id} (also in {seen_ids[rule_id]})")
            else:
                seen_ids[rule_id] = os.path.basename(path)
        if problems:
            failures[path] = problems
    return failures


def collect_files(target):
    if os.path.isfile(target):
        return [target]
    return sorted(
        os.path.join(target, name)
        for name in os.listdir(target)
        if name.endswith((".yml", ".yaml"))
    )


def main(argv=None):
    if yaml is None:
        print("error: PyYAML is required — pip install pyyaml", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description="Validate Sigma rules in sigma/.")
    parser.add_argument(
        "target",
        nargs="?",
        default=os.path.join(REPO_ROOT, "sigma"),
        help="Sigma rule file or directory to check (default: sigma/)",
    )
    args = parser.parse_args(argv)
    files = collect_files(args.target)
    if not files:
        print(f"no .yml files found under {args.target}")
        return 1
    failures = validate_files(files)
    for path in files:
        name = os.path.basename(path)
        if path in failures:
            print(f"FAIL {name}")
            for problem in failures[path]:
                print(f"     - {problem}")
        else:
            print(f"OK   {name}")
    print(f"{len(files) - len(failures)}/{len(files)} Sigma rules passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
