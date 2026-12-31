"""Offline event-count replay for the documented Windows 4625 correlation."""
import argparse
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "datasets/auth.log.jsonl"
RULE = ROOT / "sigma/brute-force.yml"
WINDOW = timedelta(minutes=5)
THRESHOLD = 11


def replay(path, rule_path=RULE):
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    expected = {"selection": {"EventID": 4625}, "condition": "selection"}
    if not isinstance(rule, dict) or rule.get("detection") != expected:
        raise ValueError("Unsupported selection. Review the correlation before replay.")
    groups = defaultdict(list)
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if type(row["event_id"]) is not int:
                    raise ValueError
                if row["event_id"] != expected["selection"]["EventID"]:
                    continue
                pair = (row["user"], row["source_ip"])
                if any(not isinstance(v, str) or v.strip() in {"", "-"} for v in pair):
                    raise ValueError
                stamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError
                groups[pair].append(stamp.astimezone(timezone.utc))
            except (KeyError, TypeError, AttributeError, ValueError, OverflowError) as exc:
                raise ValueError(f"{path.name}:{number}: invalid authentication event") from exc

    peak = 0
    alerts = []
    for (user, source), stamps in sorted(groups.items()):
        window = deque()
        triggered = False
        for stamp in sorted(stamps):
            while window and stamp - window[0] > WINDOW:
                window.popleft()
            window.append(stamp)
            peak = max(peak, len(window))
            if not triggered and len(window) >= THRESHOLD:
                alerts.append({"user": user, "source_ip": source, "at": stamp.isoformat()})
                triggered = True
    return {"matched": sum(map(len, groups.values())), "peak": peak, "alerts": alerts}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, nargs="?", default=AUTH)
    parser.add_argument("--expect", type=int, help="exit 1 if alert count differs")
    args = parser.parse_args(argv)
    try:
        result = replay(args.path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"Replay error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return int(args.expect is not None and len(result["alerts"]) != args.expect)


if __name__ == "__main__":
    raise SystemExit(main())
