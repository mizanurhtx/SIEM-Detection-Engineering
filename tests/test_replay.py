import json

import pytest

from tools.replay_auth import AUTH, ROOT, main, replay

CONTROL = ROOT / "datasets" / "controls" / "threshold.jsonl"


def test_single_matches_are_not_correlations():
    result = replay(AUTH)
    assert result["peak"] == 5
    assert result["alerts"] == []
    assert main([str(AUTH), "--expect", "1"]) == 1


def test_rolling_limit_and_reversed_input(tmp_path):
    records = CONTROL.read_text().splitlines()
    path = tmp_path / "reverse.jsonl"
    path.write_text("\n".join(reversed(records)))
    result = replay(path)
    assert result["peak"] == 11
    assert len(result["alerts"]) == 1
    assert result["alerts"][0]["at"] == "2026-12-01T10:05:00+00:00"
    path.write_text("\n".join(records).replace("10:05:00", "10:05:01"))
    assert replay(path)["alerts"] == []


@pytest.mark.parametrize("key,value", [("user", "other"), ("source_ip", "192.0.2.20"), ("event_id", 4624)])
def test_group_boundaries(tmp_path, key, value):
    rows = CONTROL.read_text().splitlines()
    event = json.loads(rows[-1])
    event[key] = value
    rows[-1] = json.dumps(event)
    path = tmp_path / "events.jsonl"
    path.write_text("\n".join(rows))
    assert replay(path)["peak"] == 10


def test_reject_malformed_input_or_rule_drift(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"event_id":4625}')
    assert main([str(path)]) == 2
    path.write_text("detection: {}")
    with pytest.raises(ValueError, match="Unsupported selection"):
        replay(AUTH, path)
