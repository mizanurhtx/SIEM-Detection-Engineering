# Datasets — Synthetic Logs

All files in this directory are **synthetic**. They were generated for this
project on 2026-11-30 and contain no real user, host, or organisational data.

- **Timestamps:** all events are dated 2026-11-30 (UTC, `Z` suffix).
- **IP addresses:** external / attacker IPs use TEST-NET `203.0.113.0/24`
  (RFC 5737, reserved for documentation). Internal / benign IPs use
  `192.0.2.0/24` (TEST-NET-1, also documentation-only).
- **Domains:** malicious-looking domains are `evil-example.com` and
  `data-exfil-example.net` — example domains, not observed threats.
- **Labels:** every event carries a `label` field — `true_positive` or
  `benign` — so the test suite can count expected matches. A real SIEM
  would not have this field; it exists here only to make offline validation
  possible.

## Files

| File | Events | True positives | Benign | What it exercises |
|---|---|---|---|---|
| `auth.log.jsonl` | 24 | 12 | 12 | Brute force (4625, same user), password spraying (4625, many users, one IP) |
| `powershell.log.jsonl` | 20 | 6 | 14 | Suspicious / encoded PowerShell (Event 4104) |
| `dns.log.jsonl` | 20 | 6 | 14 | Suspicious DNS queries to example malicious domains (Sysmon 22) |
| `process.log.jsonl` | 20 | 8 | 12 | Office spawning cmd/PowerShell, injection, Run-key, exfil connection |
| `cloud-signin.log.jsonl` | 20 | 7 | 13 | MFA failures then success, sign-ins from RU / KP |

## Format

One JSON object per line (JSONL). Fields vary by file but always include
`timestamp`, `label`, and `event` / `event_id` where applicable. Validate with:

```bash
python3 -c "import json; [json.loads(l) for l in open('datasets/auth.log.jsonl')]; print('OK')"
```
