# Changelog

All dates in America/Chicago. This project follows a simple date-based changelog.

## [Unreleased]

- Detection validation (2026-12-01): three rules demonstrated end-to-end
  against synthetic events — Encoded PowerShell (3/20 match), Suspicious
  DNS (6/20), Unusual Cloud Sign-In (3/20) — with 9/9 negative events
  correctly producing no alert; see
  `docs/demonstrations/detection-validation.md` (runner
  `tools/demo_detection.py`, negatives
  `docs/demonstrations/negative-events.jsonl`). All three demo rules also
  convert cleanly with the Sigma CLI (pySigma 2.2.0, Splunk backend
  3.0.1). Static validation only — no SIEM execution.
- Documented defect, rule logic unchanged: `brute-force.yml` and
  `password-spraying.yml` use a bare `EventID: 4625` condition that fires
  on every single failed logon, although both descriptions require an
  aggregation (>10); measured against the dataset, the heaviest patterns
  are 4 distinct accounts and 8 failures for one account in 5 minutes, so
  the dataset cannot validate a corrected condition yet. Fix (count
  aggregation + synthetic burst dataset) recorded as follow-up.
- README: new "Detection Validation" section linking the demonstration.
- Rule fixes (no new rules): `brute-force.yml` no longer requires `LogonType: 2`
  (interactive only — it missed network and RDP brute forcing) and now states
  its aggregation; `endpoint-tampering.yml` logsource corrected to the System
  log and the service name to `CSFalconService`; `mfa-abuse.yml`,
  `data-exfiltration.yml`, `suspicious-dns.yml`, and
  `unusual-cloud-sign-in.yml` retitled so they claim only what the selection
  actually matches; `privilege-escalation.yml` uses the standard
  `GrantedAccess` masks 0x1010 / 0x1410 / 0x1FFFFF; `password-spraying.yml`
  now states its aggregation; `suspicious-account-creation.yml` no longer
  claims a change-window filter; bare `https://attack.mitre.org/` references
  removed from all 15 rules.
- `data-exfiltration.yml`: port 53 removed from the uncommon-port list.
- Coverage count corrected: 14 distinct techniques across 9 tactics (was 13
  across 8) in `mitre-coverage.md` and README §15.5; `scheduled-tasks`
  added to the Windows Security data-source row.
- Hunt files now link the specific MITRE technique page instead of the
  ATT&CK home page.
- `tools/sigma_validate.py`, `tools/validate.py`,
  `tests/test_sigma_validate.py`, and `.github/workflows/ci.yml` added to
  the 1.0.0 list below (they were released with 1.0.0 but omitted here).
- Datasets: 20–24 events each (auth 24, PowerShell 20, DNS 20, process 20,
  cloud sign-in 20).

## [1.0.0] — 2026-12-01

### Added

- Initial release of the SIEM Detection Engineering portfolio project.
- 15 Sigma rules in `sigma/`, one per category: brute force, password spraying,
  suspicious PowerShell, encoded PowerShell, unusual process execution,
  privilege escalation, scheduled tasks, persistence, lateral movement,
  suspicious DNS, data exfiltration, unusual cloud sign-in, MFA abuse,
  suspicious account creation, and endpoint tampering.
- 6 threat hunts in `hunts/` (password spraying, encoded PowerShell,
  persistence via scheduled tasks, lateral movement, DNS tunnelling,
  MFA fatigue).
- 5 synthetic JSONL datasets in `datasets/` (auth, PowerShell, DNS, process,
  cloud sign-in), 20–24 events each, with true-positive and benign events.
- LogScale / CQL translations and generic Splunk-style queries in `logscale/`,
  with per-query verification status.
- MITRE ATT&CK coverage documents: `mitre-coverage.md`, `coverage-matrix.md`.
- Structural test suite `tests/test_detections.py` and `tests/TESTING.md`.
- Sigma validator `tools/sigma_validate.py`, dataset validator
  `tools/validate.py`, validator tests `tests/test_sigma_validate.py`,
  and CI workflow `.github/workflows/ci.yml`.
- Project documentation: `README.md`, `SOURCES.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, `LICENSE` (MIT).
