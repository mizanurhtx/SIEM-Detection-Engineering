# Changelog

All dates in America/Chicago. This project follows a simple date-based changelog.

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
  cloud sign-in), 20+ events each, with true-positive and benign events.
- LogScale / CQL translations and generic Splunk-style queries in `logscale/`,
  with per-query verification status.
- MITRE ATT&CK coverage documents: `mitre-coverage.md`, `coverage-matrix.md`.
- Structural test suite `tests/test_detections.py` and `tests/TESTING.md`.
- Project documentation: `README.md`, `SOURCES.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, `LICENSE` (MIT).
