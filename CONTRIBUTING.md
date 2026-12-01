# Contributing

This is a personal portfolio project by Mizanur Rahman. Contributions are
welcome as suggestions and corrections, particularly:

- Corrections to MITRE ATT&CK technique mappings or Sigma syntax.
- Additional Sigma rules following the existing format (one rule per file,
  `status: test` until validated against a real SIEM).
- Additional threat hunts following the template in `hunts/`.
- Additional synthetic dataset events, clearly labelled and using only
  TEST-NET IPs (`203.0.113.0/24`) and example domains.

## Rules for Contributions

1. **No real data.** Never add real log data, real hostnames, real usernames,
   real IP addresses, or any secret. Synthetic data only.
2. **No placeholders.** Every rule, query, and hunt must be complete and
   usable. Do not submit TODOs or stub files.
3. **Validate before submitting.** Run `python3 tests/test_detections.py`
   (or `pytest`) and confirm all checks pass; validate any new YAML with
   `yaml.safe_load` and any new JSONL with `json.loads` per line.
4. **Cite sources.** New technique mappings must link to the real MITRE
   ATT&CK technique page. New factual claims must cite a source in
   `SOURCES.md` style.
5. **Be honest about testing.** If a rule or query has not been executed in
   a live SIEM, say so in the file. Do not claim production validation that
   did not happen.
