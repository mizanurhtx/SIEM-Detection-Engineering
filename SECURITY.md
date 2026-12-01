# Security Policy

## Reporting a Vulnerability

If you find a security issue in this repository (for example, a real secret
accidentally committed, or a detection rule that would cause harm if deployed),
please report it by opening an issue in the repository or by contacting the
author, Mizanur Rahman, through the portfolio contact channel. Do not open a
public issue containing any secret value.

## What This Repository Contains — and Does Not Contain

- **Synthetic data only.** All log events are fabricated for this project.
  IP addresses are TEST-NET (`203.0.113.0/24`, RFC 5737) and malicious domains
  are `example.com` / `example.net` placeholders. No real user, host, or
  organisational data is present.
- **No secrets.** No API keys, tokens, passwords, certificates, or private
  keys are stored in this repository. If you believe you have found one,
  report it as above — it would be an error, not an intended artefact.
- **No exploit code.** The Sigma rules describe attacker behaviour for
  detection purposes only, in the same spirit as the public SigmaHQ
  repository. They cannot be executed as attacks.

## Safe Use

- Review every rule's false positives before enabling it in a production SIEM.
- Run new rules in log-only / shadow mode first and add allow-lists for
  authorised admin tooling and service accounts.
- Do not copy the synthetic TEST-NET indicators into production blocklists
  without review — they are placeholders, not observed threat intelligence.
