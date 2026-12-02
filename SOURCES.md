# Sources

All sources accessed 2026-12-01. URLs were verified as real, public sources on that date.
Each entry states what claim in this project it supports.

## 1. SigmaHQ — Sigma Specification

- **Title:** Sigma Specification
- **Publisher:** SigmaHQ
- **URL:** <https://github.com/SigmaHQ/sigma-specification>
- **Section used:** Rule format — required fields (`title`, `id`, `status`, `description`, `logsource`, `detection`, `level`), `detection` selection/condition syntax, `falsepositives`, and `tags`.
- **Access date:** 2026-12-01
- **Supports:** The structure of every rule in `sigma/`; the claim that `status: test`, `level`, and `tags` are valid Sigma fields.

## 2. SigmaHQ — Sigma Rules Repository

- **Title:** Sigma Rules (public rule repository)
- **Publisher:** SigmaHQ
- **URL:** <https://github.com/SigmaHQ/sigma>
- **Section used:** Example Windows rules for Event IDs 4625, 4698, 4720 and Sysmon rules, used as style references for logsource and field naming.
- **Access date:** 2026-12-01
- **Supports:** Field names used in the rules (e.g. `EventID`, `TargetUserName`, `Image`, `ParentImage`).

## 3. MITRE ATT&CK

- **Title:** MITRE ATT&CK — Enterprise Techniques
- **Publisher:** The MITRE Corporation
- **URL:** <https://attack.mitre.org/>
- **Section used:** Technique pages T1110.001, T1110.003, T1059.001, T1059.003, T1055, T1547.001, T1053.005, T1021.001, T1071.004, T1048, T1078, T1111, T1136, T1562.001 (each rule links its own technique page).
- **Access date:** 2026-12-01
- **Supports:** Every technique ID, tactic mapping, and `attack.*` tag in `sigma/`, `mitre-coverage.md`, and `coverage-matrix.md`.

## 4. NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide

- **Title:** NIST Special Publication 800-61 Revision 2, Computer Security Incident Handling Guide
- **Publisher:** National Institute of Standards and Technology (NIST)
- **URL:** <https://csrc.nist.gov/pubs/sp/800/61/r2/final>
- **Section used:** Incident response phases (detection and analysis; containment, eradication, and recovery) and incident categorisation.
- **Access date:** 2026-12-01
- **Supports:** The investigation and escalation structure used in `hunts/` (investigation steps, escalation criteria) and the incident-handling framing in the README.

## 5. NIST SP 800-53 Rev. 5 — Security and Privacy Controls for Federal Information Systems and Organizations

- **Title:** NIST Special Publication 800-53 Revision 5, Security and Privacy Controls for Information Systems and Organizations
- **Publisher:** National Institute of Standards and Technology (NIST)
- **URL:** <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final>
- **Section used:** Controls AU-2 (Audit Events), AU-6 (Audit Review, Analysis, and Reporting), SI-4 (System Monitoring), and IR-4 (Incident Handling).
- **Access date:** 2026-12-01
- **Supports:** The claim that audit logging, monitoring, and incident handling are expected controls — the rationale for building detections rather than relying on ad-hoc log review.

## 6. CISA — Cybersecurity Guidance

- **Title:** CISA Cybersecurity Guidance / Advisories
- **Publisher:** Cybersecurity and Infrastructure Security Agency (CISA), U.S. Department of Homeland Security
- **URL:** <https://www.cisa.gov/>
- **Section used:** Public guidance on detecting password spraying, MFA fatigue, and living-off-the-land techniques (as published in CISA advisories and alerts).
- **Access date:** 2026-12-01
- **Supports:** The threat rationale for the password-spraying, MFA-abuse, and PowerShell hunts in `hunts/`.

## 7. CrowdStrike LogScale — Public Documentation

- **Title:** CrowdStrike Falcon LogScale Documentation (LogScale Query Language / CQL)
- **Publisher:** CrowdStrike
- **URL:** <https://docs.crowdstrike.com/> (LogScale documentation; search "LogScale query language")
- **Section used:** LogScale query language concepts — field filtering, `groupBy()`, `count()`, and time-window functions as described in the public docs.
- **Access date:** 2026-12-01
- **Supports:** The general shape of the LogScale queries in `logscale/`. **Limitation:** no CrowdStrike tenant was available, so CQL in this project was not executed; any construct that could not be verified from public documentation knowledge is labelled in `logscale/logscale-queries.md` as "Generic SIEM / illustrative — verify against your LogScale tenant" and is not presented as verified CQL.

## 8. Microsoft — Windows Security Event IDs (public documentation)

- **Title:** Microsoft Learn — Windows security event reference (Event IDs 4624, 4625, 4698, 4720, 4732, 7045)
- **Publisher:** Microsoft
- **URL:** <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations>
- **Section used:** Meanings of logon, scheduled-task, account-creation, and service-installation event IDs.
- **Access date:** 2026-12-01
- **Supports:** The Event IDs selected in the Windows rules in `sigma/` and the field names in `datasets/auth.log.jsonl`.

## 9. Microsoft — Microsoft Entra Sign-in Error Codes (public documentation)

- **Title:** Microsoft Learn — Microsoft Entra sign-in activity error codes
- **Publisher:** Microsoft
- **URL:** <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-sign-in-activity-error-codes>
- **Section used:** Error code 500121 (MFA failure) and result type 0 (success) for sign-in logs.
- **Access date:** 2026-12-01
- **Supports:** The result codes used in `sigma/mfa-abuse.yml`, `sigma/unusual-cloud-sign-in.yml`, and `datasets/cloud-signin.log.jsonl`.
