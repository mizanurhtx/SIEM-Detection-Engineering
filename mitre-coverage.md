# MITRE ATT&CK Coverage

Coverage as of 2026-12-01. All 15 rules are `status: test` — none has been
validated in a live SIEM (see README §15 and `tests/TESTING.md`).

## Coverage by Tactic

| Tactic | Techniques covered | Rules |
|---|---|---|
| Credential Access | T1110.001 Brute Force, T1110.003 Password Spraying, T1621 Multi-Factor Authentication Request Generation | 3 |
| Execution | T1059.001 PowerShell, T1059.003 Windows Command Shell | 3 |
| Privilege Escalation | T1055 Process Injection | 1 |
| Persistence | T1053.005 Scheduled Task/Job, T1547.001 Registry Run Keys / Startup Folder, T1136 Create Account | 3 |
| Lateral Movement | T1021.001 Remote Services | 1 |
| Command and Control | T1071.004 Application Layer Protocol: DNS | 1 |
| Exfiltration | T1048 Exfiltration Over Alternative Protocol | 1 |
| Initial Access | T1078 Valid Accounts | 1 |
| Defense Evasion | T1562.001 Impair Defenses: Disable or Modify Tools | 1 |

**Total: 14 distinct techniques across 9 tactics, covered by 15 rules.**
(T1059.001 is covered by two rules — suspicious PowerShell and encoded
PowerShell — because the observable differs even though the technique is the same.)

## Data Sources Required

| Data source | Rules that need it |
|---|---|
| Windows Security log (4624, 4625, 4698, 4720, 4732) | brute-force, password-spraying, lateral-movement, scheduled-tasks, suspicious-account-creation |
| PowerShell operational log (4103, 4104) | suspicious-powershell, encoded-powershell |
| Sysmon (Event IDs 1, 3, 8, 10, 13, 22) | unusual-process-execution, privilege-escalation, persistence, suspicious-dns, data-exfiltration |
| Windows System log (7036, 7045) | endpoint-tampering |
| Microsoft Entra sign-in logs | unusual-cloud-sign-in, mfa-abuse |

## Known Gaps

Not covered in this project (candidates for the roadmap in README §16):

- T1003 OS Credential Dumping (LSASS access, credential dumping)
- T1558.003 Kerberoasting
- T1027 Obfuscated Files or Information (beyond encoded PowerShell)
- T1078.004 Cloud Accounts (cloud persistence)
- T1059.005 Visual Basic / T1059.007 JavaScript
- Container / Kubernetes techniques
- T1566 Phishing (initial-access email telemetry is out of scope here)

## How to Read the Matrix

`coverage-matrix.md` maps each rule to its technique, data source, and
severity. The Sigma files themselves are the authoritative mapping — each
rule's `tags` list carries `attack.<tactic>` and `attack.<technique>` and its
`references` list links the MITRE technique page.
