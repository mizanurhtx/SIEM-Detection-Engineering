# Coverage Matrix

| # | Rule file | Detection | ATT&CK technique | Tactic | Data source | Severity |
|---|---|---|---|---|---|---|
| 1 | `sigma/brute-force.yml` | Multiple failed logons (4625) | T1110.001 Brute Force | Credential Access | Windows Security | High |
| 2 | `sigma/password-spraying.yml` | Failed logons, many accounts, one source | T1110.003 Password Spraying | Credential Access | Windows Security | High |
| 3 | `sigma/suspicious-powershell.yml` | PowerShell with bypass / hidden flags | T1059.001 PowerShell | Execution | PowerShell 4103/4104 | Medium |
| 4 | `sigma/encoded-powershell.yml` | PowerShell -EncodedCommand / Base64 | T1059.001 PowerShell | Execution | PowerShell 4104 | High |
| 5 | `sigma/unusual-process-execution.yml` | cmd/PowerShell child of Office app | T1059.003 Windows Command Shell | Execution | Sysmon 1 | High |
| 6 | `sigma/privilege-escalation.yml` | CreateRemoteThread / ProcessAccess (injection) | T1055 Process Injection | Privilege Escalation | Sysmon 8/10 | High |
| 7 | `sigma/scheduled-tasks.yml` | Scheduled task (4698) from Temp/AppData | T1053.005 Scheduled Task/Job | Persistence | Windows Security | Medium |
| 8 | `sigma/persistence.yml` | Registry Run/RunOnce key modification | T1547.001 Registry Run Keys / Startup Folder | Persistence | Sysmon 13 | Medium |
| 9 | `sigma/lateral-movement.yml` | Network logon to ADMIN$ / C$ | T1021.001 Remote Services | Lateral Movement | Windows Security | High |
| 10 | `sigma/suspicious-dns.yml` | DNS query to suspicious domain | T1071.004 Application Layer Protocol: DNS | Command and Control | Sysmon 22 | Medium |
| 11 | `sigma/data-exfiltration.yml` | Outbound connection to external TEST-NET IP on uncommon port | T1048 Exfiltration Over Alternative Protocol | Exfiltration | Sysmon 3 | High |
| 12 | `sigma/unusual-cloud-sign-in.yml` | Entra sign-in from unusual country | T1078 Valid Accounts | Initial Access | Entra sign-in logs | Medium |
| 13 | `sigma/mfa-abuse.yml` | Repeated MFA failures (fatigue pattern) | T1621 Multi-Factor Authentication Request Generation | Credential Access | Entra sign-in logs | High |
| 14 | `sigma/suspicious-account-creation.yml` | New local account (4720) / privileged-group add (4732) | T1136 Create Account | Persistence | Windows Security | Medium |
| 15 | `sigma/endpoint-tampering.yml` | Security service stopped / disabled | T1562.001 Impair Defenses: Disable or Modify Tools | Defense Evasion | Windows System | High |

Severity is the Sigma `level` field in each rule file. It reflects the
analyst-judged priority of a true positive, not a measured precision — no
rule has production false-positive data yet.
