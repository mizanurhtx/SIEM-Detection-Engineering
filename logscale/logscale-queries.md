# LogScale Queries

> **LIMITATION — READ FIRST:** No CrowdStrike tenant was available for this
> project, and **no CQL in this folder was executed**. The queries below are
> translations of the Sigma rules in `sigma/` based on public CrowdStrike
> LogScale documentation knowledge. Constructs that could not be verified
> are labelled **"Generic SIEM / illustrative — verify against your LogScale
> tenant"** and must not be treated as verified CQL. Field names, function
> names, and syntax may differ in your tenant — verify every query in a
> non-production view before using it for alerting. See README §15.

## How to use

1. Confirm the field names in your LogScale repository match the query
   (LogScale field names depend on your parser / ingest — e.g. Windows event
   fields may be named differently than in the Sigma rule).
2. Run the query over a short time window first, in a test view.
3. Tune thresholds and add allow-lists for admin tooling before creating
   an alert.

## Verified vs. illustrative

| Query file | Status |
|---|---|
| `brute-force.txt` | Generic SIEM / illustrative — verify against your LogScale tenant |
| `password-spraying.txt` | Generic SIEM / illustrative — verify against your LogScale tenant |
| `suspicious-powershell.txt` | Generic SIEM / illustrative — verify against your LogScale tenant |
| `encoded-powershell.txt` | Generic SIEM / illustrative — verify against your LogScale tenant |
| `lateral-movement.txt` | Generic SIEM / illustrative — verify against your LogScale tenant |
| `suspicious-dns.txt` | Generic SIEM / illustrative — verify against your LogScale tenant |

All six are labelled illustrative because they were not executed. The
**logic** (event IDs, fields, thresholds) is taken directly from the
corresponding Sigma rule and is correct as a detection specification; only
the LogScale-specific syntax is unverified.

## Generic SIEM examples (Splunk-style / pseudo-SQL)

These are deliberately written in a generic, widely understood style so the
detection logic is readable without a tenant. They are **not** claimed to run
unmodified in any particular SIEM.

### Brute force (Splunk-style)

```text
index=windows EventCode=4625
| stats count by TargetUserName, IpAddress
| where count > 10
| sort -count
```

### Password spraying (Splunk-style)

```text
index=windows EventCode=4625
| stats count, dc(TargetUserName) as distinct_users by IpAddress
| where distinct_users > 10
| sort -distinct_users
```

### Encoded PowerShell (Splunk-style)

```text
index=windows EventCode=4104
| search ScriptBlockText="*EncodedCommand*" OR ScriptBlockText="*FromBase64String*"
| table _time, User, Host, ScriptBlockText
```

### Suspicious DNS (Splunk-style)

```text
index=sysmon EventCode=22
| eval label_len=len(QueryName)
| where label_len > 60
| stats count by QueryName
| sort -count
```

### MFA fatigue (Splunk-style)

```text
index=entra resultType=500121
| stats count as mfa_failures by userPrincipalName, ipAddress
| where mfa_failures > 5
| sort -mfa_failures
```

## Per-query files

Each `.txt` file in this folder contains one query with a header stating its
source Sigma rule, its intended threshold, and its verification status.
