# Threat Hunt: Password Spraying Against Windows Logons

**MITRE ATT&CK:** T1110.003 — <https://attack.mitre.org/techniques/T1110/003/>
**Author:** Mizanur Rahman | **Date:** 2026-12-01 | **Status:** test (not executed in a live SIEM)

## Hypothesis

An adversary is password spraying the environment: trying a small set of common passwords against many accounts from a single external IP, so that no single account trips a lockout threshold.

## Adversary Behaviour

Password spraying (MITRE ATT&CK T1110.003) avoids account lockout by spreading attempts across accounts. Expect many Event ID 4625 failures, different `TargetUserName` values, one source IP, and a low per-account failure count.

## Data Requirements

- Windows Security log, Event ID 4625 (failed logon) and 4624 (successful logon), for at least 7 days.
- Fields: `TargetUserName`, `IpAddress`, `LogonType`, `TimeCreated`.
- Normalise NAT / VPN egress IPs first — a shared egress IP will look like a spray source.

## Query

Generic Splunk-style (illustrative — adapt field names to your SIEM):

```text
index=windows EventCode=4625
| stats count, dc(TargetUserName) as distinct_users by IpAddress
| where distinct_users > 10 AND count > 20
| sort -distinct_users
```

LogScale equivalent (see `logscale/password-spraying.txt`).

## Investigation Steps

1. Identify the source IP and check whether it is a known VPN / NAT egress, a cloud provider range, or an unknown external host.
2. List the targeted accounts — are they privileged, service, or recently created accounts?
3. Check for any successful logon (4624) from the same IP in the same window; a success after failures is a likely compromise.
4. Check the same IP against firewall / proxy logs for other activity.
5. Check whether the targeted accounts show password-reset or MFA-fatigue activity.

## Expected Findings

- One IP, 10+ distinct accounts, 20+ failures in a short window, with failures spread evenly across accounts.
- A true positive often shows a small set of repeated failure reasons and a consistent logon type.

## Benign Explanations

- A shared NAT / VPN egress aggregating many legitimate users.
- A misconfigured service or password manager retrying across accounts.
- Helpdesk password-reset activity after a bulk reset.

## Escalation Criteria

Escalate to incident response if: any account had a successful logon from the spraying IP; the source IP is in a known-bad range or a country with no business presence; or the same IP appears in threat intelligence. Otherwise, block / rate-limit the IP, force password resets for targeted accounts, and review lockout policy.
