# Threat Hunt: Lateral Movement via Remote Services and Admin Shares

**MITRE ATT&CK:** T1021.001 — <https://attack.mitre.org/techniques/T1021/001/>
**Author:** Mizanur Rahman | **Date:** 2026-12-01 | **Status:** test (not executed in a live SIEM)

## Hypothesis

An adversary who has compromised one host is moving laterally using remote services — network logons to ADMIN$ / C$ or PsExec-style service creation — to reach a second host.

## Adversary Behaviour

Remote services (T1021.001) are used to execute code on a remote host. Expect Event ID 4624 Logon Type 3 to an admin share, or Event ID 7045 (service installed) with a service binary in a Temp path, shortly after a logon from the first host.

## Data Requirements

- Windows Security log, Event IDs 4624 (Logon Type 3), 7045, and 4697 (service installation).
- Fields: `TargetUserName`, `IpAddress`, `ShareName`, `ServiceName`, `ServiceFileName`.
- Network flow / firewall logs to corroborate host-to-host SMB (445) traffic.

## Query

Generic Splunk-style (illustrative):

```text
index=windows EventCode=4624 LogonType=3
| search ShareName="*ADMIN$*" OR ShareName="*C$*"
| stats count by TargetUserName, IpAddress, WorkstationName
| sort -count
```

## Investigation Steps

1. Map the source and destination hosts — is the source a workstation that should never administer servers?
2. Check the account used — is it a privileged, service, or recently compromised account?
3. Check the destination host for a new service (7045) or process creation in the same window.
4. Check whether the same account / source appears on other destinations (a sweep pattern).

## Expected Findings

- A workstation-to-server (or workstation-to-workstation) admin-share logon outside admin hours, followed by service creation on the destination.

## Benign Explanations

- Administrators using admin shares for remote management; backup and patching agents that use the same mechanism.

## Escalation Criteria

Escalate if the source is a workstation, the account is not an administrator, or a new service / process appeared on the destination. Contain the source host and reset the account's credentials if compromise is confirmed.
