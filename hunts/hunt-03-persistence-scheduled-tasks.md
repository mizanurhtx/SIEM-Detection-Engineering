# Threat Hunt: Persistence via Scheduled Tasks and Run Keys

**MITRE ATT&CK:** T1053.005 — <https://attack.mitre.org/techniques/T1053/005/>; T1547.001 — <https://attack.mitre.org/techniques/T1547/001/>
**Author:** Mizanur Rahman | **Date:** 2026-12-01 | **Status:** test (not executed in a live SIEM)

## Hypothesis

An adversary has established persistence via a scheduled task or Registry Run key pointing to a payload in a user-writable location, so the payload survives reboot and logon.

## Adversary Behaviour

Scheduled tasks (T1053.005) and Registry Run keys (T1547.001) are the two most common Windows persistence mechanisms. Expect Event ID 4698 (task created) or Sysmon Event ID 13 (registry value set) with a target in `\Temp\` or `\AppData\`, executing `powershell.exe`, `cmd.exe`, or an unsigned binary.

## Data Requirements

- Windows Security log, Event ID 4698; Sysmon Event ID 13 (registry) and Event ID 1 (process creation).
- Fields: `TaskName`, `TaskContent`, `TargetObject`, `Details`, `User`.
- A baseline of legitimate scheduled tasks (software updaters, admin scripts) for comparison.

## Query

Generic Splunk-style (illustrative):

```text
index=windows (EventCode=4698 OR EventCode=13)
| search TaskContent="*\Temp\*" OR TaskContent="*\AppData\*" OR Details="*\Temp\*"
| table _time, User, TaskName, TaskContent
```

## Investigation Steps

1. Read the task content / registry value in full — what binary does it run, and from where?
2. Check the binary's hash and signing status; check the path for recently created files.
3. Check when the task was created and by which account — was it during a change window?
4. Look for the same task name or binary on other hosts.
5. Check for a matching process-creation event when the task last ran.

## Expected Findings

- A task or Run key created outside a change window, pointing to an unsigned binary in Temp/AppData, often created by a non-admin account or shortly after a suspicious logon.

## Benign Explanations

- Software updaters and legitimate admin scripts that register scheduled tasks.
- Applications that register themselves in Run keys at install time.

## Escalation Criteria

Escalate if the binary is unsigned, downloads external content, or the task was created by a compromised account. Otherwise, record the legitimate task in the baseline and tune the rule.
