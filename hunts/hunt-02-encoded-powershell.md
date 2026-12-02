# Threat Hunt: Encoded and Obfuscated PowerShell

**MITRE ATT&CK:** T1059.001 — <https://attack.mitre.org/techniques/T1059/001/>
**Author:** Mizanur Rahman | **Date:** 2026-12-01 | **Status:** test (not executed in a live SIEM)

## Hypothesis

An adversary is using encoded PowerShell (`-EncodedCommand`) to hide commands from casual log review, consistent with living-off-the-land execution after initial access.

## Adversary Behaviour

PowerShell (MITRE ATT&CK T1059.001) with Base64-encoded commands is a standard obfuscation step. Expect Event ID 4104 script-block text containing `-enc`, `-EncodedCommand`, or `FromBase64String`, often launched from a Temp / AppData path.

## Data Requirements

- PowerShell operational log, Event IDs 4103 / 4104 (script-block logging must be enabled — verify in Group Policy first).
- Fields: `ScriptBlockText`, `User`, `Host`, `TimeCreated`.
- Process-creation logs (Sysmon Event ID 1) to find the parent process.

## Query

Generic Splunk-style (illustrative):

```text
index=windows EventCode=4104
| search ScriptBlockText="*EncodedCommand*" OR ScriptBlockText="*FromBase64String*" OR ScriptBlockText="*-enc *"
| table _time, User, Host, ScriptBlockText
```

## Investigation Steps

1. Decode any Base64 payload (in a sandbox, not on a production host) and read what it does.
2. Identify the parent process — was PowerShell launched by Office, a browser, or a scheduled task?
3. Check the same host for persistence (Run keys, scheduled tasks) and network connections in the same window.
4. Check whether the same encoded command appears on other hosts.

## Expected Findings

- One or a few hosts with encoded commands, a decoded payload that downloads or executes a second stage, and a suspicious parent process.

## Benign Explanations

- Configuration-management tools (SCCM, Intune, Ansible) that encode commands legitimately.
- Some software installers that invoke PowerShell with encoded arguments.

## Escalation Criteria

Escalate if the decoded payload downloads external content, disables security tooling, or appears on more than one host. Otherwise, document the legitimate tool and add it to the rule's allow-list.
