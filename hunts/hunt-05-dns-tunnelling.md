# Threat Hunt: DNS Tunnelling and Suspicious DNS Queries

**MITRE ATT&CK:** T1071.004 — <https://attack.mitre.org/techniques/T1071/004/>
**Author:** Mizanur Rahman | **Date:** 2026-12-01 | **Status:** test (not executed in a live SIEM)

## Hypothesis

An adversary is using DNS as a command-and-control or exfiltration channel: long, high-entropy subdomains or queries to newly registered domains, consistent with DNS tunnelling.

## Adversary Behaviour

DNS as an application-layer protocol (T1071.004) lets data leave the network even where HTTP is filtered. Expect Sysmon Event ID 22 queries with unusually long labels, high entropy, or a high query rate to a single domain.

## Data Requirements

- Sysmon Event ID 22 (DNS query) or DNS server logs, for at least 7 days.
- Fields: `QueryName`, `QueryType`, `Image` (querying process), `User`.
- A baseline of normal query lengths and the top legitimate domains in the environment.

## Query

Generic Splunk-style (illustrative):

```text
index=sysmon EventCode=22
| eval label_len=len(QueryName)
| where label_len > 60
| stats count, values(Image) as processes by QueryName
| sort -count
```

## Investigation Steps

1. Inspect the queried domains — are they newly registered, high-entropy, or absent from the baseline?
2. Identify the querying process — a browser / updater is normal; an unknown binary is not.
3. Check query volume per domain per host; tunnelling shows sustained, regular queries.
4. Check the same domain against other hosts and against passive DNS / threat intelligence.
5. Check for a matching network connection or process execution in the same window.

## Expected Findings

- One host querying a single unusual domain at high volume, with long subdomains, from a non-browser process.

## Benign Explanations

- Content-delivery networks and legitimate services with long subdomains.
- DNS-based software update and telemetry services.

## Escalation Criteria

Escalate if the domain is newly registered, the querying process is unknown / unsigned, or the pattern appears on multiple hosts. Block the domain at the DNS layer and isolate the host for triage.
