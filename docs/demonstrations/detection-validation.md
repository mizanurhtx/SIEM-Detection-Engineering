# Detection Validation — Reproducible Demonstrations

Validated **2026-12-01** by running the commands in this document on the
local machine. Nothing here was executed in a SIEM.

## What was validated — and what was not

| Claim | Status |
|---|---|
| All 15 Sigma rules parse as YAML, have the required fields, unique UUIDs, and well-formed `attack.*` tags with matching MITRE references | Validated locally (see §1) |
| Three rules match their synthetic true-positive events and do not match benign near-misses | Validated locally (see §2–§4) |
| Nine benign events produce no alert from any demonstrated rule | Validated locally (see §5) |
| The three demonstrated rules convert cleanly with the Sigma CLI (pySigma) to Splunk SPL | Validated locally (see §6) |
| Any rule executed in CrowdStrike Falcon LogScale, Splunk, Sentinel, or another SIEM | **Not done — no tenant was available. The LogScale CQL in `logscale/` is illustrative and was never executed against a real tenant.** |
| Alert fidelity or false-positive rate on production data | **Not tested — all data is synthetic** |

Environment: Ubuntu 24.04, Python 3.12.3, pytest 9.2.0, PyYAML 6.0.4,
pySigma 2.2.0, pysigma-backend-splunk 3.0.1, sigma-cli 4.1.0.
All data is synthetic (TEST-NET IPs, `example.com` / `example.net` domains).

Reproduce everything with:

```bash
python3 -m pytest tests/ -q        # 10 tests (7 validator + 3 structural)
python3 tools/validate.py           # 15 rules + 5 datasets, structure only
python3 tools/demo_detection.py     # the three demonstrations + negatives
```

The demonstration runner is `tools/demo_detection.py`. It re-implements
each rule's selection logic in Python — it is **not** a Sigma backend
conversion and **not** SIEM execution. The field map it uses is:

| Sigma field | Synthetic dataset field |
|---|---|
| `EventID` | `event_id` |
| `ScriptBlockText` | `script_block_text` |
| `QueryName` | `query_name` |
| `resultType` | `result_type` |
| `locationDetails.countryOrRegion` | `country` |

Sigma field names are PascalCase per the Sigma specification; the synthetic
datasets use snake_case. A real deployment maps both to the SIEM's field
names through a processing pipeline (the `sigma convert` output in §6 was
produced `--without-pipeline`, so its field names are unmapped — that is
the honest limit of the conversion shown here).

## 1. Baseline — full suite and validators

```bash
$ python3 -m pytest tests/ -q
..........                                                           [100%]
10 passed in 0.19s

$ python3 tools/validate.py
OK   brute-force.yml (Multiple Failed Logons - Possible Brute Force)
OK   data-exfiltration.yml (Data Exfiltration - Outbound Connection to External Host on Uncommon Port)
OK   encoded-powershell.yml (Encoded PowerShell Command)
OK   endpoint-tampering.yml (Endpoint Tampering - Security Tool Disabled)
OK   lateral-movement.yml (Lateral Movement - Remote Service / SMB Admin Share)
OK   mfa-abuse.yml (MFA Abuse - Repeated MFA Failures (Fatigue Pattern))
OK   password-spraying.yml (Password Spraying - Multiple Accounts Single Source)
OK   persistence.yml (Persistence via Registry Run Key)
OK   privilege-escalation.yml (Privilege Escalation - Process Injection Indicator)
OK   scheduled-tasks.yml (Scheduled Task Creation - Suspicious)
OK   suspicious-account-creation.yml (Suspicious Account Creation)
OK   suspicious-dns.yml (Suspicious DNS - Query to Known-Bad Domain)
OK   suspicious-powershell.yml (Suspicious PowerShell Execution)
OK   unusual-cloud-sign-in.yml (Unusual Cloud Sign-In - Success from High-Risk Country)
OK   unusual-process-execution.yml (Unusual Process Execution - Command Shell from Office Application)
PASS: 15 Sigma rules parse, required fields present, ids unique
OK   auth.log.jsonl: 24 events (12 true_positive, 12 benign)
OK   cloud-signin.log.jsonl: 20 events (7 true_positive, 13 benign)
OK   dns.log.jsonl: 20 events (6 true_positive, 14 benign)
OK   powershell.log.jsonl: 20 events (6 true_positive, 14 benign)
OK   process.log.jsonl: 20 events (8 true_positive, 12 benign)
PASS: 5 datasets parse as JSONL with both labels present

All detection content validated (structure only — no SIEM execution).
```

## 2. Demonstration 1 — Encoded PowerShell Command

- **Rule:** `sigma/encoded-powershell.yml` — "Encoded PowerShell Command",
  id `aa711972-d8d8-4c1d-8e39-0d754d64baa2`, level **high**.
- **Log source assumed:** Windows PowerShell, Script Block Logging
  (Event ID 4104). The rule only fires if 4104 logging is enabled.
- **MITRE ATT&CK:** T1059.001 (PowerShell), tactic Execution.
- **Matching conditions:** `EventID` is 4104 **and** `ScriptBlockText`
  contains `-EncodedCommand`, `-enc `, or `FromBase64String`.
- **Input event** (`datasets/powershell.log.jsonl`, 2026-11-30T08:11:00Z,
  labelled `true_positive`):

```json
{"command": "-EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", "event": "powershell_script_block", "event_id": 4104, "host": "WORKSTATION-01", "label": "true_positive", "script_block_text": "-EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", "timestamp": "2026-11-30T08:11:00Z", "user": "jdoe"}
```

- **Expected alert:** high-severity alert — PowerShell launched with an
  encoded command (T1059.001).
- **Actual result** (`python3 tools/demo_detection.py`):

```text
  EXPECTED: alert (rule matches)
  ACTUAL:   MATCH — alert fires
  DATASET TOTAL: 3 of 20 events match this rule
```

- **Discrimination check.** The 08:10 event in the same dataset
  (`-ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command
  Get-Process`) is also labelled `true_positive`, but it must **not**
  match this rule — it matches `sigma/suspicious-powershell.yml` instead.
  Verified: `NO MATCH — correct` for this rule, and a separate check
  confirmed it does match Suspicious PowerShell Execution. The two
  PowerShell rules partition the dataset's 6 true positives into 3 encoded
  and 3 flag-based, with no overlap.
- **False-positive considerations:** legitimate configuration-management
  tools and some installers encode commands (noted in the rule's own
  `falsepositives`). An encoded command alone is not proof of malice —
  triage should decode the payload (here it decodes to
  `IEX (New-Object Net.WebClient)`, which is the malicious indicator) and
  check the parent process and user. Severity **high** is justified only
  with that follow-up; as a standalone signal it is better treated as a
  high-priority triage alert, not confirmed compromise.

## 3. Demonstration 2 — Suspicious DNS Query to Known-Bad Domain

- **Rule:** `sigma/suspicious-dns.yml` — "Suspicious DNS - Query to
  Known-Bad Domain", id `65ffba46-387c-452c-97fc-89d1c367c240`,
  level **medium**.
- **Log source assumed:** Sysmon DNS query events (Event ID 22). The rule
  only fires if Sysmon is installed and DNS logging is enabled.
- **MITRE ATT&CK:** T1071.004 (DNS), tactic Command and Control.
- **Matching conditions:** `EventID` is 22 **and** `QueryName` contains
  `evil-example.com` or `data-exfil-example.net`.
- **Input event** (`datasets/dns.log.jsonl`, 2026-11-30T08:00:00Z,
  labelled `true_positive`):

```json
{"event": "dns_query", "event_id": 22, "host": "WORKSTATION-01", "label": "true_positive", "query_name": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.evil-example.com", "query_type": "A", "source_ip": "192.0.2.10", "timestamp": "2026-11-30T08:00:00Z", "user": "jdoe"}
```

- **Expected alert:** medium-severity alert — DNS query to a watchlisted
  domain (T1071.004).
- **Actual result** (`python3 tools/demo_detection.py`):

```text
  EXPECTED: alert (rule matches)
  ACTUAL:   MATCH — alert fires
  DATASET TOTAL: 6 of 20 events match this rule
```

  All 6 true-positive events in the dataset match; none of the 14 benign
  events (microsoft.com, google.com, office365.com, microsoftonline.com)
  match.
- **False-positive considerations:** the rule matches on the domain only,
  not on label length — the rule's own description says a production
  version should add a label-length check for tunnelling that uses fresh
  domains. As written, any query to a watchlisted domain alerts, which is
  correct for a curated watchlist but means the rule's value is exactly
  the watchlist's quality. A long random subdomain of a *legitimate*
  domain does not match (proven by negative case 6 in §5). Content-delivery
  networks and DNS-based software updates are the realistic false
  positives if a legitimate domain ever lands on the watchlist.
  Severity **medium** is appropriate: a single DNS query is a weak signal
  on its own and needs correlation with the process that made the query.

## 4. Demonstration 3 — Unusual Cloud Sign-In from High-Risk Country

- **Rule:** `sigma/unusual-cloud-sign-in.yml` — "Unusual Cloud Sign-In -
  Success from High-Risk Country", id
  `a9ccf03f-6c40-4e20-b911-2e2f70ebdf50`, level **medium**.
- **Log source assumed:** Microsoft Entra (Azure AD) sign-in logs
  (`signinlogs`), `resultType` 0 = success.
- **MITRE ATT&CK:** T1078 (Valid Accounts), tactic Initial Access.
- **Matching conditions:** `resultType` is 0 **and**
  `locationDetails.countryOrRegion` is RU, KP, or IR.
- **Input event** (`datasets/cloud-signin.log.jsonl`,
  2026-11-30T08:05:00Z, labelled `true_positive`):

```json
{"country": "RU", "device": "Unknown device", "event": "signin", "ip_address": "203.0.113.78", "label": "true_positive", "mfa_required": true, "result": "Success after MFA failures", "result_type": 0, "timestamp": "2026-11-30T08:05:00Z", "user": "jdoe@example.org"}
```

- **Expected alert:** medium-severity alert — successful sign-in from a
  country with no business presence, immediately after MFA failures
  (T1078).
- **Actual result** (`python3 tools/demo_detection.py`):

```text
  EXPECTED: alert (rule matches)
  ACTUAL:   MATCH — alert fires
  DATASET TOTAL: 3 of 20 events match this rule
```

  All 3 true-positive successes from RU/KP match; none of the 13 benign
  successes (all US, managed laptops) match.
- **False-positive considerations:** legitimate travel, VPN egress in
  another country, and corporate proxy changes (all noted in the rule).
  The rule is explicitly **not** impossible travel — that needs two
  sign-ins from distant locations in a short window, which a single-event
  rule cannot correlate; the rule's description says so. A hit is a prompt
  to check the user's recent sign-in history, not proof of compromise.
  Severity **medium** is appropriate for a single-signal rule. Note the
  demonstrated event is the strongest of the three: a success from RU
  directly after MFA failures for the same account, which is also the
  pattern `hunts/hunt-06-mfa-fatigue.md` investigates.

## 5. Negative tests — benign events that must not alert

Source: `docs/demonstrations/negative-events.jsonl` (9 hand-written benign
events, 3 per demonstrated rule). Every event was run against **all three**
demo rules, not just its own target rule.

| # | Benign event | Must not match | Actual |
|---|---|---|---|
| 1 | PS 4104: `Get-Service \| Where-Object {$_.Status -eq 'Running'}` | Encoded PowerShell | NO MATCH |
| 2 | PS 4104: `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` | Encoded PowerShell | NO MATCH |
| 3 | PS 4104: `Write-Output 'The encoded value is stored in $config'` — the word "encoded" in prose, no token | Encoded PowerShell | NO MATCH |
| 4 | DNS 22: `www.microsoft.com` | Suspicious DNS | NO MATCH |
| 5 | DNS 22: `evilexample.com` — lookalike without the hyphen, so the `evil-example.com` substring is absent | Suspicious DNS | NO MATCH |
| 6 | DNS 22: 32-char random label under `outlook.office365.com` — long label, legitimate domain | Suspicious DNS | NO MATCH |
| 7 | Sign-in success, country US, managed laptop | Unusual cloud sign-in | NO MATCH |
| 8 | Sign-in success, country GB, managed laptop | Unusual cloud sign-in | NO MATCH |
| 9 | Sign-in **failure** (`result_type` 500121, MFA failure), country RU — right country, wrong result | Unusual cloud sign-in | NO MATCH |

Result from `python3 tools/demo_detection.py`:

```text
  NEGATIVE TOTAL: 9 of 9 correctly produced no alert
  DEMO RESULT: PASS — all positives matched, all negatives did not
```

Case 3 is the substring-sensitivity check: Sigma `contains` is
case-insensitive in most backends, and the demo matcher lowercases both
sides to mirror that — the prose word "encoded" still does not match
because the rule's tokens include the leading dash (`-EncodedCommand`,
`-enc `) or the exact string `FromBase64String`. Case 5 is the
substring check for the DNS rule: `evilexample.com` does not contain
`evil-example.com`. Case 9 is the field check for the sign-in rule: the
country alone is not enough; the sign-in must have succeeded.

Note: `tests/test_detections.py` (the count test) now matches DNS more
strictly than the rule — exact domain or subdomain only — after CodeQL
flagged the bare substring check (`py/incomplete-url-substring-sanitization`).
The rule and the demo runner keep Sigma's `contains` semantics, and the
count is unchanged at 6/20.

## 6. Sigma CLI conversion (pySigma, Splunk backend)

The three demonstrated rules convert cleanly with the Sigma CLI. This
proves the rules are well-formed Sigma, not just parseable YAML — but it
is still **static** validation: no query was executed against a SIEM.

```bash
$ sigma convert -t splunk --without-pipeline sigma/encoded-powershell.yml
EventID=4104 (ScriptBlockText IN ("*-EncodedCommand*", "*-enc *", "*FromBase64String*"))

$ sigma convert -t splunk --without-pipeline sigma/suspicious-dns.yml
EventID=22 (QueryName IN ("*evil-example.com*", "*data-exfil-example.net*"))

$ sigma convert -t splunk --without-pipeline sigma/unusual-cloud-sign-in.yml
resultType=0 (locationDetails.countryOrRegion IN ("*RU*", "*KP*", "*IR*"))
```

Tool versions: pySigma 2.2.0, pysigma-backend-splunk 3.0.1,
sigma-cli 4.1.0. `--without-pipeline` was used because no tenant-specific
processing pipeline exists for this project — the field names in the
output are the raw Sigma field names, unmapped to any SIEM's schema.

## 7. Rule review — field mappings, assumptions, and defects found

Reviewed the three demonstrated rules plus the two 4625 rules
(`sigma/brute-force.yml`, `sigma/password-spraying.yml`).

### 7.1 Field mappings and log-source assumptions

- All three demo rules use the Sigma-standard field names for their
  log sources (4104 `ScriptBlockText`, Sysmon 22 `QueryName`, Entra
  `resultType` / `locationDetails.countryOrRegion`). The mappings are
  correct for the stated log sources.
- The synthetic datasets use snake_case field names (`script_block_text`,
  `query_name`, `result_type`, `country`). The demo runner maps them
  explicitly (see the field map at the top of this document). This is a
  dataset convention, not a rule defect — but it means the datasets
  cannot be fed to a Sigma backend directly; a pipeline must map the
  fields first.
- Log-source assumptions are stated in each rule and are real
  prerequisites: Script Block Logging must be on for 4104, Sysmon with
  DNS logging for Event 22, Entra sign-in logs for the cloud rule. None
  of these was available to test against.

### 7.2 Genuine defect — the two 4625 rules fire on a single failed logon

**`sigma/brute-force.yml`** ("Multiple Failed Logons - Possible Brute
Force", T1110.001) and **`sigma/password-spraying.yml`** ("Password
Spraying - Multiple Accounts Single Source", T1110.003) have the same
detection block:

```yaml
detection:
    selection:
        EventID: 4625
    condition: selection
```

Both rules' own descriptions say a single failed logon is **not** the
attack and that the rule must be deployed with an aggregation — brute
force: "alert when one account fails more than 10 times from one source
IP in 5 minutes"; password spraying: "alert when one source IP fails
against more than 10 distinct accounts in 5 minutes". The Sigma
condition implements neither aggregation, so as written each rule fires
on **every** single failed logon, including a user mistyping a password
once. The two rules are also indistinguishable as written — same
selection, same condition, different titles.

Measured against the dataset (`tools/demo_detection.py`, aggregation
check):

```text
  4625 failures in dataset: 16
  192.0.2.10: max distinct users in any 5-min window = 1 (spraying threshold in rule text: >10) -> threshold NOT met
  192.0.2.10: max failures for one account = 4 (brute-force threshold in rule text: >10) -> threshold NOT met
  203.0.113.45: max distinct users in any 5-min window = 4 (spraying threshold in rule text: >10) -> threshold NOT met
  203.0.113.45: max failures for one account = 8 (brute-force threshold in rule text: >10) -> threshold NOT met
  Single-event condition as written matches all 16 failures (over-alerts); the documented thresholds match none of this dataset
```

So the defect cuts both ways: the condition over-alerts (16/16 failures
match), while the thresholds the descriptions promise would alert on
nothing in this dataset — the dataset's heaviest spraying pattern is 4
distinct accounts from 203.0.113.45 in 5 minutes, and the heaviest
brute-force pattern is 8 failures for one account. The dataset contains
no true spraying burst (11+ accounts) and no true brute-force burst
(11+ failures for one account), so a corrected aggregation condition
cannot be validated against the current data.

**Disposition: documented, not silently fixed.** The rule logic was left
unchanged, because a fix I cannot validate against the data would be a
paper fix. The correct remediation is: add a Sigma count aggregation
(e.g. `selection | count() by IpAddress > 10` grouped appropriately for
each rule), add a synthetic burst to `datasets/auth.log.jsonl` that
exceeds the threshold (11 distinct accounts from one IP in 5 minutes for
spraying; 11 failures for one account from one IP for brute force), and
then demonstrate the corrected rule matching the burst and not matching
the current dataset. That work is recorded as a follow-up, not claimed
as done.

### 7.3 Other review notes (no defect)

- **Suspicious DNS** — the rule's description already discloses its own
  gap (matches on domain, not label length). Verified by negative case 6:
  a long random label under a legitimate domain does not match. No
  change needed; the limitation is disclosed, not hidden.
- **Unusual cloud sign-in** — country list (RU, KP, IR) is a static
  judgement call, not a measured risk ranking; the rule says "no business
  presence", which is an organisational fact a deployer must confirm.
  Verified by negative cases 7–9 that the country and result-type
  conditions are both required.
- **Encoded PowerShell** — the `-enc ` token has a trailing space, which
  correctly avoids matching words like "encoding"; verified by negative
  case 3. The rule does not match `-e ` (the short form); the dataset
  contains no `-e ` event, so this is an untested gap, not a defect —
  a production version should add `-e ` and `-en ` variants.
- **Severity assignments** — encoded PowerShell **high**: defensible as a
  triage priority, overstated as confirmed compromise (see §2). Suspicious
  DNS **medium** and unusual cloud sign-in **medium**: appropriate for
  single-signal rules. No severity was changed.

## 8. Summary

- 15/15 Sigma rules parse and pass structural validation; pytest
  **10 passed**.
- 3 rules demonstrated end-to-end against synthetic events with real
  commands and real output: encoded PowerShell (3/20 match), suspicious
  DNS (6/20 match), unusual cloud sign-in (3/20 match).
- 9/9 negative events correctly produced no alert.
- 3 rules convert cleanly with the Sigma CLI to Splunk SPL.
- 1 genuine defect documented and left unfixed with the reason stated:
  the two 4625 rules' conditions do not implement the aggregations their
  own descriptions require, and the dataset cannot validate a corrected
  condition yet.
- **Not claimed:** no rule was executed in LogScale, Splunk, Sentinel, or
  any SIEM; no production data was used; no false-positive rate was
  measured.
