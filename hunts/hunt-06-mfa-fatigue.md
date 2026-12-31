# Threat Hunt: MFA Fatigue (Push Bombing)

**MITRE ATT&CK:** T1621 — <https://attack.mitre.org/techniques/T1621/>
**Author:** Mizanur Rahman | **Date:** 2026-12-01 | **Status:** test (not executed in a live SIEM)

## Hypothesis

An adversary who has a victim's password is bombarding them with MFA push notifications (MFA fatigue) until the victim approves one out of annoyance, giving the attacker a valid session.

## Adversary Behaviour

Investigate repeated MFA prompts as a possible sign of Multi-Factor Authentication Request Generation (T1621). Failures alone do not establish that a push was sent or that the account was compromised. Verify the authentication method, prompt records, sign-in context and user report.

## Data Requirements

- Microsoft Entra sign-in logs, including MFA result and result codes (500121 = MFA failure, 0 = success), for at least 30 days.
- Fields: `userPrincipalName`, `ipAddress`, `location`, `resultType`, `authenticationRequirement`, `deviceDetail`.
- A baseline of normal MFA failure rates per user.

## Query

Generic Splunk-style (illustrative):

```text
index=entra resultType=500121 authenticationRequirement=multiFactorAuthentication
| sort 0 + _time
| streamstats time_window=10m count as mfa_failures by userPrincipalName
| where mfa_failures > 5
| sort -mfa_failures
```

## Investigation Steps

1. Identify the user and count MFA failures in the window; check whether a success followed.
2. Check the source IP and location of the success — does it match the user's normal location?
3. Contact the user: did they receive unexpected MFA prompts, and did they approve one?
4. Check the session for unusual activity (new device, mailbox rules, OAuth grants).
5. Check whether other users show the same pattern from the same IP.

## Expected Findings

- A burst of MFA failures for one user, then a success from an unfamiliar IP / location, often outside the user's working hours.

## Benign Explanations

- A user repeatedly mistyping a code, or an authenticator app out of sync.
- A user travelling or on a new VPN egress.

## Escalation Criteria

Escalate immediately if a success followed the fatigue burst: revoke sessions, reset the password, re-register MFA, and open an incident. Even without a success, notify the user and review the account — a fatigue attempt is itself a signal that the password is compromised.
