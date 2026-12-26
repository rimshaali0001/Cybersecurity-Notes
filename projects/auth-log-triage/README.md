# Authentication Log Triage

An offline Python mini-project that turns a synthetic login-event CSV into a short list of explainable findings. It is a starting point for learning security operations (SOC), authentication patterns and defensive log analysis.

> **Learning disclosure:** This AI-assisted starter project was prepared for Rimsha Ali to study, run, test and build on. It is not a claim that she has independently completed the implementation or conducted real-world security work.

## Quick start

Requires Python 3.10+; no dependencies, accounts, network access or credentials.

```bash
python3 triage.py samples/auth_events.csv
python3 triage.py samples/auth_events.csv --threshold 4 --window 10
python3 triage.py samples/auth_events.csv --json
python3 -m unittest discover -s tests -v
```

### Expected default demonstration

The bundled file contains eight fictional events and should produce two findings:

```text
Reviewed 8 events; 2 findings.
[MEDIUM] REPEATED_FAILURES | 2027-01-01T09:03:00+00:00
...
[HIGH] SUCCESS_AFTER_FAILURES | 2027-01-01T09:04:00+00:00
...
```

All demo user names and times are invented. The demonstration addresses belong to documentation-only networks.

## Input and rules

CSV header: `timestamp,user,source_ip,outcome`.

- Timestamp: ISO 8601 with an explicit offset (e.g., `2027-01-01T09:00:00Z`).
- User: nonempty synthetic account identifier, without control characters.
- Source: valid IPv4 or IPv6 address.
- Outcome: `success` or `failure`.

Events are validated, normalized to UTC and sorted by time. Timestamp ties are evaluated in input order. The detection groups by the combination of **user and source IP**. Each group has a rolling queue of failures; default rules:

| Rule | Condition | Why review it? |
|---|---|---|
| REPEATED_FAILURES | Third failure in five minutes, including the event at the window boundary | May indicate repeated guessing or an everyday sign-in problem |
| SUCCESS_AFTER_FAILURES | Success after at least three failed logins in five minutes for the same user/IP pair | A higher-priority clue that merits review of authorization and context |

A repeated-failure finding appears at a threshold crossing rather than on every additional failure. A success resets the pair's failure history. Malformed input is rejected with a helpful error rather than silently skipped. A successful run exits with code 0, even when findings exist; invalid arguments or input exit with code 2.

## Limitations and responsible use

- This is an educational rule-based batch triage tool, not an incident detector, SIEM, or proof that an account was compromised.
- It neither logs into systems nor tests credentials. It makes no network calls, scans no endpoints and does not block accounts.
- Real organizations require properly authorized access, privacy-safe log handling and independently reviewed operational thresholds.
- It can miss distributed activity across users or source addresses. Shared IP addresses, user mistakes, retries and malformed/duplicate exports can affect findings.
- It trusts CSV row order when timestamps are equal, reads the whole file into memory and does not establish the quality or completeness of the source log.
- Severity levels are learning labels. A human must investigate and decide whether a finding is a genuine security event.

## Learning checklist

- [ ] Run the default sample and explain both findings in your own words.
- [ ] Trace the rolling queue with a small hand-worked example.
- [ ] Demonstrate that failures outside the window do not combine.
- [ ] Write one synthetic case with a normal login, one with repeated failures and one with a success after failures.
- [ ] Add a new unit test to reflect a justified detection rule change.
- [ ] Document what the test proves, what it doesn't prove and your own implementation changes before describing this project in a CV or interview.
