# Case 01: Brute Force - Multiple Failed Logons

## Summary

| Item | Value |
|---|---|
| Alert | Brute Force - Multiple Failed Logons |
| Severity | High |
| Target account | `labtest` (standard test account) |
| Date | 2026-12-30 |
| MITRE ATT&CK | T1110.001 - Password Guessing (Brute Force) |
| Verdict | True Positive - benign (my own authorized test) |

## Lab setup

- My own Windows laptop
- Splunk Universal Forwarder sends Windows Security and System logs to Splunk Enterprise (port 9997)
- Logon auditing enabled for Success and Failure

## Simulation

I created a standard account called `labtest`, then ran `runas /user:labtest cmd` with a wrong password.

- **Run 1:** 5 wrong passwords, then the correct one
- **Run 2:** 5 wrong passwords only

## Detection rule

```
index=main source="WinEventLog:Security" EventCode=4625
| rex "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<TargetUser>[^\r\n]+)"
| bin _time span=5m
| stats count by _time TargetUser
| where count>=5
```

Tuning note: the first version used `\S+`, which cut account names at the first space. Changed it to `[^\r\n]+`.

It looks for 5 or more failed logons on the same account within 5 minutes. The alert runs every 5 minutes (`*/5 * * * *`) over the last 5 minutes.

I created the alert after Run 1, so I found Run 1 by running the search manually. Run 2 triggered the alert at 13:15.

## Timeline (UTC+3)

Search used:

```
index=main source="WinEventLog:Security" labtest (EventCode=4625 OR EventCode=4624)
| table _time EventCode
| sort _time
```

| Time | Event ID | Meaning |
|---|---|---|
| 12:55:05 | 4625 | Failed logon |
| 12:55:25 | 4625 | Failed logon |
| 12:55:34 | 4625 | Failed logon |
| 12:55:44 | 4625 | Failed logon |
| 12:55:47 | 4625 | Failed logon |
| 12:55:58 | 4624 | **Successful logon** |
| 13:11:08 | 4625 | Failed logon |
| 13:11:10 | 4625 | Failed logon |
| 13:11:14 | 4625 | Failed logon |
| 13:11:16 | 4625 | Failed logon |
| 13:11:20 | 4625 | Failed logon |
| 13:15:00 | - | Alert triggered |

## Analysis

- **Run 1** is the more serious one: a successful logon came about 10 seconds after the last failure. In a real environment this could mean the account was compromised. The events are Logon Type 2 (interactive).
- **Run 2** had 5 failures in about 12 seconds. I found no successful logon after it (checked until 13:27).

## Verdict

**True Positive:** the repeated failed logons really happened. It is **benign** because I did it myself as a test.

## What I would do in a real environment

1. Ask the account owner if they made these attempts.
2. Check where they came from and whether other accounts were targeted.
3. If it was not the owner: reset the password or disable the account, and escalate to L2 with the evidence.
4. If a logon succeeded after the failures: escalate immediately.

## Limitations and improvements

- Fixed 5-minute buckets can miss attempts that are split between two buckets.
- It can miss slow attacks, or password spraying (a few tries on many accounts).
- The rule does not show the source of the attempts. Adding source fields would help with remote attacks.
- An account lockout policy and MFA would reduce the risk.

## Setup check

The forwarder installer warned that non-admin users could write to its folder. I checked with `icacls`: only SYSTEM and Administrators have access.

## Evidence

### Triggered alert
![Triggered alert](triggered.png)

### Timeline
![Timeline](timeline.png)

### Alert settings
![Alert settings](alert.png)
