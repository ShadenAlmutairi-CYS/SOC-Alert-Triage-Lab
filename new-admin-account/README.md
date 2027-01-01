# Case 02: New Account Added to Administrators

## Summary

| Item | Value |
|---|---|
| Alert | New Account Added to Administrators |
| Severity | High |
| Account | `svc_backup` |
| Date | 2027-01-01 |
| MITRE ATT&CK | T1136.001 - Create Account: Local Account, T1098 - Account Manipulation |
| Verdict | True Positive - benign (my own authorized test) |

## Scenario

An attacker who gets into a machine may create a new account and give it admin rights, to keep access (persistence). I used the name `svc_backup` because it looks like a system account.

## Setup

Audit settings "User Account Management" and "Security Group Management" are set to Success (checked with `auditpol`).

## Simulation

```
net user svc_backup * /add
net localgroup administrators svc_backup /add
```

## Detection rule

```
index=main source="WinEventLog:Security" (EventCode=4720 OR EventCode=4732)
| rex "(?:New Account|Member):\s+Security ID:\s+(?<SID>[^\r\n]+)"
| rex "(?s)New Account:.*?Account Name:\s+(?<NewUser>[^\r\n]+)"
| rex "Group Name:\s+(?<GroupName>[^\r\n]+)"
| stats min(_time) as _time values(NewUser) as NewUser values(GroupName) as Groups values(EventCode) as Events by SID
| search NewUser=* Groups=Administrators
| table _time NewUser Groups Events
```

The rule links the events by the account SID, so it alerts only when a **newly created** account is added to **Administrators**.

The alert runs every 5 minutes over the last 15 minutes. It is throttled per `NewUser` for 1 hour: the same account does not alert again, but a different account still does.

## Timeline (UTC+3)

| Time | Event ID | Meaning |
|---|---|---|
| 15:16:11 | 4720 | Account `svc_backup` created |
| 15:16:11 | 4732 | Added to Users (automatic) |
| 15:16:50 | 4732 | **Added to Administrators** |
| 15:30:01 | - | Alert triggered |
| 15:30:39 | 4725 | Account disabled (containment) |
| 15:38:16 | 4733 | Removed from Administrators (containment) |

I saved the alert after running the simulation. Its 15-minute window still covered the events.

## Analysis

Not every 4732 is dangerous. A new account is added to `Users` automatically. The important event is the addition to `Administrators`, about 39 seconds after the account was created.

## Verdict

**True Positive:** a new account was really created and given admin rights. It is **benign** because I did it as a test.

## What I would do in a real environment

1. Find out who created the account (Subject fields in 4720) and whether there is an approved request.
2. Check whether the new account has logged on (4624) and what it did.
3. Contain it: disable the account and remove it from Administrators. Do not delete it until the investigation ends.
4. Investigate the account that created it, as it may be compromised, and escalate to L2.

## Limitations and improvements

- It can miss a case where admin rights are added long after the account is created (outside the 15-minute window), or given to an old account. A second rule for any addition to Administrators would cover this.
- It depends on the English event text. Matching the group SID (S-1-5-32-544) would be more reliable than the group name.
- It does not show who created the account. Adding that field would speed up triage.

## Cleanup

After collecting the evidence, I deleted the test account.

## Evidence

### Triggered alert
![Triggered alert](admin-triggered.png)

### Detection result
![Detection result](admin-detection.png)

### Alert settings
![Alert settings](admin-alert.png)

### Containment events
![Containment events](admin-containment.png)
