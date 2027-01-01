# SOC Alert Triage Lab

A home lab to practice SOC L1 work: detection, alert triage, investigation and reporting.

**Tools:** Splunk Enterprise, Splunk Universal Forwarder, Windows Event Logs, PowerShell

## How it works

Windows laptop → Universal Forwarder → Splunk Enterprise (port 9997) → Scheduled alerts → Investigation reports

## Cases

| Case | Event IDs | MITRE ATT&CK | Severity |
|---|---|---|---|
| [Brute force](brute-force/) | 4625, 4624 | T1110.001 | High |
| [New account added to Administrators](new-admin-account/) | 4720, 4732 | T1136.001, T1098 | High |
| [Encoded PowerShell command](suspicious-powershell/) | 4104 | T1059.001, T1027 | Medium |

## What I practiced

- Forwarding Windows logs to Splunk
- Writing detection rules in SPL and turning them into alerts
- Linking related events (new account and admin rights)
- Triage: True Positive or False Positive
- Containment and investigation reports

## Next

Repeat the same cases on Wazuh.

**Status:** Splunk phase complete.

This is a learning lab using harmless tests on my own device.
