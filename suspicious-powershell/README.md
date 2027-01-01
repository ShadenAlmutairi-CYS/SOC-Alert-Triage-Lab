# Case 03: Suspicious PowerShell - Encoded Command

## Summary

| Item | Value |
|---|---|
| Alert | Suspicious PowerShell - Encoded Command |
| Severity | Medium |
| Date | 2027-01-01 |
| MITRE ATT&CK | T1059.001 - PowerShell, T1027 - Obfuscated Files or Information |
| Verdict | True Positive - benign (my own harmless test) |

## Scenario

Attackers often use PowerShell because it is on every Windows machine, and they encode commands in Base64 to hide what the commands do.

## Setup

- Enabled PowerShell Script Block Logging (Event ID 4104) through the registry
- Added the PowerShell log to the forwarder's `inputs.conf` and restarted the forwarder

```
[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = main
```

## Simulation

```
$cmd = 'Write-Output "SOC-Lab test"'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $enc
```

## Detection rule

```
index=main source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104
| regex Message="(?i)powershell[^\r\n]*\s-e(c|n[a-z]*)?\s"
| table _time Message
```

It looks for PowerShell started with an encoded command, including short forms such as `-e`, `-ec` and `-enc`.

The alert runs every 5 minutes over the last 15 minutes and is throttled by `Message` for 1 hour. I set the severity to Medium because some admin tools use encoded commands for normal work.

## Timeline (UTC+3)

| Time | Event ID | Meaning |
|---|---|---|
| 15:47:24.411 | 4104 | PowerShell run with `-EncodedCommand` |
| 15:47:24.589 | 4104 | Decoded content logged: `Write-Output "SOC-Lab test"` |
| 15:55:01 | - | Alert triggered |

I saved the alert after running the simulation. Its 15-minute window still covered the event.

## Analysis

Script Block Logging recorded the decoded command, so the encoding did not hide it. The decoded command only prints a line of text. It does not download or change anything.

## Verdict

**True Positive:** PowerShell really was run with an encoded command. It is **benign** because it was my own harmless test.

## What I would do in a real environment

1. Read the decoded command (4104) and understand what it does.
2. Check who ran it, on which machine, and whether there is a work reason.
3. If it downloads or runs something suspicious: isolate the device, check the link and file reputation without opening the link, check whether it ran, and escalate to L2 with the evidence.

## Limitations and improvements

- The rule worked because I started the encoded command from PowerShell. If another program (for example cmd or a document macro) starts it, 4104 may only show the decoded content and the rule would miss it. Process creation logging (4688 with command line) or Sysmon would fix this.
- Attackers can hide commands in other ways without an encoded flag.
- Script Block Logging can record sensitive data, so access to these logs should be limited.

## Evidence

### Triggered alert
![Triggered alert](ps-triggered.png)

### Encoded and decoded events
![Encoded and decoded events](ps-decoded.png)

### Detection result
![Detection result](ps-detection.png)

### Alert settings
![Alert settings](ps-alert.png)
