# Attack plan and expected evidence

Run one technique at a time, wait ~15 minutes between techniques so incidents
stay separable, and record every run in `attacks/attack-log.csv`.

| # | Technique (ATT&CK) | Rule | How to run | Expected evidence |
| --- | --- | --- | --- | --- |
| 1 | T1110.001 Brute force (RDP) | R01 | Open 3389; real scanners, or `hydra` from Kali | Many 4625 from one IP |
| 2 | T1110.001 Brute force (SSH) | R03 | Open 22; real scanners, or `hydra` | "Failed password" in `Syslog` |
| 3 | T1110.003 Password spray (Entra) | R04 | `scripts/entra-spray-sim.py` | 50126 across 5 users in `SigninLogs` |
| 4 | T1078 Valid account after brute force | R02 | Correct login after failures | 4624 after 4625, same IP+account |
| 5 | T1136.001 Create local account | R05 | Atomic T1136.001 | 4720 |
| 6 | T1098 Add to Administrators | R06 | Atomic T1098 | 4732, target SID S-1-5-32-544 |
| 7 | T1059.001 Encoded PowerShell | R07 | Atomic T1059.001 | 4688 / Sysmon 1 with encoded command |
| 8 | T1053.005 Scheduled task | R08 | Atomic T1053.005 | 4698 |
| 9 | T1562.001 Disable Defender | R09 | Atomic T1562.001 | Defender 5001 |
| 10 | T1070.001 Clear event logs | R10 | Atomic T1070.001 | 1102 |

Technique 4 reuses the failures from technique 1/2, so run it right after.
Defender may block some Atomic tests — that is itself a finding; note it and use
Defender's own alert as evidence.
