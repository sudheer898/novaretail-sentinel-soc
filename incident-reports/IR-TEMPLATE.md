# IR-00X — <short title>

- **Analyst:** Jogi Sudheer Reddy
- **Date (UTC):** YYYY-MM-DD
- **Severity:** Low / Medium / High
- **Sentinel incident:** <id / link>
- **Status:** True positive / False positive / Benign true positive

## Executive summary

Three sentences a manager can read: what happened, what the impact was, what was
done.

## Timeline (UTC)

| Time | Event | Source | Evidence |
| --- | --- | --- | --- |
| 02:01 | 40 failed RDP logons from 45.137.21.9 | SecurityEvent 4625 | R01 incident |
| 02:06 | Successful logon, same IP + account | SecurityEvent 4624 | R02 incident |
| 02:06 | pb-block-attacker-ip added Deny rule | Logic App run | incident comment |

## Indicators of compromise

- IPs:
- Accounts:
- Hosts:
- Commands / processes:
- File hashes (if any):

## MITRE ATT&CK

| Tactic | Technique | Where observed |
| --- | --- | --- |
| Credential Access | T1110.001 | R01/R02 |

## Root cause and impact

What allowed it, and what was (or would have been) affected.

## Response actions

- Automatic (playbook):
- Manual:

## Recommendations

- e.g. enforce MFA, remove RDP from the internet, add Conditional Access, Just-in-Time VM access.

## Appendix — queries used

```kql
// paste the hunting/investigation KQL you actually ran
```
