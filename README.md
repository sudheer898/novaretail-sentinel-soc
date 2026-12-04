# NovaRetail — Cloud SOC Lab on Microsoft Sentinel

A working **Detect & Respond** SOC built for a fictional retailer, *NovaRetail*.
It deploys a small Azure environment, ingests Windows / Linux / Entra ID logs
into **Microsoft Sentinel**, detects 10 MITRE ATT&CK techniques with custom KQL,
responds automatically with two **Logic Apps playbooks**, and adds a **Python
Isolation Forest** model that scores sign-ins and feeds anomalies back into
Sentinel.

Everything is infrastructure-as-code: one script stands the whole lab up and one
command tears it down.

> **Scope.** This is an isolated lab you own. The attack-simulation step only
> validates detections against your own VMs and test tenant — see
> [`attacks/README.md`](attacks/README.md).

## Architecture

```
Internet / lab attacker
        │ attacks
        ▼
NovaRetail Azure env ── logs ──▶ Log Analytics ──┐           ┌─▶ Python ML (Isolation Forest)
  Windows + Sysmon                 workspace       │  query    │     scores back to
  Ubuntu (syslog)                      │           └───────────┘     SigninAnomaly_CL
  Microsoft Entra ID                   │ scheduled detections
                                       ▼
                        Microsoft Sentinel (Defender portal)
                     Analytics rules R01–R11 ──▶ Incidents ──▶ Automation rules
                                                                    │ run playbooks
                                           ┌────────────────────────┴───────────────┐
                                           ▼                                         ▼
                               pb-block-attacker-ip                         pb-contain-user
                               (Deny rule on the NSG)                 (approval → disable user)
```

## What's in the repo

| Folder | Contents |
| --- | --- |
| `infra/` | Bicep: VNet/NSG, two VMs with Azure Monitor Agent, workspace, Sentinel onboarding, DCRs, and the ML custom table + DCE + DCR. |
| `detections/` | 11 KQL rules (`R01`–`R11`) and `soc.bicep` that deploys them with ATT&CK mapping and entity mapping. |
| `playbooks/` | Two Logic App ARM templates and `automation-rules.bicep` wiring incidents to them. |
| `scripts/` | `deploy.sh` (one-command build), `setup-windows-vm.ps1` (audit policy + Sysmon), `run-attacks.ps1` (Atomic Red Team runner), `entra-spray-sim.py`. |
| `ml/` | Feature engineering, training, evaluation, and the score-and-ingest pipeline. Runs offline on synthetic data or against real `SigninLogs`. |
| `attacks/` | Detection-validation runbook and the attack-log ground truth. |
| `docs/` | Setup guide, data sources, attack plan. |
| `incident-reports/` | Report template; fill in three from your own runs. |

## Detection coverage

| Rule | Technique | Tactic | Data |
| --- | --- | --- | --- |
| R01 | T1110.001 | Credential Access | SecurityEvent 4625 |
| R02 | T1110 + T1078 | Credential Access / Initial Access | 4625 → 4624 |
| R03 | T1110.001 | Credential Access | Syslog |
| R04 | T1110.003 | Credential Access | SigninLogs 50126 |
| R05 | T1136.001 | Persistence | 4720 |
| R06 | T1098 | Privilege Escalation | 4732 |
| R07 | T1059.001 | Execution | 4688 |
| R08 | T1053.005 | Persistence | 4698 |
| R09 | T1562.001 | Defense Evasion | Defender 5001 |
| R10 | T1070.001 | Defense Evasion | 1102 |
| R11 | T1078 | Initial Access | SigninAnomaly_CL (ML) |

## Quick start

```bash
az login
./scripts/deploy.sh                     # infra + rules + playbooks + automation
# RDP to the Windows VM and run scripts/setup-windows-vm.ps1
cd ml && pip install -r requirements.txt
python train.py --model model.joblib    # trains + evaluates on synthetic data
python score_and_ingest.py --source synthetic   # dry run; add --ingest to push to Sentinel
```

Full steps in [`docs/setup.md`](docs/setup.md). Tear down with
`az group delete -n rg-novaretail-soc --yes`.

## ML model results (synthetic baseline)

Isolation Forest on eight behavioural features (hour, night/weekend, new
country/device for the user, failures in the prior hour, distinct IPs that day,
success/failure). On a 30-day synthetic baseline with 9 injected anomalies:

- **Recall 1.0** — every injected takeover/spray/impossible-travel sign-in was flagged.
- **Precision ~0.5** — expected for an unsupervised model on a tiny tenant; the
  false positives are mostly *cold-start* sign-ins (a user's first-ever login has
  no history). Documented as a known limitation, with min-history filtering as the
  obvious next improvement.

Retrain and re-evaluate with `python train.py`; metrics are written to
`ml/metrics.json`.

## Notes for reviewers

- New Sentinel workspaces run in the **Microsoft Defender portal**; the Azure
  portal experience retires **31 March 2027**.
- `pb-block-attacker-ip` gets **Network Contributor scoped to the NSG only**;
  `pb-contain-user` requires **human approval** before disabling any account.
- No secrets, tenant IDs, or subscription IDs are committed. Supply them at
  deploy time.

---

Built by **Jogi Sudheer Reddy** — MSc Data Science & Cybersecurity, ESAIP.
