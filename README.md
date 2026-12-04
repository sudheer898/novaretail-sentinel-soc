# NovaRetail: Cloud SOC Lab on Microsoft Sentinel

[![CI](https://github.com/sudheer898/novaretail-sentinel-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/sudheer898/novaretail-sentinel-soc/actions/workflows/ci.yml)
![Azure](https://img.shields.io/badge/Azure-Sentinel-0078D4?logo=microsoftazure&logoColor=white)
![IaC](https://img.shields.io/badge/IaC-Bicep-1f6feb)
![KQL](https://img.shields.io/badge/Detections-KQL-5c2d91)
![Python](https://img.shields.io/badge/ML-Python%20%7C%20scikit--learn-3776AB?logo=python&logoColor=white)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-10%20techniques-c0392b)
![License](https://img.shields.io/badge/license-MIT-green)

This is a complete **Detect & Respond** SOC built for *NovaRetail*, a fictional French retailer.
It deploys a small Azure environment and ships Windows, Linux and Microsoft Entra ID logs into
**Microsoft Sentinel**. It detects **10 MITRE ATT&CK techniques** with custom KQL, responds
automatically with two **Logic Apps playbooks**, and adds a **Python Isolation Forest** model that
scores sign-ins and feeds the anomalies back into Sentinel as an eleventh detection.

Everything is infrastructure as code. One script builds the whole lab and one command removes it.

> **Scope:** this is an isolated lab that you own. The attack-simulation step only checks the
> detections against your own VMs and test tenant. See [`attacks/README.md`](attacks/README.md).

---

## Contents

- [Highlights](#highlights)
- [Architecture](#architecture)
- [Detection coverage](#detection-coverage)
- [Automated response](#automated-response)
- [ML anomaly detection](#ml-anomaly-detection)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Documentation](#documentation)
- [Security and cost notes](#security-and-cost-notes)
- [Skills demonstrated](#skills-demonstrated)

## Highlights

- **End-to-end pipeline:** logs → detections → incidents → automated response → ML feedback loop.
- **11 analytics rules** (`R01`–`R11`) with ATT&CK tactic/technique mapping and entity mapping
  (IP, host, account), deployed as code from `.kql` files.
- **SOAR:** one playbook blocks an attacker IP on the NSG. The other contains a compromised user
  (disables the account and revokes sessions), but only **after an analyst approves**.
- **Least privilege by design:** the IP-blocking playbook has *Network Contributor* on the NSG only.
- **ML detection:** an unsupervised Isolation Forest over 8 behavioural sign-in features, with
  explainable "reasons" per alert. Results are sent to Sentinel through the Logs Ingestion API.
- **Reproducible:** Bicep for every resource, a one-command deploy, and CI that builds the
  templates and retrains the model on every push.

## Architecture

```mermaid
flowchart LR
    ATK["Lab attacker /<br/>internet scanners"] -->|RDP, SSH, spray| ENV

    subgraph ENV["NovaRetail Azure environment"]
        WIN["Windows Server VM<br/>Security events + Sysmon"]
        LNX["Ubuntu VM<br/>Syslog (auth)"]
        ENTRA["Microsoft Entra ID<br/>Sign-in + audit logs"]
    end

    ENV -->|Azure Monitor Agent + DCRs| LAW[("Log Analytics<br/>workspace")]
    LAW --> SENT["Microsoft Sentinel<br/>(Defender portal)"]
    SENT -->|R01–R11 scheduled rules| INC["Incidents"]
    INC --> AR["Automation rules<br/>AR1 · AR2 · AR3"]
    AR -->|AR1| PB1["pb-block-attacker-ip<br/>Deny rule on NSG"]
    AR -->|AR2| PB2["pb-contain-user<br/>approval → disable + revoke"]

    LAW -->|query SigninLogs| ML["Python ML<br/>Isolation Forest"]
    ML -->|Logs Ingestion API| CL[("SigninAnomaly_CL")]
    CL --> SENT
```

More detail: [`docs/01-architecture.md`](docs/01-architecture.md).

## Detection coverage

| Rule | Detection | ATT&CK technique | Tactic | Data source | Severity |
| --- | --- | --- | --- | --- | --- |
| [R01](detections/R01-rdp-bruteforce.kql) | RDP/SMB brute force | T1110.001 | Credential Access | SecurityEvent 4625 | Medium |
| [R02](detections/R02-bruteforce-then-success.kql) | Brute force → successful logon | T1110 + T1078 | Credential Access, Initial Access | 4625 → 4624 | High |
| [R03](detections/R03-ssh-bruteforce.kql) | SSH brute force | T1110.001 | Credential Access | Syslog | Medium |
| [R04](detections/R04-entra-password-spray.kql) | Entra ID password spray | T1110.003 | Credential Access | SigninLogs 50126 | High |
| [R05](detections/R05-local-account-created.kql) | Local account created | T1136.001 | Persistence | 4720 | Medium |
| [R06](detections/R06-added-to-local-admins.kql) | Added to local Administrators | T1098 | Privilege Escalation | 4732 | High |
| [R07](detections/R07-encoded-powershell.kql) | Encoded / hidden PowerShell | T1059.001 | Execution | 4688 | Medium |
| [R08](detections/R08-scheduled-task-created.kql) | Scheduled task created | T1053.005 | Persistence | 4698 | Low |
| [R09](detections/R09-defender-disabled.kql) | Defender protection disabled | T1562.001 | Defense Evasion | Defender 5001/5010/5012 | High |
| [R10](detections/R10-security-log-cleared.kql) | Security log cleared | T1070.001 | Defense Evasion | 1102 | High |
| [R11](detections/R11-ml-anomalous-signin.kql) | ML anomalous sign-in | T1078 | Initial Access | SigninAnomaly_CL | Medium |

Rule logic, thresholds and tuning notes: [`docs/04-detections.md`](docs/04-detections.md).

## Automated response

| Automation rule | Triggered by | Action |
| --- | --- | --- |
| **AR1** Brute-force response | R01, R02, R03 | Runs `pb-block-attacker-ip`, which adds an inbound **Deny** rule for each attacker IP to the NSG and comments on the incident. |
| **AR2** Identity containment | R04, R06, R11 | Runs `pb-contain-user`, which asks an analyst for approval and then **disables the user** and **revokes sessions** through Microsoft Graph. |
| **AR3** Triage hygiene | Every incident | Sets the status to *Active* and adds the `NovaRetail` tag. |

Details: [`docs/05-response-playbooks.md`](docs/05-response-playbooks.md).

## ML anomaly detection

An **Isolation Forest** scores each sign-in on eight behavioural features: hour of day, night,
weekend, new country for the user, new device for the user, failures in the previous hour,
distinct IPs that day, and success/failure. Each flagged sign-in gets plain-language reasons,
such as `new country (RU); new device/browser; off-hours (3:00)`.

Results on a 30-day synthetic baseline (~565 sign-ins, 9 injected attack sign-ins; seed 42):

| Metric | Value |
| --- | --- |
| Recall | **1.00**: every account takeover, spray and impossible-travel sign-in was flagged |
| Precision | 0.53 |
| F1 | 0.69 |

The false positives are mostly *cold-start* sign-ins: a user's first login has no history to
compare against. This is a known limitation, and the next improvement is to require a minimum
history before scoring. Full write-up: [`docs/06-ml-anomaly-detection.md`](docs/06-ml-anomaly-detection.md).

## Repository layout

```
novaretail-sentinel-soc/
├── infra/              Bicep: VNet/NSG, 2 VMs + Azure Monitor Agent, workspace, Sentinel, DCRs, ML table/DCE/DCR
│   └── modules/vm.bicep
├── detections/         R01–R11 .kql rules + soc.bicep (deploys them with ATT&CK + entity mapping)
├── playbooks/          Two Logic App ARM templates + automation-rules.bicep
├── scripts/            deploy.sh, setup-windows-vm.ps1, run-attacks.ps1, entra-spray-sim.py
├── ml/                 features.py, train.py, score_and_ingest.py, generate_data.py
├── attacks/            Detection-validation runbook + attack-log.csv (ground truth)
├── incident-reports/   Incident report template
└── docs/               Architecture, data sources, attack plan, detections, playbooks, ML, setup
```

## Quick start

```bash
az login
./scripts/deploy.sh                    # infra + rules + playbooks + automation rules
# RDP to the Windows VM and run scripts/setup-windows-vm.ps1 (audit policy + Sysmon)

cd ml && pip install -r requirements.txt
python train.py --model model.joblib   # train + evaluate on synthetic data
python score_and_ingest.py --source synthetic --model model.joblib            # dry run
python score_and_ingest.py --source synthetic --model model.joblib --ingest   # push to Sentinel
```

Tear down: `az group delete -n rg-novaretail-soc --yes --no-wait`

The full step-by-step guide is in [`docs/setup.md`](docs/setup.md).

## Documentation

| Doc | What it covers |
| --- | --- |
| [01 Architecture](docs/01-architecture.md) | Components, data flow, network design, identities |
| [02 Data sources](docs/02-data-sources.md) | Each log source, its table, and a check query |
| [03 Attack plan](docs/03-attack-plan.md) | Technique-by-technique validation with expected evidence |
| [04 Detections](docs/04-detections.md) | Rule logic, thresholds, false positives, tuning |
| [05 Response playbooks](docs/05-response-playbooks.md) | Automation rules, playbook flow, permissions |
| [06 ML anomaly detection](docs/06-ml-anomaly-detection.md) | Features, model, evaluation, limitations |
| [Setup guide](docs/setup.md) | Build the lab end to end |
| [IR template](incident-reports/IR-TEMPLATE.md) | Incident report format |

## Security and cost notes

- **No secrets in the repo.** The VM password is typed when you deploy, and tenant/subscription IDs
  are read from your `az login` session.
- The Linux VM deliberately leaves **SSH password authentication on**, and RDP/SSH may be exposed
  for a short honeypot window. Close the ports afterwards and never reuse a real password.
- New Sentinel workspaces run in the **Microsoft Defender portal**. The Azure-portal Sentinel
  experience retires on **31 March 2027**.
- Built to fit an **Azure for Students** credit. Set a budget alert first, stop the VMs when idle,
  and delete the resource group when you are done.

## Skills demonstrated

`Microsoft Sentinel` · `KQL` · `Detection engineering` · `MITRE ATT&CK` · `SOAR / Logic Apps` ·
`Azure Monitor Agent & DCRs` · `Microsoft Entra ID` · `Bicep / IaC` · `Bash & PowerShell` ·
`Python` · `scikit-learn` · `Anomaly detection` · `Incident response` · `Least-privilege design`

---

**Author:** Jogi Sudheer Reddy, MSc Data Science & Cybersecurity, ESAIP School of Engineering
· [GitHub @sudheer898](https://github.com/sudheer898)

Released under the [MIT License](LICENSE).
