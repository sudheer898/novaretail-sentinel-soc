# Architecture

## Scenario

*NovaRetail* is a fictional French retailer with a small Azure footprint: one Windows Server and
one Ubuntu server, with staff who sign in through Microsoft Entra ID. The SOC's job is to
**detect** credential attacks, persistence and defence evasion on those assets, **respond**
automatically where it is safe to, and keep a human in charge of anything that affects a user
account.

## Components

| Layer | Resource | Defined in |
| --- | --- | --- |
| Network | VNet + subnet, NSG (`allow-rdp` 3389, `allow-ssh` 22, source set by `managementSourcePrefix`), Standard public IPs | `infra/main.bicep` |
| Compute | `vm-<prefix>-win01` (Windows Server 2022) and the Ubuntu 24.04 VM, `Standard_B2s`, automatic shutdown at 23:00 | `infra/modules/vm.bicep` |
| Collection | Azure Monitor Agent on both VMs; DCR `dcr-<prefix>-windows` (Security events, Sysmon, Defender) and `dcr-<prefix>-linux` (auth/authpriv syslog) | `infra/main.bicep` |
| SIEM | Log Analytics workspace (PerGB2018, 30-day retention) + Microsoft Sentinel onboarding | `infra/main.bicep` |
| Identity logs | Entra ID and Azure Activity connectors (enabled in the portal) | `docs/02-data-sources.md` |
| Detection | 11 scheduled analytics rules, loaded from `.kql` files | `detections/soc.bicep` |
| Response | 2 Logic Apps playbooks + 3 automation rules | `playbooks/` |
| ML | Custom table `SigninAnomaly_CL`, Data Collection Endpoint and DCR for the Logs Ingestion API; Python pipeline | `infra/main.bicep`, `ml/` |

## Data flow

```mermaid
sequenceDiagram
    participant A as Attacker (lab)
    participant VM as VMs / Entra ID
    participant LA as Log Analytics
    participant S as Sentinel
    participant P as Playbooks
    participant M as ML pipeline

    A->>VM: brute force, spray, Atomic tests
    VM->>LA: events via AMA + DCRs, Entra connector
    S->>LA: scheduled KQL (R01–R10)
    S->>S: create incident (entities: IP, host, account)
    S->>P: automation rule runs playbook
    P->>VM: NSG deny rule / disable user (after approval)
    M->>LA: query SigninLogs
    M->>LA: write anomalies to SigninAnomaly_CL
    S->>LA: R11 reads SigninAnomaly_CL
```

## Deployment stages

`scripts/deploy.sh` runs these in order. Each stage is idempotent, so the script is safe to re-run:

1. Resource group
2. `infra/main.bicep`: network, VMs, workspace, Sentinel, DCRs, ML ingestion resources
3. `detections/soc.bicep`: analytics rules R01–R11
4. Playbook ARM templates
5. `playbooks/automation-rules.bicep` + role assignment (Network Contributor on the NSG only)

## Identities and permissions

| Identity | Permission | Why |
| --- | --- | --- |
| `pb-block-attacker-ip` managed identity | Network Contributor, **scoped to the NSG** | Add deny rules, and nothing else |
| `pb-contain-user` | Rights to disable users and revoke sessions in the **lab tenant only** | Identity containment after approval |
| Deployer (`deployerObjectId`) | Monitoring Metrics Publisher on the ML DCR | Lets `score_and_ingest.py` write to `SigninAnomaly_CL` |
| Microsoft Sentinel service | Microsoft Sentinel Automation Contributor on the playbooks' resource group (a one-time grant in the portal, see [05](05-response-playbooks.md#one-time-setup)) | Lets automation rules run playbooks |

## Design decisions

- **Defender portal first.** New Sentinel workspaces open in the Microsoft Defender portal, and the
  Azure-portal experience retires on 31 March 2027.
- **Honeypot exposure on purpose.** RDP/SSH can be opened to the internet for a short window to
  collect real brute-force traffic. `managementSourcePrefix` locks them down again.
- **Human-in-the-loop for identity actions.** Blocking an IP is low-risk and reversible, so it runs
  automatically. Disabling a user can stop someone from working, so an analyst must approve it.
- **Detections as files.** Every rule lives in its own `.kql` file, so you can paste it into the
  portal, review it in a pull request and deploy it with `loadTextContent()`.
