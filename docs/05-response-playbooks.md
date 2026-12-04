# Automated response (SOAR)

Response is built in two layers. **Automation rules** decide *when* to act, and **Logic Apps
playbooks** decide *what* to do. Both are deployed as code by `scripts/deploy.sh`.

## Automation rules (`playbooks/automation-rules.bicep`)

| Order | Rule | Condition | Action |
| --- | --- | --- | --- |
| 1 | **AR1** Brute-force response | Incident created by R01, R02 or R03 | Run `pb-block-attacker-ip` |
| 2 | **AR2** Identity containment | Incident created by R04, R06 or R11 | Run `pb-contain-user` |
| 3 | **AR3** Triage hygiene | Every new incident | Set status to *Active*, add the `NovaRetail` tag |

## `pb-block-attacker-ip` (network containment)

```mermaid
flowchart LR
    T["Sentinel incident trigger"] --> E["Get IP entities"]
    E --> L{"For each IP"}
    L --> N["Add inbound Deny rule<br/>to the NSG"]
    N --> C["Comment on incident"]
```

- **Runs automatically.** Blocking an attacker IP is low-risk and easy to undo.
- **Permissions:** the system-assigned managed identity gets **Network Contributor on the NSG
  only**. It cannot change anything else in the subscription.
- **To undo:** delete the deny rule from the NSG.

## `pb-contain-user` (identity containment)

```mermaid
flowchart LR
    T["Sentinel incident trigger"] --> E["Get account entities"]
    E --> L{"For each account"}
    L --> A["Email approval<br/>to analyst"]
    A -->|Approve| D["Disable user"] --> R["Revoke sign-in sessions"] --> C1["Comment: contained"]
    A -->|Reject| C2["Comment: ignored by analyst"]
```

- **Human in the loop.** Disabling an account stops someone from working, so the playbook sends an
  approval email (Office 365 connector) to the address entered during deployment, and acts only
  if the analyst approves.
- **Actions:** sets `accountEnabled = false`, then calls `revokeSignInSessions` so tokens that are
  already issued stop working.
- **Scope:** lab tenant only. In a real tenant, limit this to an administrative unit.

## One-time setup

1. **Playbook permissions for Sentinel.** In the Defender portal, open *Sentinel → Settings →
   Playbook permissions* and select the lab resource group. This grants the Sentinel service
   *Microsoft Sentinel Automation Contributor*, which automation rules need in order to run playbooks.
2. **Authorise the API connections.** Open each playbook's connections (Sentinel, Office 365,
   Entra ID) once in the portal and sign in.
3. **Containment rights.** Give `pb-contain-user` the rights it needs to disable users and revoke
   sessions (see [setup.md, step 3](setup.md#3-grant-the-containment-playbook-its-graph-permissions)).

## Testing

- Trigger R01 or R03 (see the [attack plan](03-attack-plan.md)). A deny rule for the source IP
  should appear on the NSG, and the incident should have a comment from the playbook.
- Trigger R04 with `scripts/entra-spray-sim.py`. The approver should receive an email. Reject it
  the first time to test that branch, then approve it on a later run.
