# Setup guide

End-to-end build order. Budget roughly a weekend for the first pass. Stop your
VMs when you are not using them.

## 0. Prerequisites

- An **Azure for Students** subscription (no credit card) created with your
  school email, or any subscription where you can create resources.
- Tools on your machine: `az` CLI, `jq`, PowerShell (for the VM scripts),
  Python 3.10+.
- A **budget alert** in Cost Management at 50% and 80% of your credit — set this
  first.

## 1. Deploy

```bash
az login
cd novaretail-sentinel-soc
RG=rg-novaretail-soc LOCATION=francecentral ./scripts/deploy.sh
```

The script deploys infrastructure, the 11 analytics rules, both playbooks, and
the automation rules, then grants `pb-block-attacker-ip` the **Network
Contributor** role **scoped to the NSG only** (least privilege). It prints the
three environment variables the ML pipeline needs.

> New Sentinel workspaces open in the **Microsoft Defender portal**
> (security.microsoft.com), which is where you do day-to-day SOC work. Microsoft
> retires the Azure-portal Sentinel experience on **31 March 2027**, so building
> in the Defender portal is the current, employer-relevant skill.

## 2. Turn on Windows logging

RDP to `vm-nova-win01` and run, elevated:

```powershell
powershell -ExecutionPolicy Bypass -File setup-windows-vm.ps1
```

This enables the audit subcategories and command-line logging that R05–R10 need,
and installs Sysmon with the SwiftOnSecurity config.

## 3. Grant the containment playbook its Graph permissions

`pb-contain-user` uses a system-assigned managed identity to disable a user and
revoke sessions. Grant that identity the Microsoft Graph application permissions
`User.ReadWrite.All` and `User.RevokeSessions.All` (or, more tightly, a custom
role) via:

```bash
# principalId is printed by the playbook deployment output (managedIdentityPrincipalId)
az ad app permission admin-consent ...   # see Microsoft Learn: grant Graph perms to a managed identity
```

Keep this to the lab tenant; in a real tenant you would scope it to an
administrative unit.

## 4. Confirm logs are arriving

In the Defender portal → Sentinel → Logs, run each check query from
`docs/02-data-sources.md`. Allow 10–20 minutes on first connection.

## 5. Run the detection validation

Follow `attacks/README.md` and `docs/03-attack-plan.md`. Confirm each rule
raises an incident and that AR1/AR2/AR3 fire.

## 6. Run the ML pipeline

```bash
cd ml
pip install -r requirements.txt
python generate_data.py --out signins.csv      # or pull real SigninLogs
python train.py --data signins.csv --model model.joblib
export DCE_ENDPOINT=... DCR_IMMUTABLE=... DCR_STREAM=Custom-SigninAnomaly
python score_and_ingest.py --source synthetic --ingest
```

R11 then raises incidents from the anomalies landing in `SigninAnomaly_CL`.

## 7. Tear down

```bash
az group delete -n rg-novaretail-soc --yes --no-wait
```

Also delete the Entra test users and the playbook app permissions. Check Cost
Management the next day to confirm spending stopped. Export your rules,
playbooks, workbook and screenshots **before** deleting.
