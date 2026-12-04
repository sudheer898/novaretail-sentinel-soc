#!/usr/bin/env bash
# =============================================================================
# NovaRetail SOC Lab - one-command deploy
# Deploys infra, Sentinel content, playbooks, and automation rules in order,
# then wires up role assignments. Idempotent: safe to re-run.
#
# Prereqs: az CLI logged in (az login), an Azure for Students subscription,
#          and a strong VM admin password you supply when prompted.
# =============================================================================
set -euo pipefail

RG="${RG:-rg-novaretail-soc}"
LOCATION="${LOCATION:-francecentral}"
PREFIX="${PREFIX:-nova}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> Subscription: $(az account show --query name -o tsv)"
read -r -s -p "VM admin password (16+ chars, letters+digits+symbol): " VM_PW; echo
DEPLOYER_OID="$(az ad signed-in-user show --query id -o tsv)"

echo "==> [1/5] Resource group $RG in $LOCATION"
az group create -n "$RG" -l "$LOCATION" -o none

echo "==> [2/5] Infrastructure (VNet, VMs, workspace, Sentinel, DCRs, ML table)"
INFRA="$(az deployment group create -g "$RG" \
  --template-file "$REPO_ROOT/infra/main.bicep" \
  --parameters prefix="$PREFIX" adminPassword="$VM_PW" deployerObjectId="$DEPLOYER_OID" location="$LOCATION" \
  --query properties.outputs -o json)"

WS_NAME="$(echo "$INFRA" | jq -r .workspaceName.value)"
NSG_NAME="$(echo "$INFRA" | jq -r .nsgName.value)"
NSG_ID="$(az network nsg show -g "$RG" -n "$NSG_NAME" --query id -o tsv)"
echo "    workspace=$WS_NAME"
echo "    ML endpoint=$(echo "$INFRA" | jq -r .mlIngestionEndpoint.value)"

echo "==> [3/5] Analytics rules (R01-R11)"
az deployment group create -g "$RG" \
  --template-file "$REPO_ROOT/detections/soc.bicep" \
  --parameters workspaceName="$WS_NAME" -o none

echo "==> [4/5] Playbooks"
read -r -p "Approver email for pb-contain-user: " APPROVER
az deployment group create -g "$RG" \
  --template-file "$REPO_ROOT/playbooks/pb-block-attacker-ip.json" \
  --parameters NsgResourceId="$NSG_ID" -o none
az deployment group create -g "$RG" \
  --template-file "$REPO_ROOT/playbooks/pb-contain-user.json" \
  --parameters ApproverEmail="$APPROVER" -o none

BLOCK_ID="$(az resource show -g "$RG" --resource-type Microsoft.Logic/workflows -n pb-block-attacker-ip --query id -o tsv)"
CONTAIN_ID="$(az resource show -g "$RG" --resource-type Microsoft.Logic/workflows -n pb-contain-user --query id -o tsv)"
BLOCK_MI="$(az resource show --ids "$BLOCK_ID" --query identity.principalId -o tsv)"

echo "    granting pb-block-attacker-ip rights on the NSG only (Network Contributor)"
az role assignment create --assignee-object-id "$BLOCK_MI" --assignee-principal-type ServicePrincipal \
  --role "Network Contributor" --scope "$NSG_ID" -o none

echo "==> [5/5] Automation rules"
az deployment group create -g "$RG" \
  --template-file "$REPO_ROOT/playbooks/automation-rules.bicep" \
  --parameters workspaceName="$WS_NAME" blockIpPlaybookId="$BLOCK_ID" containUserPlaybookId="$CONTAIN_ID" -o none

echo
echo "Done. Next steps:"
echo "  1. RDP to the Windows VM and run scripts/setup-windows-vm.ps1 (audit policy + Sysmon)."
echo "  2. Grant pb-contain-user's managed identity the Graph permissions in docs/setup.md."
echo "  3. Save these for the ML pipeline:"
echo "       export DCE_ENDPOINT=$(echo "$INFRA" | jq -r .mlIngestionEndpoint.value)"
echo "       export DCR_IMMUTABLE=$(echo "$INFRA" | jq -r .mlDcrImmutableId.value)"
echo "       export WORKSPACE_ID=$(echo "$INFRA" | jq -r .workspaceCustomerId.value)"
