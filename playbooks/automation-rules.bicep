// =============================================================================
// NovaRetail SOC Lab - automation rules
// Wire incidents from specific analytics rules to the two playbooks.
// Run after main.bicep, soc.bicep, and both playbook ARM deployments.
// =============================================================================

targetScope = 'resourceGroup'

@description('Workspace name output by main.bicep.')
param workspaceName string

@description('Resource id of pb-block-attacker-ip (Microsoft.Logic/workflows).')
param blockIpPlaybookId string

@description('Resource id of pb-contain-user (Microsoft.Logic/workflows).')
param containUserPlaybookId string

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// Analytics-rule resource ids, keyed by code, matching guid(workspace.id,'Rxx') in soc.bicep.
var ruleCodes = [ 'R01', 'R02', 'R03', 'R04', 'R05', 'R06', 'R07', 'R08', 'R09', 'R10', 'R11' ]
var ruleId = toObject(ruleCodes, c => c, c => resourceId('Microsoft.SecurityInsights/alertRules', workspaceName, guid(workspace.id, c)))

resource arBruteForce 'Microsoft.SecurityInsights/automationRules@2024-03-01' = {
  name: guid(workspace.id, 'ar-bruteforce-response')
  scope: workspace
  properties: {
    displayName: 'AR1 Brute-force response - block IP'
    order: 1
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'IncidentRelatedAnalyticRuleIds'
            operator: 'Contains'
            propertyValues: [
              ruleId['R01']
              ruleId['R02']
              ruleId['R03']
            ]
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: blockIpPlaybookId
          tenantId: tenant().tenantId
        }
      }
    ]
  }
}

resource arContain 'Microsoft.SecurityInsights/automationRules@2024-03-01' = {
  name: guid(workspace.id, 'ar-identity-containment')
  scope: workspace
  properties: {
    displayName: 'AR2 Identity containment - contain user'
    order: 2
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'IncidentRelatedAnalyticRuleIds'
            operator: 'Contains'
            propertyValues: [
              ruleId['R04']
              ruleId['R06']
              ruleId['R11']
            ]
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: containUserPlaybookId
          tenantId: tenant().tenantId
        }
      }
    ]
  }
}

resource arHygiene 'Microsoft.SecurityInsights/automationRules@2024-03-01' = {
  name: guid(workspace.id, 'ar-triage-hygiene')
  scope: workspace
  properties: {
    displayName: 'AR3 Triage hygiene - tag and activate'
    order: 3
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: []
    }
    actions: [
      {
        order: 1
        actionType: 'ModifyProperties'
        actionConfiguration: {
          status: 'Active'
          labels: [
            { labelName: 'NovaRetail' }
          ]
        }
      }
    ]
  }
}
