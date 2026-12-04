// =============================================================================
// NovaRetail SOC Lab - Stage 2: Sentinel content
// Deploys the scheduled analytics rules from the .kql files in this folder.
// Scope: resource group (same as main.bicep). Run after main.bicep.
// =============================================================================

targetScope = 'resourceGroup'

@description('Log Analytics workspace name output by main.bicep.')
param workspaceName string

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// Rule catalogue. Query text is loaded from the sibling .kql files so the
// detection logic lives in one place and can be tested in the portal directly.
var rules = [
  {
    id: 'R01'
    displayName: 'R01 RDP/SMB brute force'
    description: '10+ failed logons (4625) from one IP against a host within 10 minutes.'
    severity: 'Medium'
    query: loadTextContent('R01-rdp-bruteforce.kql')
    frequency: 'PT10M'
    period: 'PT10M'
    tactics: [ 'CredentialAccess' ]
    techniques: [ 'T1110' ]
    entities: 'ipAndHost'
  }
  {
    id: 'R02'
    displayName: 'R02 Brute force followed by successful logon'
    description: 'Successful network/RDP logon (4624) from an IP+account that just had 10+ failures.'
    severity: 'High'
    query: loadTextContent('R02-bruteforce-then-success.kql')
    frequency: 'PT15M'
    period: 'PT1H'
    tactics: [ 'CredentialAccess', 'InitialAccess' ]
    techniques: [ 'T1110', 'T1078' ]
    entities: 'accountHostIp'
  }
  {
    id: 'R03'
    displayName: 'R03 SSH brute force'
    description: '10+ failed SSH authentications from one IP within 10 minutes.'
    severity: 'Medium'
    query: loadTextContent('R03-ssh-bruteforce.kql')
    frequency: 'PT10M'
    period: 'PT10M'
    tactics: [ 'CredentialAccess' ]
    techniques: [ 'T1110' ]
    entities: 'ipAndHost'
  }
  {
    id: 'R04'
    displayName: 'R04 Entra ID password spray'
    description: 'One IP fails sign-in (50126) against 5+ users within 30 minutes.'
    severity: 'High'
    query: loadTextContent('R04-entra-password-spray.kql')
    frequency: 'PT30M'
    period: 'PT30M'
    tactics: [ 'CredentialAccess' ]
    techniques: [ 'T1110' ]
    entities: 'ipOnly'
  }
  {
    id: 'R05'
    displayName: 'R05 New local account created'
    description: 'A local user account was created (4720).'
    severity: 'Medium'
    query: loadTextContent('R05-local-account-created.kql')
    frequency: 'PT15M'
    period: 'PT15M'
    tactics: [ 'Persistence' ]
    techniques: [ 'T1136' ]
    entities: 'accountAndHost'
  }
  {
    id: 'R06'
    displayName: 'R06 Account added to local Administrators'
    description: 'A member was added to BUILTIN\\Administrators (4732).'
    severity: 'High'
    query: loadTextContent('R06-added-to-local-admins.kql')
    frequency: 'PT15M'
    period: 'PT15M'
    tactics: [ 'PrivilegeEscalation' ]
    techniques: [ 'T1098' ]
    entities: 'accountAndHost'
  }
  {
    id: 'R07'
    displayName: 'R07 Encoded or hidden PowerShell'
    description: 'PowerShell launched with an encoded command or hidden window (4688).'
    severity: 'Medium'
    query: loadTextContent('R07-encoded-powershell.kql')
    frequency: 'PT15M'
    period: 'PT15M'
    tactics: [ 'Execution' ]
    techniques: [ 'T1059' ]
    entities: 'accountAndHost'
  }
  {
    id: 'R08'
    displayName: 'R08 Scheduled task created'
    description: 'A scheduled task was registered (4698).'
    severity: 'Low'
    query: loadTextContent('R08-scheduled-task-created.kql')
    frequency: 'PT15M'
    period: 'PT15M'
    tactics: [ 'Persistence' ]
    techniques: [ 'T1053' ]
    entities: 'accountAndHost'
  }
  {
    id: 'R09'
    displayName: 'R09 Defender protection disabled'
    description: 'Microsoft Defender real-time or scan protection was turned off (5001/5010/5012).'
    severity: 'High'
    query: loadTextContent('R09-defender-disabled.kql')
    frequency: 'PT15M'
    period: 'PT15M'
    tactics: [ 'DefenseEvasion' ]
    techniques: [ 'T1562' ]
    entities: 'hostOnly'
  }
  {
    id: 'R10'
    displayName: 'R10 Security event log cleared'
    description: 'The Windows Security log was cleared (1102).'
    severity: 'High'
    query: loadTextContent('R10-security-log-cleared.kql')
    frequency: 'PT15M'
    period: 'PT15M'
    tactics: [ 'DefenseEvasion' ]
    techniques: [ 'T1070' ]
    entities: 'accountAndHost'
  }
  {
    id: 'R11'
    displayName: 'R11 ML anomalous sign-in'
    description: 'Sign-in flagged as anomalous by the Isolation Forest model (SigninAnomaly_CL).'
    severity: 'Medium'
    query: loadTextContent('R11-ml-anomalous-signin.kql')
    frequency: 'PT1H'
    period: 'PT1H'
    tactics: [ 'InitialAccess' ]
    techniques: [ 'T1078' ]
    entities: 'accountAndIp'
  }
]

// Entity mapping presets keyed by the string on each rule above.
var entityMaps = {
  ipAndHost: [
    { entityType: 'IP', fieldMappings: [ { identifier: 'Address', columnName: 'IpAddress' } ] }
    { entityType: 'Host', fieldMappings: [ { identifier: 'HostName', columnName: 'Computer' } ] }
  ]
  ipOnly: [
    { entityType: 'IP', fieldMappings: [ { identifier: 'Address', columnName: 'IPAddress' } ] }
  ]
  accountHostIp: [
    { entityType: 'Account', fieldMappings: [ { identifier: 'Name', columnName: 'TargetAccount' } ] }
    { entityType: 'Host', fieldMappings: [ { identifier: 'HostName', columnName: 'Computer' } ] }
    { entityType: 'IP', fieldMappings: [ { identifier: 'Address', columnName: 'IpAddress' } ] }
  ]
  accountAndHost: [
    { entityType: 'Account', fieldMappings: [ { identifier: 'Name', columnName: 'SubjectAccount' } ] }
    { entityType: 'Host', fieldMappings: [ { identifier: 'HostName', columnName: 'Computer' } ] }
  ]
  accountAndIp: [
    { entityType: 'Account', fieldMappings: [ { identifier: 'FullName', columnName: 'UserPrincipalName' } ] }
    { entityType: 'IP', fieldMappings: [ { identifier: 'Address', columnName: 'IPAddress' } ] }
  ]
  hostOnly: [
    { entityType: 'Host', fieldMappings: [ { identifier: 'HostName', columnName: 'Computer' } ] }
  ]
}

resource analyticsRules 'Microsoft.SecurityInsights/alertRules@2024-03-01' = [
  for rule in rules: {
    name: guid(workspace.id, rule.id)
    scope: workspace
    kind: 'Scheduled'
    properties: {
      displayName: rule.displayName
      description: rule.description
      severity: rule.severity
      enabled: true
      query: rule.query
      queryFrequency: rule.frequency
      queryPeriod: rule.period
      triggerOperator: 'GreaterThan'
      triggerThreshold: 0
      suppressionEnabled: false
      suppressionDuration: 'PT1H'
      tactics: rule.tactics
      techniques: rule.techniques
      entityMappings: entityMaps[rule.entities]
      incidentConfiguration: {
        createIncident: true
        groupingConfiguration: {
          enabled: true
          reopenClosedIncident: false
          lookbackDuration: 'PT5H'
          matchingMethod: 'AllEntities'
        }
      }
    }
  }
]
