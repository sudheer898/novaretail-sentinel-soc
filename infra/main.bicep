// =============================================================================
// NovaRetail SOC Lab - Stage 1: infrastructure
// Deploys: VNet + NSG, Windows and Ubuntu VMs (with Azure Monitor Agent),
// Log Analytics workspace, Microsoft Sentinel onboarding, Data Collection Rules,
// and the custom table + DCE + DCR used by the ML anomaly pipeline.
// Scope: resource group
// =============================================================================

targetScope = 'resourceGroup'

@description('Azure region. Use one allowed by your Azure for Students subscription.')
param location string = resourceGroup().location

@description('Short prefix used in resource names.')
@maxLength(10)
param prefix string = 'nova'

@description('Local admin user name for both VMs.')
param adminUsername string = 'novaadmin'

@description('Local admin password for both VMs. Use a long random password (16+ chars).')
@secure()
@minLength(16)
param adminPassword string

@description('Source allowed to reach RDP (3389) and SSH (22). "*" exposes the VMs to the internet to collect real brute-force attacks (honeypot mode). Use your own public IP in CIDR form (e.g. 203.0.113.10/32) to lock it down.')
param managementSourcePrefix string = '*'

@description('VM size for both VMs.')
param vmSize string = 'Standard_B2s'

@description('Daily auto-shutdown time (HHmm) in the time zone below.')
param shutdownTime string = '2300'

@description('Windows time zone id for auto-shutdown.')
param shutdownTimeZone string = 'Romance Standard Time'

@description('Object id of the person running the deployment. Granted rights to send ML scores into the workspace. Get it with: az ad signed-in-user show --query id -o tsv')
param deployerObjectId string

@description('Log Analytics retention in days.')
@minValue(30)
@maxValue(90)
param retentionDays int = 30

var workspaceName = 'law-${prefix}-soc'
var vnetName = 'vnet-${prefix}'
var subnetName = 'snet-servers'
var nsgName = 'nsg-${prefix}-servers'
var winVmName = 'vm-${prefix}-win01'
var lnxVmName = 'vm-${prefix}-lnx01'
var tags = {
  project: 'novaretail-sentinel-soc'
  environment: 'lab'
}

// -----------------------------------------------------------------------------
// Log Analytics + Microsoft Sentinel
// -----------------------------------------------------------------------------
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionDays
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  name: 'default'
  scope: workspace
  properties: {}
}

// -----------------------------------------------------------------------------
// Network
// -----------------------------------------------------------------------------
resource nsg 'Microsoft.Network/networkSecurityGroups@2023-09-01' = {
  name: nsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'allow-rdp'
        properties: {
          priority: 1000
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: managementSourcePrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '3389'
        }
      }
      {
        name: 'allow-ssh'
        properties: {
          priority: 1010
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: managementSourcePrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.10.0.0/16'
      ]
    }
    subnets: [
      {
        name: subnetName
        properties: {
          addressPrefix: '10.10.1.0/24'
          networkSecurityGroup: {
            id: nsg.id
          }
        }
      }
    ]
  }
}

var subnetId = '${vnet.id}/subnets/${subnetName}'

// -----------------------------------------------------------------------------
// VMs (module used twice)
// -----------------------------------------------------------------------------
module winVm 'modules/vm.bicep' = {
  name: 'deploy-${winVmName}'
  params: {
    name: winVmName
    location: location
    tags: tags
    osType: 'Windows'
    vmSize: vmSize
    subnetId: subnetId
    adminUsername: adminUsername
    adminPassword: adminPassword
    shutdownTime: shutdownTime
    shutdownTimeZone: shutdownTimeZone
  }
}

module lnxVm 'modules/vm.bicep' = {
  name: 'deploy-${lnxVmName}'
  params: {
    name: lnxVmName
    location: location
    tags: tags
    osType: 'Linux'
    vmSize: vmSize
    subnetId: subnetId
    adminUsername: adminUsername
    adminPassword: adminPassword
    shutdownTime: shutdownTime
    shutdownTimeZone: shutdownTimeZone
  }
}

// -----------------------------------------------------------------------------
// Data Collection Rules (Azure Monitor Agent)
// -----------------------------------------------------------------------------
resource dcrWindows 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-${prefix}-windows'
  location: location
  tags: tags
  kind: 'Windows'
  properties: {
    description: 'Windows Security events (SecurityEvent) plus Sysmon and Defender operational logs (Event).'
    dataSources: {
      windowsEventLogs: [
        {
          name: 'securityEvents'
          streams: [
            'Microsoft-SecurityEvent'
          ]
          xPathQueries: [
            'Security!*'
          ]
        }
        {
          name: 'sysmonDefenderSystem'
          streams: [
            'Microsoft-Event'
          ]
          xPathQueries: [
            'Microsoft-Windows-Sysmon/Operational!*'
            'Microsoft-Windows-Windows Defender/Operational!*'
            'System!*[System[(Level=1 or Level=2 or Level=3)]]'
          ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'law'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-SecurityEvent'
        ]
        destinations: [
          'law'
        ]
      }
      {
        streams: [
          'Microsoft-Event'
        ]
        destinations: [
          'law'
        ]
      }
    ]
  }
  dependsOn: [
    sentinel // SecurityEvent stream needs the Sentinel solution on the workspace
  ]
}

resource dcrLinux 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-${prefix}-linux'
  location: location
  tags: tags
  kind: 'Linux'
  properties: {
    description: 'Linux authentication logs (Syslog auth and authpriv).'
    dataSources: {
      syslog: [
        {
          name: 'authLogs'
          streams: [
            'Microsoft-Syslog'
          ]
          facilityNames: [
            'auth'
            'authpriv'
          ]
          logLevels: [
            'Debug'
            'Info'
            'Notice'
            'Warning'
            'Error'
            'Critical'
            'Alert'
            'Emergency'
          ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'law'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-Syslog'
        ]
        destinations: [
          'law'
        ]
      }
    ]
  }
}

resource winVmRef 'Microsoft.Compute/virtualMachines@2024-03-01' existing = {
  name: winVmName
}

resource lnxVmRef 'Microsoft.Compute/virtualMachines@2024-03-01' existing = {
  name: lnxVmName
}

resource dcrWinAssoc 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  name: 'dcra-windows'
  scope: winVmRef
  properties: {
    dataCollectionRuleId: dcrWindows.id
  }
  dependsOn: [
    winVm
  ]
}

resource dcrLnxAssoc 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  name: 'dcra-linux'
  scope: lnxVmRef
  properties: {
    dataCollectionRuleId: dcrLinux.id
  }
  dependsOn: [
    lnxVm
  ]
}

// -----------------------------------------------------------------------------
// ML pipeline: custom table + Data Collection Endpoint + DCR (Logs Ingestion API)
// -----------------------------------------------------------------------------
resource anomalyTable 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: 'SigninAnomaly_CL'
  properties: {
    retentionInDays: retentionDays
    schema: {
      name: 'SigninAnomaly_CL'
      columns: [
        { name: 'TimeGenerated', type: 'datetime' }
        { name: 'SigninTime', type: 'datetime' }
        { name: 'UserPrincipalName', type: 'string' }
        { name: 'IPAddress', type: 'string' }
        { name: 'Country', type: 'string' }
        { name: 'AppDisplayName', type: 'string' }
        { name: 'AnomalyScore', type: 'real' }
        { name: 'IsAnomaly', type: 'boolean' }
        { name: 'Reasons', type: 'string' }
        { name: 'ModelVersion', type: 'string' }
      ]
    }
  }
}

resource dce 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: 'dce-${prefix}-ml'
  location: location
  tags: tags
  properties: {
    networkAcls: {
      publicNetworkAccess: 'Enabled'
    }
  }
}

resource dcrMl 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-${prefix}-ml-anomaly'
  location: location
  tags: tags
  properties: {
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      'Custom-SigninAnomaly': {
        columns: [
          { name: 'SigninTime', type: 'datetime' }
          { name: 'UserPrincipalName', type: 'string' }
          { name: 'IPAddress', type: 'string' }
          { name: 'Country', type: 'string' }
          { name: 'AppDisplayName', type: 'string' }
          { name: 'AnomalyScore', type: 'real' }
          { name: 'IsAnomaly', type: 'boolean' }
          { name: 'Reasons', type: 'string' }
          { name: 'ModelVersion', type: 'string' }
        ]
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'law'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Custom-SigninAnomaly'
        ]
        destinations: [
          'law'
        ]
        transformKql: 'source | extend TimeGenerated = now()'
        outputStream: 'Custom-SigninAnomaly_CL'
      }
    ]
  }
  dependsOn: [
    anomalyTable
  ]
}

// Monitoring Metrics Publisher: lets the deployer push rows through the DCR
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

resource dcrMlPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcrMl.id, deployerObjectId, monitoringMetricsPublisher)
  scope: dcrMl
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisher)
    principalId: deployerObjectId
    principalType: 'User'
  }
}

// -----------------------------------------------------------------------------
// Outputs (used by scripts and soc.bicep)
// -----------------------------------------------------------------------------
output workspaceName string = workspace.name
output workspaceResourceId string = workspace.id
output workspaceCustomerId string = workspace.properties.customerId
output nsgName string = nsg.name
output windowsVmName string = winVmName
output linuxVmName string = lnxVmName
output windowsPublicIp string = winVm.outputs.publicIp
output linuxPublicIp string = lnxVm.outputs.publicIp
output mlIngestionEndpoint string = dce.properties.logsIngestion.endpoint
output mlDcrImmutableId string = dcrMl.properties.immutableId
output mlStreamName string = 'Custom-SigninAnomaly'
