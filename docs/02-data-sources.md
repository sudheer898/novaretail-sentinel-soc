# Data sources and check queries

| Source | Method | Table | Check query |
| --- | --- | --- | --- |
| Windows security events | Windows Security Events via AMA (DCR `dcr-nova-windows`) | `SecurityEvent` | `SecurityEvent \| summarize count() by EventID` |
| Sysmon + Defender | Custom DCR XPath (same DCR) | `Event` | `Event \| summarize count() by Source` |
| Linux auth | Syslog via AMA (DCR `dcr-nova-linux`) | `Syslog` | `Syslog \| summarize count() by Facility` |
| Entra ID sign-ins/audit | Entra ID connector (enable in portal) | `SigninLogs`, `AuditLogs` | `SigninLogs \| take 10` |
| Azure control plane | Azure Activity connector (enable in portal) | `AzureActivity` | `AzureActivity \| take 10` |
| ML anomaly scores | Logs Ingestion API → DCR `dcr-nova-ml-anomaly` | `SigninAnomaly_CL` | `SigninAnomaly_CL \| take 10` |

The Windows and Linux DCRs are deployed by `infra/main.bicep`. The **Entra ID**
and **Azure Activity** connectors are enabled in the portal (Content hub →
install the solution → enable the data connector), because they operate at tenant
and subscription scope rather than per-VM.

First data can take 10–20 minutes to appear. If a table is empty after that,
check the DCR association on the VM and that the Azure Monitor Agent extension is
healthy.
