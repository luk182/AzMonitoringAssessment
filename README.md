# Azure Monitor tenant assessment

`AzMonitorAssessment.ps1` inventories Azure Monitor usage across an Azure tenant in read-only mode and exports the results to Excel, CSV, and JSON. It covers scope, Log Analytics, AMPLS, data collection rules, diagnostic settings, Application Insights, alerts, policy, Sentinel, flow logs, and related monitoring resources.

## Prerequisites

- Windows PowerShell 7+ or PowerShell 7+ in Azure Cloud Shell
- `Az.Accounts`
- `Az.ResourceGraph`
- `Az.OperationalInsights`
- `Az.Monitor`
- `ImportExcel`

Install modules:

```powershell
Install-Module Az.Accounts, Az.ResourceGraph, Az.OperationalInsights, Az.Monitor, ImportExcel -Scope CurrentUser
```

The script checks these modules at startup and stops with a clear missing-module message.

## Minimum permissions

- Azure Reader at tenant root or at the selected management group/scope
- Normal Entra directory read access
- Reader access to every subscription included
- Management group scope is optional; use `-ManagementGroupId` to limit the assessment
- Workspace Log Analytics queries require the appropriate workspace query permissions
- Microsoft Sentinel, Private DNS details, policy compliance, and some nested REST resources can be denied to Reader; denied calls are recorded on the `Errors` sheet
- `-IncludeEntraDiagnostics` additionally requires an appropriate Entra directory role

The script never calls `listKeys`, reads secrets/app settings/connection strings, or performs remediation.

## Run

Tenant-wide, all enabled subscriptions:

```powershell
pwsh -File .\AzMonitorAssessment.ps1 -TenantId '<tenant-guid>' -OutputFolder .\output
```

Management group scope:

```powershell
pwsh -File .\AzMonitorAssessment.ps1 -TenantId '<tenant-guid>' -ManagementGroupId 'mg-production' -OutputFolder .\output
```

Selected subscriptions and selected sections:

```powershell
pwsh -File .\AzMonitorAssessment.ps1 `
  -TenantId '<tenant-guid>' `
  -SubscriptionId @('<sub-guid-1>','<sub-guid-2>') `
  -Sections @('Scope','LogAnalytics','MonitoringCoverage','Alerts') `
  -OutputFolder .\output
```

Useful options:

```text
-LookbackDays 30
-ThrottleLimit 8
-SkipDiagnosticSettings
-SkipLogQueries
-IncludeResourceLevelIngestion
-IncludeEntraDiagnostics
-IncludeContactDetails
-ExcludeResourceTypes @('microsoft.example/resource')
-IncludeResourceTypes @('microsoft.example/resource')
-IncludeLowValueTypes
```

If no Azure context is already signed in to the requested tenant, the script starts device-code sign-in for that tenant.

If no enabled subscriptions are accessible or match `-SubscriptionId`, the script stops instead of generating an empty workbook. Refresh the tenant sign-in using `Connect-AzAccount -Tenant '<tenant-guid>'`, then verify `Get-AzSubscription -TenantId '<tenant-guid>'` returns the expected subscriptions before retrying.

## Exclusion list

The script creates `ExcludedResourceTypes.json` in the output folder. It contains:

- `DefaultExclusions`: resource types intentionally excluded by default
- `LowValueTypes`: types excluded unless `-IncludeLowValueTypes` is used
- `NeverExclude`: types always evaluated

Edit this JSON before a later run. The script reloads it from the output folder. `-ExcludeResourceTypes` replaces the default exclusion list for that invocation. `-IncludeResourceTypes` removes matching types from the applied exclusion list.

Protected types such as Log Analytics workspaces, Key Vault, Recovery Services vaults, storage accounts, SQL databases, and Bastion hosts are never excluded.

## Output

The workbook is named:

```text
AzMonitorAssessment_<tenantId>_<yyyyMMdd-HHmm>.xlsx
```

It contains a table with an autofilter and frozen header for every exported sheet. A matching `.csv` file is created for every sheet. Raw JSON is written to the `raw` subfolder.

The `raw` folder includes Resource Graph, ARM REST, Log Analytics query, and sheet JSON exports. Exported JSON is sanitized consistently with the workbook: URI query strings and credential-like fields are redacted, and email/phone values are masked unless `-IncludeContactDetails` is set.

Daily ingestion values are reported in GB for the configured lookback window. IP addresses, ISO dates, API versions, and GUID resource identifiers are preserved during privacy masking.

Mixed-source sheets retain the union of their fields, including DCR associations, diagnostic settings, and heartbeat details in `LAW_Sources`. Smart detector and alert processing rules are inventoried as Azure resources. Arc agent status is reported separately from VM power state. Collection failures are recorded in `Errors`, and diagnostics that Azure explicitly identifies as unsupported are marked accordingly.

Key sheets include `Scope`, `LogAnalytics`, `LAW_DailyIngestion`, `LAW_TableIngestion`, `LAW_Sources`, `AMPLS`, `DCE`, `DCR`, `DCR_Associations`, `MonitoringCoverage`, `FlowLogs`, `VNetFlowLogs`, `VirtualNetworks`, `ApplicationInsights`, `AlertRules`, `ServiceHealthAlerts`, `ActionGroups`, `PolicyAssignments`, `Sentinel`, `Errors`, `ExcludedResources`, and `RunInfo`.

`VirtualNetworks` lists each VNet and whether a VNet flow log is enabled, disabled, not configured, or unknown if flow-log collection was incomplete. `FlowLogs` also includes NSG flow logs, while `VNetFlowLogs` contains only VNet-targeted flow logs.

If Excel export fails, the script continues to export CSV and raw JSON and records the Excel failure on `Errors`.

## Offline HTML report

After an assessment completes, generate a self-contained HTML report from its CSV output:

```powershell
.\Convert-AzMonitorAssessmentToHtml.ps1 -InputFolder .\output
```

By default the report is written to `AzureMonitorAssessment.html` in the input folder. Use `-OutputPath` to choose another `.html` file. The report groups all datasets recorded in `RunInfo.csv`, includes searchable and sortable tables, and works without an internet connection. It embeds the assessment data, so protect the HTML file as you would the original exports. Raw API responses remain in the `raw` folder and are not embedded.

The monitoring summary shows Azure VM DCR associations, VNet flow-log status, diagnostic settings by assessed resource type, and workspace daily ingestion and linked Application Insights. VM scale sets and Arc machines are excluded from the diagnostic summary and the Azure VM count. Association errors are reported as unknown rather than as missing DCRs; a DCR association alone does not establish that logs are being collected.

Workspace diagnostic log source counts are distinct resources with enabled diagnostic log categories pointing to the workspace in the collected data. They exclude DCR and other source types and do not prove data arrived. The assessment does not provide a complete count of resources actually sending data to each workspace. If `-IncludeResourceLevelIngestion` returned resource IDs, the summary also shows their count as a lower bound: the query covers at most seven days and returns only the top 100 IDs. Daily data can be missing or partial, and query failures appear in `Errors`. Always review collection errors and excluded resources before interpreting counts as complete.

## Expected runtime

Progress shows the current section plus completed/total items, the current resource or sheet, and elapsed phase time for long-running collection and export phases. Parallel diagnostic counters advance as results return, including failed checks; errors remain in `Errors`. Counters do not advance while a single Azure request or Excel export is waiting, so a stationary counter alone does not prove the script is stuck.

Runtime depends mostly on subscription, resource, workspace, diagnostic-setting, and DCR/DCE counts. For thousands of resources, enable parallelism with `-ThrottleLimit` and narrow subscriptions or sections when doing iterative work. Azure Resource Graph and REST requests are paged or retried where supported.

## Known limitations

- API versions and selected nested properties are marked with `# VERIFY` in the script where Microsoft API behavior must be confirmed in the target tenant.
- Workspaces are partitioned by Azure region and subscriptions; query rights can limit Usage and Heartbeat data.
- ARM Reader cannot resolve Entra principal names or some Sentinel settings.
- Alert type and alert signal schemas vary by API version and resource provider.
- Private DNS zone associations and A records are inventory data, not a DNS name-resolution test.
- Resource-level ingestion is only enabled by `-IncludeResourceLevelIngestion` and uses a shorter lookback window.
- Live compliance and nested policy-definition resolution depend on Reader and policy data-plane availability.
