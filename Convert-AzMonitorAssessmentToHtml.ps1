#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InputFolder,

    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$folder = (Resolve-Path -LiteralPath $InputFolder).ProviderPath
if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
    throw "InputFolder is not a directory: $InputFolder"
}
if (-not (Test-Path -LiteralPath (Join-Path $folder 'RunInfo.csv') -PathType Leaf)) {
    throw "InputFolder must contain the assessment's RunInfo.csv: $folder"
}
if (-not $OutputPath) {
    $OutputPath = Join-Path $folder 'AzureMonitorAssessment.html'
}
$outputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([System.IO.Path]::GetExtension($outputFile) -ine '.html') {
    throw 'OutputPath must have an .html extension.'
}
if (-not (Test-Path -LiteralPath ([System.IO.Path]::GetDirectoryName($outputFile)) -PathType Container)) {
    throw "Output directory does not exist: $([System.IO.Path]::GetDirectoryName($outputFile))"
}

$runInfo = @(Import-Csv -LiteralPath (Join-Path $folder 'RunInfo.csv'))
if ($runInfo.Count -ne 1 -or -not $runInfo[0].SheetRowCounts) {
    throw 'RunInfo.csv must contain one run with SheetRowCounts.'
}
try {
    $sheetNames = @((ConvertFrom-Json -InputObject $runInfo[0].SheetRowCounts -AsHashtable).Keys)
} catch {
    throw "RunInfo.csv has invalid SheetRowCounts: $_"
}
if (-not $sheetNames.Count -or 'RunInfo' -notin $sheetNames) {
    throw 'RunInfo.csv does not contain a valid assessment sheet list.'
}
$sheets = [ordered]@{}
foreach ($name in $sheetNames | Sort-Object) {
    if ($name -notmatch '^[A-Za-z0-9_]+$') { throw "Invalid sheet name in RunInfo.csv: $name" }
    $csvPath = Join-Path $folder "$name.csv"
    if (-not (Test-Path -LiteralPath $csvPath -PathType Leaf)) {
        throw "Assessment CSV listed in RunInfo.csv is missing: $csvPath"
    }
    $sheets[$name] = @(Import-Csv -LiteralPath $csvPath)
}
$data = [ordered]@{
    generatedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    sheets = $sheets
}
$json = $data | ConvertTo-Json -Depth 100 -Compress
$json = $json.Replace('<', '\u003c').Replace('>', '\u003e').Replace('&', '\u0026')
$json = $json.Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')

$template = @'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Azure Monitor assessment</title>
<style>
:root{font-family:Segoe UI,Arial,sans-serif;color:#17233b;background:#f3f6fb;font-size:15px}
*{box-sizing:border-box}body{margin:0}header{background:#10233f;color:#fff;padding:24px 32px}
header h1{font-size:25px;margin:0 0 6px}header p{margin:0;color:#c6d6ee;line-height:1.5}
main{max-width:1800px;margin:auto;padding:24px 32px 48px}.note{font-size:13px;color:#58657a;line-height:1.5}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}
.card,.panel{background:#fff;border:1px solid #dce3ee;border-radius:10px;box-shadow:0 2px 6px #17233b0a}
.card{padding:16px}.card strong{display:block;font-size:26px;margin:3px 0;color:#123963}.card span{color:#5d6b7f;font-size:13px}
.overview{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}.panel{padding:18px;min-width:0}
h2{font-size:19px;margin:0 0 14px}h3{font-size:15px;margin:0 0 10px}.panel p{line-height:1.5}
.barrow{display:grid;grid-template-columns:100px 1fr 105px;gap:8px;align-items:center;margin:6px 0;font-size:12px}
.bartrack{height:9px;background:#e8eef6;border-radius:8px;overflow:hidden}.bar{height:100%;background:#1671ba;border-radius:8px}
.barvalue{text-align:right;font-variant-numeric:tabular-nums}.charts{max-height:300px;overflow:auto}
.layout{display:grid;grid-template-columns:250px minmax(0,1fr);gap:14px;margin-top:22px;align-items:start}
.navigation{position:sticky;top:10px;max-height:calc(100vh - 20px);overflow:auto}.group{margin-bottom:16px}
.group h3{color:#5c6e86;text-transform:uppercase;font-size:11px;letter-spacing:.07em;margin:0 0 4px}
button{font:inherit;cursor:pointer}.nav-button{display:flex;width:100%;justify-content:space-between;align-items:center;text-align:left;border:0;background:transparent;padding:7px 8px;border-radius:5px;color:#273d5b;gap:8px}
.nav-button:hover,.nav-button[aria-current="true"]{background:#e8f2fd;color:#005a9e}.badge{color:#687a90;font-size:12px}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin:12px 0}.toolbar label{font-size:12px;color:#526174;display:grid;gap:4px}
input,select{font:inherit;border:1px solid #b9c8d9;border-radius:5px;padding:8px;background:#fff;max-width:100%}
input[type=search]{width:300px}.status{color:#5d6b7f;font-size:13px;flex:1}
.table-wrap{overflow:auto;max-height:68vh;border:1px solid #dce3ee;border-radius:6px}
table{border-collapse:collapse;min-width:100%;font-size:12px}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #e8edf4;vertical-align:top;min-width:150px;max-width:320px;white-space:pre-wrap;overflow-wrap:anywhere}
th{position:sticky;top:0;background:#f2f6fb;z-index:1;white-space:nowrap}th button{border:0;background:transparent;font-weight:600;text-align:left;color:#253b58;padding:0}
tbody tr:hover{background:#f7fbff}details{max-width:380px}summary{cursor:pointer;color:#006bb5}details pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;margin:8px 0}
.pager{display:flex;align-items:center;gap:8px;margin-top:12px}.pager button{border:1px solid #bacadb;background:white;border-radius:5px;padding:6px 12px}.pager button:disabled{opacity:.45;cursor:default}
.empty{padding:20px;color:#58657a}.warn{color:#8e4b00}.error{color:#a12727}
.summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;margin:18px 0}
.summary-table{max-height:450px}.summary-table th,.summary-table td{min-width:110px}.summary-table th:first-child,.summary-table td:first-child{min-width:240px}
.workspace-list{display:grid;gap:12px}.workspace-item{border:1px solid #dce3ee;border-radius:6px;padding:12px}.workspace-item h4{margin:0}.workspace-item p{margin:7px 0}.workspace-list details{max-width:none}.workspace-list summary{font-weight:600}.workspace-list .charts{margin-top:10px}
.coverage-bar{display:flex;height:12px;background:#e8eef6;border-radius:8px;overflow:hidden;margin:10px 0}.coverage-bar span{height:100%}.good{background:#168451}.bad{background:#d36b38}.unknown{background:#9eabbc}
@media(max-width:800px){header,main{padding-left:16px;padding-right:16px}.layout{grid-template-columns:1fr}.navigation{position:static;max-height:260px}.overview{grid-template-columns:1fr}.barrow{grid-template-columns:90px 1fr 90px}}
</style>
</head>
<body>
<header><h1>Azure Monitor assessment</h1><p id="subtitle"></p></header>
<main>
  <p class="note">Offline report generated from the assessment CSV files. Values reflect the access and scope of the assessment run; missing data is not proof that a resource is unconfigured. Raw API responses remain in the assessment output folder.</p>
  <div class="cards" id="cards"></div>
  <section id="assessment-summary" aria-labelledby="summary-title">
    <h2 id="summary-title">Monitoring assessment summary</h2>
    <div class="summary-grid">
      <section class="panel"><h3>Azure virtual machines and DCRs</h3><div id="vm-dcr-summary"></div><p class="note">Azure VMs only, excluding scale sets and Arc. An association does not prove that the DCR collects logs or that logs are arriving. VMs without a DCR may use other collection methods.</p></section>
      <section class="panel"><h3>VNet flow logs</h3><div id="summary-vnets"></div><p class="note">Unknown or incomplete collection is not counted as disabled.</p></section>
    </div>
    <section class="panel"><h3>Diagnostic settings by resource type</h3><p class="note">Only assessed resources are included; Azure VMs, scale sets and Arc machines are excluded. A configured setting may collect metrics only. Unsupported and unknown checks are separate from resources with no setting.</p><div id="summary-diagnostics" class="table-wrap summary-table"></div></section>
    <section class="panel" style="margin-top:14px"><h3>Log Analytics workspaces</h3><p class="note">Daily GB includes billable and non-billable usage, grouped by UTC day; the first and last days may be partial. Configured diagnostic log sources are distinct resources with enabled log categories targeting the workspace, not a count of resources proven to be sending data. DCR and other ingestion sources are not included. Optional resource-level query results are limited to the top 100 resource IDs and at most seven days. Missing days and failed queries are not assumed to be zero.</p><div id="summary-workspaces" class="workspace-list"></div></section>
  </section>
  <div class="overview">
    <section class="panel"><h2>Daily workspace ingestion</h2><p class="note">Billable and non-billable GB summed across returned workspace records, by UTC day. Partial days and unavailable workspaces are included only as returned.</p><div id="ingestion" class="charts"></div></section>
    <section class="panel"><h2>VNet flow-log coverage</h2><div id="vnet-summary"></div><h3>Collection errors</h3><div id="error-summary"></div></section>
    <section class="panel"><h2>Diagnostic settings coverage</h2><div id="diagnostic-summary"></div><p class="note">Coverage applies only to resources evaluated by the assessment; excluded resource types are listed separately.</p></section>
    <section class="panel"><h2>Alert configuration</h2><div id="alert-summary"></div><p class="note">These are configured rules, not fired alerts. Subscription health coverage reflects discovered Service Health rule scopes.</p></section>
  </div>
  <div class="layout">
    <nav class="panel navigation" id="navigation" aria-label="Assessment datasets"></nav>
    <section class="panel">
      <h2 id="table-title">Assessment data</h2>
      <p class="note" id="table-description"></p>
      <div class="toolbar">
        <label>Search all columns<input id="search" type="search" placeholder="Search this dataset"></label>
        <label>Subscription<select id="subscription"><option value="">All subscriptions</option></select></label>
        <label>Rows per page<select id="page-size"><option>25</option><option>50</option><option>100</option></select></label>
        <span class="status" id="table-status" aria-live="polite"></span>
      </div>
      <div class="table-wrap" id="table-wrap"></div>
      <div class="pager"><button id="previous" type="button">Previous</button><span id="page-label"></span><button id="next" type="button">Next</button></div>
    </section>
  </div>
</main>
<script>
'use strict';
const report = __REPORT_DATA__;
const sheets = report.sheets;
const groups = [
  ['Scope and run', ['Scope','ManagementGroups','RunInfo','Errors','ExcludedResources']],
  ['Log Analytics', ['LogAnalytics','LAW_DailyIngestion','LAW_TableIngestion','LAW_Sources']],
  ['Private monitoring', ['AMPLS','AMPLS_PrivateEndpoints','AMPLS_ScopedResources','AMPLS_DNS','DCE']],
  ['Data collection', ['DCR','DCR_Associations','MonitoringCoverage','ActivityLogDiagnosticSettings']],
  ['Networks and flow logs', ['VirtualNetworks','VNetFlowLogs','FlowLogs','DiagnosticDestinations']],
  ['Applications', ['ApplicationInsights','AvailabilityTests','SmartDetectionRules']],
  ['Alerts and health', ['AlertRules','ServiceHealthAlerts','ResourceHealthAlerts','ActionGroups','AlertProcessingRules','AlertRouting']],
  ['Governance and other', ['PolicyAssignments','PolicyRemediations','Sentinel','AzureMonitorWorkspaces','EntraDiagnostics']]
];
const descriptions = {
  VirtualNetworks:'One row per discovered VNet; flow-log status is unknown if collection was incomplete.',
  VNetFlowLogs:'Flow-log resources targeting VNets. The FlowLogs dataset also includes NSG flow logs.',
  LAW_DailyIngestion:'Daily workspace ingestion in GB for the configured lookback window.',
  MonitoringCoverage:'Diagnostic log and metric configuration, destinations and agent coverage for assessed resources.',
  Errors:'API and query errors recorded during collection. Review these before treating empty datasets as complete.',
  SmartDetectionRules:'Rows without a rule name are not confirmed rules. Review SmartDetection collection errors before interpreting this dataset.',
  ServiceHealthAlerts:'Configured activity-log rules for Azure Service Health, not fired health incidents.'
};
const byId = id => document.getElementById(id);
function actualRows(name) {
  const rows = sheets[name] || [];
  return rows.filter(r => !(Object.keys(r).every(k => k === 'Status' || !r[k]) && /^(No data returned|No errors|No excluded resources)$/i.test(r.Status || '')));
}
function make(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
function count(name) { return actualRows(name).length; }
function availableCount(name) { return name in sheets ? count(name).toLocaleString() : 'Not collected'; }
function addCard(label, value) {
  const card = make('div', undefined, 'card');
  card.append(make('span',label), make('strong',value)); byId('cards').append(card);
}
const run = (sheets.RunInfo || [])[0] || {};
const scanned = (run.SubscriptionsScanned || '').split(';').filter(Boolean).length;
byId('subtitle').textContent = `Tenant: ${run.TenantId || 'not reported'} · Subscriptions: ${scanned} · Lookback: ${run.LookbackDays || 'not reported'} days · Report generated: ${report.generatedUtc}`;
addCard('Subscriptions scanned', scanned.toLocaleString());
addCard('Log Analytics workspaces', availableCount('LogAnalytics'));
addCard('Resources assessed', availableCount('MonitoringCoverage'));
addCard('Alert rules', availableCount('AlertRules'));
addCard('Service health rules', availableCount('ServiceHealthAlerts'));
addCard('VNet inventory', availableCount('VirtualNetworks'));
addCard('Collection errors', availableCount('Errors'));

const normalize = value => String(value || '').trim().toLowerCase().replace(/\/+$/, '');
const collectedErrors = actualRows('Errors');
function hasScopedError(section, resourceId, operation) {
  const id = normalize(resourceId);
  return collectedErrors.some(error => {
    const scope = normalize(error.Scope).split('?')[0];
    return normalize(error.Section) === normalize(section) &&
      (!operation || normalize(error.Operation) === normalize(operation)) &&
      id && (scope === id || scope.startsWith(id + '/'));
  });
}
function showBreakdown(container, entries) {
  const total = entries.reduce((sum, entry) => sum + entry[1], 0);
  const bar = make('div', undefined, 'coverage-bar');
  for (const [label, value, color] of entries) {
    const part = make('span', undefined, color);
    part.style.width = `${total ? value / total * 100 : 0}%`;
    part.title = `${label}: ${value.toLocaleString()}`;
    bar.append(part);
  }
  container.append(bar);
  for (const [label, value] of entries) container.append(make('p', `${label}: ${value.toLocaleString()}`));
}
const vmSummary = byId('vm-dcr-summary');
if (!('MonitoringCoverage' in sheets)) vmSummary.append(make('p','VM coverage was not collected.','note'));
else {
  const vms = actualRows('MonitoringCoverage').filter(row => normalize(row.ResourceType) === 'microsoft.compute/virtualmachines');
  let withDcr = 0, withoutDcr = 0, unknownDcr = 0;
  for (const vm of vms) {
    if (String(vm.AssociatedDCRs || '').trim()) withDcr++;
    else if (!('Errors' in sheets) || !vm.ResourceId || !('AssociatedDCRs' in vm) || hasScopedError('DCR_Associations', vm.ResourceId)) unknownDcr++;
    else withoutDcr++;
  }
  showBreakdown(vmSummary,[['With DCR association',withDcr,'good'],['No DCR association',withoutDcr,'bad'],['Unknown',unknownDcr,'unknown']]);
}
const summaryVnets = byId('summary-vnets');
if (!('VirtualNetworks' in sheets)) summaryVnets.append(make('p','VNet inventory was not collected.','note'));
else {
  const states = {enabled:0,disabled:0,unconfigured:0,unknown:0};
  for (const row of actualRows('VirtualNetworks')) {
    const status = normalize(row.VNetFlowLogStatus);
    if (status === 'enabled') states.enabled++;
    else if (status === 'disabled') states.disabled++;
    else if (status === 'not configured') states.unconfigured++;
    else states.unknown++;
  }
  showBreakdown(summaryVnets,[['Enabled',states.enabled,'good'],['Disabled',states.disabled,'bad'],['Not configured',states.unconfigured,'bad'],['Unknown',states.unknown,'unknown']]);
}
const diagnosticsContainer = byId('summary-diagnostics');
if (!('MonitoringCoverage' in sheets)) diagnosticsContainer.append(make('p','Monitoring coverage was not collected.','empty'));
else {
  const types = new Map();
  for (const row of actualRows('MonitoringCoverage')) {
    const type = normalize(row.ResourceType);
    if (['microsoft.compute/virtualmachines','microsoft.compute/virtualmachinescalesets','microsoft.hybridcompute/machines'].includes(type)) continue;
    const name = row.ResourceType || 'Unknown resource type';
    if (!types.has(name)) types.set(name,{configured:0,none:0,unsupported:0,unknown:0});
    const counts = types.get(name), status = normalize(row.DiagnosticSettingsStatus);
    const value = String(row.DiagnosticSettingCount ?? '').trim(), number = Number(value);
    if (status === 'collected' && value !== '' && Number.isInteger(number) && number >= 0) counts[number > 0 ? 'configured' : 'none']++;
    else if (status === 'not supported') counts.unsupported++;
    else counts.unknown++;
  }
  if (!types.size) diagnosticsContainer.append(make('p','No eligible resources returned.','empty'));
  else {
    const table = make('table'), head = make('thead'), header = make('tr'), body = make('tbody');
    for (const label of ['Resource type','Configured','No setting','Unsupported','Unknown','Total']) header.append(make('th',label));
    head.append(header);
    for (const [type,c] of [...types.entries()].sort((a,b) => a[0].localeCompare(b[0]))) {
      const tr = make('tr');
      for (const value of [type,c.configured,c.none,c.unsupported,c.unknown,c.configured+c.none+c.unsupported+c.unknown]) tr.append(make('td',typeof value === 'number' ? value.toLocaleString() : value));
      body.append(tr);
    }
    table.append(head,body); diagnosticsContainer.append(table);
  }
}
const workspaces = byId('summary-workspaces');
if (!('LogAnalytics' in sheets)) workspaces.append(make('p','Workspace inventory was not collected.','note'));
else if (!actualRows('LogAnalytics').length) workspaces.append(make('p','No workspaces returned.','note'));
else {
  const dailyRows = actualRows('LAW_DailyIngestion'), sources = actualRows('LAW_Sources'), apps = actualRows('ApplicationInsights');
  for (const workspace of actualRows('LogAnalytics').sort((a,b) => (a.ResourceName || '').localeCompare(b.ResourceName || ''))) {
    const id = normalize(workspace.ResourceId), workspaceId = normalize(workspace.WorkspaceId);
    const details = make('div',undefined,'workspace-item'), label = `${workspace.ResourceName || 'Unnamed workspace'} · ${workspace.SubscriptionName || workspace.SubscriptionId || 'unknown subscription'}`;
    details.append(make('h4',label));
    details.append(make('p',workspace.ResourceId || 'Workspace resource ID unavailable','note'));
    if ('ApplicationInsights' in sheets && id) {
      const matching = new Set(apps.filter(app => normalize(app.LinkedWorkspace) === id && app.ResourceId).map(app => normalize(app.ResourceId)));
      details.append(make('p',`Linked Application Insights: ${matching.size.toLocaleString()}${actualRows('Errors').some(e => normalize(e.Section) === 'appinsights') ? ' (collection errors; incomplete)' : ''}`));
    } else details.append(make('p','Linked Application Insights: not available'));
    if ('LAW_Sources' in sheets && 'MonitoringCoverage' in sheets && id && normalize(run.SkipDiagnosticSettings) !== 'true') {
      const configured = new Set();
      for (const source of sources) {
        if (normalize(source.SourceType) !== 'diagnosticsetting' || !source.SourceResourceId) continue;
        const destination = normalize(source.DestinationWorkspaceId || source.WorkspaceId);
        const hasLogs = String(source.EnabledLogCategories || source.Category || source.CategoryGroup || '').replace(/[;\s]/g,'');
        if (destination === id && hasLogs) configured.add(normalize(source.SourceResourceId));
      }
      details.append(make('p',`Configured diagnostic log sources: ${configured.size.toLocaleString()} (observed; may be incomplete)`));
    } else details.append(make('p','Configured diagnostic log sources: not available'));
    const observed = new Set(sources.filter(source => normalize(source.SourceType) === 'resourcelevelingestion' && workspaceId && normalize(source.WorkspaceId) === workspaceId && String(source.ResourceId || '').startsWith('/')).map(source => normalize(source.ResourceId)));
    if (observed.size) details.append(make('p',`Observed resource IDs with ingested data: at least ${observed.size.toLocaleString()} (top 100, last ≤7 days; incomplete)`));
    else details.append(make('p','Resources actually sending data: not available from this assessment.','note'));
    const selected = dailyRows.filter(row => workspaceId && normalize(row.WorkspaceId) === workspaceId);
    const dailyValues = new Map();
    for (const row of selected) {
      const date = String(row.Date || '').slice(0,10), b = String(row.BillableGB ?? '').trim(), n = String(row.NonBillableGB ?? '').trim();
      if (/^\d{4}-\d{2}-\d{2}$/.test(date) && b !== '' && n !== '' && Number.isFinite(Number(b)) && Number.isFinite(Number(n))) dailyValues.set(date,(dailyValues.get(date) || 0) + Number(b) + Number(n));
    }
    const values = [...dailyValues.entries()].sort((a,b) => b[0].localeCompare(a[0]));
    const dailyError = hasScopedError('LAW_DailyIngestion',workspace.ResourceId);
    if (dailyError) details.append(make('p','Daily ingestion query failed; see Errors for details.','warn'));
    else if (!('LAW_DailyIngestion' in sheets) || normalize(run.SkipLogQueries) === 'true') details.append(make('p','Daily ingestion was not collected.','note'));
    else if (!values.length) details.append(make('p','No daily ingestion data returned; not necessarily zero.','note'));
    if (values.length) {
      details.append(make('p',`Most recent returned day (${values[0][0]} UTC): ${values[0][1].toLocaleString(undefined,{maximumFractionDigits:4})} GB`));
      const chart = make('div',undefined,'charts'), max = Math.max(...values.map(value => value[1]),0);
      for (const [date,value] of values) {
        const row = make('div',undefined,'barrow'), track = make('div',undefined,'bartrack'), bar = make('div',undefined,'bar');
        bar.style.width = `${max ? Math.min(100,value / max * 100) : 0}%`;
        track.append(bar); row.append(make('span',date),track,make('span',`${value.toLocaleString(undefined,{maximumFractionDigits:4})} GB`,'barvalue')); chart.append(row);
      }
      const dailyDetails = make('details');
      dailyDetails.append(make('summary',`Show ${values.length.toLocaleString()} returned daily values`),chart);
      details.append(dailyDetails);
    }
    workspaces.append(details);
  }
}

const daily = new Map();
for (const row of actualRows('LAW_DailyIngestion')) {
  const date = (row.Date || '').slice(0,10), billable = Number(row.BillableGB), nonBillable = Number(row.NonBillableGB);
  if (/^\d{4}-\d{2}-\d{2}$/.test(date) && row.BillableGB !== '' && row.NonBillableGB !== '' && Number.isFinite(billable) && Number.isFinite(nonBillable)) {
    daily.set(date,(daily.get(date) || 0) + billable + nonBillable);
  }
}
const days = [...daily.entries()].sort((a,b) => a[0].localeCompare(b[0]));
const chart = byId('ingestion');
if (!days.length) chart.append(make('p','No readable daily ingestion data was returned.','note'));
else {
  const maximum = Math.max(...days.map(d => d[1]), 0);
  for (const [date,value] of days) {
    const row = make('div',undefined,'barrow'), track = make('div',undefined,'bartrack'), bar = make('div',undefined,'bar');
    bar.style.width = `${maximum ? Math.min(100, value / maximum * 100) : 0}%`;
    track.append(bar); row.append(make('span',date),track,make('span',`${value.toLocaleString(undefined,{maximumFractionDigits:3})} GB`,'barvalue')); chart.append(row);
  }
}
const vnetCounts = new Map();
for (const row of actualRows('VirtualNetworks')) {
  const status = row.VNetFlowLogStatus || 'Unknown'; vnetCounts.set(status,(vnetCounts.get(status) || 0) + 1);
}
const vnetSummary = byId('vnet-summary');
if (!('VirtualNetworks' in sheets)) vnetSummary.append(make('p','VNet inventory was not collected.','note'));
else if (!vnetCounts.size) vnetSummary.append(make('p','No VNets returned.','note'));
else for (const [status,total] of vnetCounts) vnetSummary.append(make('p',`${status}: ${total.toLocaleString()}`));
const errors = actualRows('Errors'), errorSummary = byId('error-summary');
if (!('Errors' in sheets)) errorSummary.append(make('p','Error information was not collected.','note'));
else if (!errors.length) errorSummary.append(make('p','No collection errors recorded.','note'));
else {
  const counts = new Map();
  for (const row of errors) counts.set(row.Section || 'Other',(counts.get(row.Section || 'Other') || 0) + 1);
  errorSummary.append(make('p',`${errors.length.toLocaleString()} recorded errors. Select Errors for details.`,'warn'));
  for (const [section,total] of [...counts.entries()].sort((a,b) => b[1]-a[1])) errorSummary.append(make('div',`${section}: ${total}`,'note'));
}
const coverage = actualRows('MonitoringCoverage'), diagnosticSummary = byId('diagnostic-summary');
if (!('MonitoringCoverage' in sheets)) diagnosticSummary.append(make('p','Monitoring coverage was not collected.','note'));
else {
  const collected = coverage.filter(row => row.DiagnosticSettingsStatus === 'Collected');
  const configured = collected.filter(row => Number(row.DiagnosticSettingCount) > 0);
  const unsupported = coverage.filter(row => row.DiagnosticSettingsStatus === 'Not supported');
  const failed = coverage.filter(row => row.DiagnosticSettingsStatus === 'Error');
  const unclassified = coverage.length - collected.length - unsupported.length - failed.length;
  for (const text of [
    `Settings collected: ${collected.length.toLocaleString()} resources`,
    `With at least one setting: ${configured.length.toLocaleString()} resources`,
    `Not supported: ${unsupported.length.toLocaleString()} resources`,
    `Collection errors: ${failed.length.toLocaleString()} resources`,
    `Skipped or status unavailable: ${unclassified.toLocaleString()} resources`
  ]) diagnosticSummary.append(make('p',text));
}
const alertSummary = byId('alert-summary'), alertRows = actualRows('AlertRules');
if (!('AlertRules' in sheets)) alertSummary.append(make('p','Alert rules were not collected.','note'));
else {
  const enabled = alertRows.filter(row => String(row.Enabled).toLowerCase() === 'true').length;
  const disabled = alertRows.filter(row => String(row.Enabled).toLowerCase() === 'false').length;
  alertSummary.append(make('p',`Enabled: ${enabled.toLocaleString()} · Disabled: ${disabled.toLocaleString()} · Unknown: ${(alertRows.length-enabled-disabled).toLocaleString()}`));
  const types = new Map();
  for (const row of alertRows) types.set(row.RuleType || 'Unknown',(types.get(row.RuleType || 'Unknown') || 0) + 1);
  for (const [type,total] of [...types.entries()].sort((a,b) => b[1]-a[1])) alertSummary.append(make('div',`${type}: ${total.toLocaleString()}`,'note'));
  if ('Scope' in sheets && 'ServiceHealthAlerts' in sheets) {
    const subscriptions = actualRows('Scope').filter(row => row.SubscriptionId);
    const covered = subscriptions.filter(row => String(row.HasServiceHealthAlert).toLowerCase() === 'true').length;
    alertSummary.append(make('p',`Subscriptions with a Service Health rule: ${covered.toLocaleString()} of ${subscriptions.length.toLocaleString()}`));
  }
}

const state = { name:'', page:0, sort:'', descending:false };
const nav = byId('navigation');
const listed = new Set();
function addGroup(title,names) {
  const present = names.filter(name => Object.prototype.hasOwnProperty.call(sheets,name));
  if (!present.length) return;
  const group = make('div',undefined,'group'); group.append(make('h3',title));
  for (const name of present) {
    listed.add(name);
    const button = make('button',undefined,'nav-button'); button.type = 'button'; button.dataset.sheet = name;
    button.append(make('span',name),make('span',count(name).toLocaleString(),'badge'));
    button.addEventListener('click',() => selectSheet(name)); group.append(button);
  }
  nav.append(group);
}
for (const [title,names] of groups) addGroup(title,names);
addGroup('Other datasets',Object.keys(sheets).filter(name => !listed.has(name)).sort());
function selectSheet(name) {
  state.name = name; state.page = 0; state.sort = ''; state.descending = false;
  byId('search').value = ''; byId('subscription').value = '';
  byId('table-title').textContent = name;
  byId('table-description').textContent = descriptions[name] || 'All columns and rows exported for this dataset.';
  for (const button of nav.querySelectorAll('button')) button.setAttribute('aria-current',String(button.dataset.sheet === name));
  const subscription = byId('subscription'); subscription.replaceChildren(new Option('All subscriptions',''));
  const values = new Set(actualRows(name).map(r => r.SubscriptionName || r.SubscriptionId).filter(Boolean));
  for (const value of [...values].sort((a,b) => a.localeCompare(b))) subscription.add(new Option(value,value));
  subscription.disabled = !values.size;
  render();
}
function render() {
  const search = byId('search').value.toLocaleLowerCase(), subscription = byId('subscription').value;
  const rows = actualRows(state.name).filter(row => {
    if (subscription && (row.SubscriptionName || row.SubscriptionId) !== subscription) return false;
    return !search || Object.values(row).some(value => String(value ?? '').toLocaleLowerCase().includes(search));
  });
  if (state.sort) rows.sort((a,b) => {
    const av = String(a[state.sort] ?? ''), bv = String(b[state.sort] ?? '');
    const result = av.localeCompare(bv,undefined,{numeric:true,sensitivity:'base'});
    return state.descending ? -result : result;
  });
  const size = Number(byId('page-size').value), pages = Math.max(1,Math.ceil(rows.length/size));
  state.page = Math.min(state.page,pages-1);
  byId('table-status').textContent = `${rows.length.toLocaleString()} matching / ${count(state.name).toLocaleString()} rows`;
  byId('page-label').textContent = `Page ${state.page+1} of ${pages}`;
  byId('previous').disabled = state.page === 0; byId('next').disabled = state.page >= pages-1;
  const wrap = byId('table-wrap'); wrap.replaceChildren();
  if (!rows.length) { wrap.append(make('div','No matching rows.','empty')); return; }
  const columns = [...new Set(actualRows(state.name).flatMap(row => Object.keys(row)))];
  const table = make('table'), thead = make('thead'), head = make('tr'), body = make('tbody');
  for (const column of columns) {
    const th = make('th'), button = make('button',column + (state.sort === column ? (state.descending ? ' ↓' : ' ↑') : ''));
    button.type = 'button'; button.addEventListener('click',() => { state.descending = state.sort === column && !state.descending; state.sort = column; state.page = 0; render(); });
    th.append(button); head.append(th);
  }
  thead.append(head);
  for (const row of rows.slice(state.page*size,(state.page+1)*size)) {
    const tr = make('tr');
    for (const column of columns) {
      const td = make('td'), value = String(row[column] ?? '');
      if (value.length > 220) {
        const detail = make('details'); detail.append(make('summary',`${value.slice(0,150)}… (show full value)`),make('pre',value)); td.append(detail);
      } else td.textContent = value;
      tr.append(td);
    }
    body.append(tr);
  }
  table.append(thead,body); wrap.append(table);
}
for (const id of ['search','subscription','page-size']) byId(id).addEventListener(id === 'search' ? 'input' : 'change',() => {state.page=0;render();});
byId('previous').addEventListener('click',() => {state.page--;render();});
byId('next').addEventListener('click',() => {state.page++;render();});
const first = Object.prototype.hasOwnProperty.call(sheets,'Scope') ? 'Scope' : Object.keys(sheets)[0];
if (first) selectSheet(first);
</script>
</body>
</html>
'@

[System.IO.File]::WriteAllText($outputFile, $template.Replace('__REPORT_DATA__', $json), [System.Text.UTF8Encoding]::new($false))
Write-Host "HTML report: $outputFile"
