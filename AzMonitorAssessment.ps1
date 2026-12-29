#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TenantId,

    [string]$ManagementGroupId,

    [string[]]$SubscriptionId,

    [string]$OutputFolder = (Join-Path $PWD 'AzMonitorAssessment'),

    [ValidateRange(1, 365)]
    [int]$LookbackDays = 30,

    [ValidateRange(1, 32)]
    [int]$ThrottleLimit = 8,

    [ValidateSet(
        'Scope','LogAnalytics','AMPLS','DCR','MonitoringCoverage','AppInsights','Alerts',
        'ServiceHealth','Policy','RelatedSignals','All'
    )]
    [string[]]$Sections = @('All'),

    [switch]$SkipDiagnosticSettings,
    [switch]$SkipLogQueries,
    [switch]$IncludeResourceLevelIngestion,
    [switch]$IncludeEntraDiagnostics,
    [switch]$IncludeContactDetails,
    [string[]]$ExcludeResourceTypes,
    [string[]]$IncludeResourceTypes,
    [switch]$IncludeLowValueTypes
)

$ScriptVersion = '1.0.0'
$RunStart = [DateTimeOffset]::UtcNow
$ErrorActionPreference = 'Continue'

New-Item -ItemType Directory -Force -Path $OutputFolder | Out-Null
$RawFolder = Join-Path $OutputFolder 'raw'
New-Item -ItemType Directory -Force -Path $RawFolder | Out-Null

$DefaultExclusions = @(
    'microsoft.compute/disks','microsoft.compute/snapshots','microsoft.compute/images','microsoft.compute/galleries',
    'microsoft.compute/galleries/*','microsoft.compute/availabilitysets','microsoft.compute/proximityplacementgroups',
    'microsoft.compute/sshpublickeys','microsoft.compute/restorepointcollections','microsoft.compute/diskencryptionsets',
    'microsoft.compute/virtualmachines/extensions','microsoft.hybridcompute/machines/extensions',
    'microsoft.network/networkinterfaces','microsoft.network/privateendpoints','microsoft.network/routetables',
    'microsoft.network/applicationsecuritygroups','microsoft.network/ipgroups','microsoft.network/localnetworkgateways',
    'microsoft.network/connections','microsoft.network/ddosprotectionplans','microsoft.network/natgateways',
    'microsoft.network/dnszones','microsoft.network/privatednszones','microsoft.network/privatednszones/virtualnetworklinks',
    'microsoft.network/firewallpolicies','microsoft.network/applicationgatewaywebapplicationfirewallpolicies',
    'microsoft.network/networkwatchers','microsoft.network/networkwatchers/flowlogs',
    'microsoft.web/serverfarms','microsoft.web/connections','microsoft.web/certificates',
    'microsoft.insights/actiongroups','microsoft.insights/metricalerts','microsoft.insights/scheduledqueryrules',
    'microsoft.insights/activitylogalerts','microsoft.insights/datacollectionrules','microsoft.insights/datacollectionendpoints',
    'microsoft.insights/privatelinkscopes','microsoft.insights/workbooks','microsoft.insights/components',
    'microsoft.alertsmanagement/*','microsoft.portal/dashboards','microsoft.managedidentity/userassignedidentities',
    'microsoft.resources/templatespecs','microsoft.resources/deploymentscripts','microsoft.devtestlab/schedules',
    'microsoft.maintenance/maintenanceconfigurations','microsoft.operationsmanagement/solutions','microsoft.migrate/*',
    'microsoft.offazure/*'
)
$LowValueTypes = @(
    'microsoft.network/networksecuritygroups','microsoft.network/publicipaddresses','microsoft.network/virtualnetworks',
    'microsoft.eventgrid/systemtopics'
)
$NeverExclude = @(
    'microsoft.operationalinsights/workspaces','microsoft.keyvault/vaults','microsoft.recoveryservices/vaults',
    'microsoft.storage/storageaccounts','microsoft.sql/servers/databases','microsoft.network/bastionhosts'
)
$ProtectedResourceTypes = @(
    'microsoft.operationalinsights/workspaces','microsoft.keyvault/vaults','microsoft.recoveryservices/vaults',
    'microsoft.storage/storageaccounts','microsoft.sql/servers/databases','microsoft.network/bastionhosts'
)

$ExclusionFile = Join-Path $OutputFolder 'ExcludedResourceTypes.json'
if (Test-Path $ExclusionFile) {
    try {
        $EditedExclusions = Get-Content -Raw $ExclusionFile | ConvertFrom-Json
        if ($EditedExclusions.DefaultExclusions) { $DefaultExclusions = @($EditedExclusions.DefaultExclusions) }
        if ($EditedExclusions.LowValueTypes) { $LowValueTypes = @($EditedExclusions.LowValueTypes) }
        if ($EditedExclusions.NeverExclude) { $NeverExclude = @($EditedExclusions.NeverExclude) }
    } catch {
        Write-Warning "Could not read editable exclusion file '$ExclusionFile'; using built-in defaults."
    }
}
$ExclusionConfig = [ordered]@{
    DefaultExclusions = $DefaultExclusions
    LowValueTypes = $LowValueTypes
    NeverExclude = $NeverExclude
}
$ExclusionConfig | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 $ExclusionFile

$AppliedExclusions = @($DefaultExclusions)
if ($ExcludeResourceTypes) { $AppliedExclusions = @($ExcludeResourceTypes) }
if ($IncludeResourceTypes) { $AppliedExclusions = @($AppliedExclusions | Where-Object { $_ -notin $IncludeResourceTypes }) }
if (-not $IncludeLowValueTypes) { $AppliedExclusions = @($AppliedExclusions + $LowValueTypes) }

$Sections = if ($Sections -contains 'All') {
    @('Scope','LogAnalytics','AMPLS','DCR','MonitoringCoverage','AppInsights','Alerts','ServiceHealth','Policy','RelatedSignals')
} else { $Sections }

$Sheets = [ordered]@{}
$Errors = [System.Collections.Generic.List[object]]::new()
$ExcludedResources = [System.Collections.Generic.List[object]]::new()
$RawResponseCounter = 0
$CategoryCache = @{}
$RuleTargets = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

function Add-ErrorRow {
    param([string]$Section, [string]$Scope, [string]$Resource, [string]$Operation, [object]$ErrorInfo)
    $message = if ($ErrorInfo.Exception) { $ErrorInfo.Exception.Message } elseif ($ErrorInfo.Message) { $ErrorInfo.Message } else { "$ErrorInfo" }
    $Errors.Add([pscustomobject][ordered]@{
        Section = $Section; Scope = $Scope; Resource = $Resource; Operation = $Operation; ErrorMessage = $message
    })
}

function Test-RedactedUri {
    param([AllowNull()][string]$Uri)
    if (-not $Uri) { return $Uri }
    try {
        $u = [Uri]$Uri
        $builder = [UriBuilder]$u
        $builder.Query = ''
        $builder.Path = [regex]::Replace($builder.Path, '(?i)/(token|accesskey|accesskeys|sig|code)/[^/]+', '/$1/[REDACTED]')
        return $builder.Uri.AbsoluteUri
    } catch {
        return ($Uri -replace '\?.*$','')
    }
}

function Mask-EmailPhone {
    param([AllowNull()][string]$Value)
    if ($IncludeContactDetails -or -not $Value) { return $Value }
    $preservedTokens = [System.Collections.Generic.List[string]]::new()
    $Value = [regex]::Replace($Value, '(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b', {
        param($match)
        $token = "__PRESERVEDVALUE$($preservedTokens.Count)__"
        $preservedTokens.Add($match.Value)
        return $token
    })
    $Value = [regex]::Replace($Value, '(?<!\d)\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:[Zz]|[+-]\d{2}:\d{2})?', {
        param($match)
        $token = "__PRESERVEDVALUE$($preservedTokens.Count)__"
        $preservedTokens.Add($match.Value)
        return $token
    })
    $Value = [regex]::Replace($Value, '[A-Za-z0-9.!#$%&''*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '[email masked]')
    $Value = [regex]::Replace($Value, '(?<![\w:.])(?:\d{1,3}\.){3}\d{1,3}(?![\w:.])|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}(?![\w:])', {
        param($match)
        $address = $null
        if (-not [System.Net.IPAddress]::TryParse($match.Value, [ref]$address)) { return $match.Value }
        $token = "__PRESERVEDVALUE$($preservedTokens.Count)__"
        $preservedTokens.Add($match.Value)
        return $token
    })
    $Value = [regex]::Replace($Value, '(?<!\d)(?!\d{4}-\d{2}-\d{2}(?!\d))(?:\+?\d[\d\-\s().]{7,}\d)(?!\d)', '[phone masked]')
    for ($index = 0; $index -lt $preservedTokens.Count; $index++) {
        $Value = $Value.Replace("__PRESERVEDVALUE${index}__", $preservedTokens[$index])
    }
    return $Value
}

function Protect-ExportText {
    param([AllowNull()][string]$Value)
    if (-not $Value) { return $Value }
    $Value = [regex]::Replace($Value, 'https?://[^\s""''<>]+', {
        param($match)
        Test-RedactedUri $match.Value
    })
    $Value = [regex]::Replace(
        $Value,
        '("(?:instrumentationKey|connectionString|primaryKey|secondaryKey|sharedAccessKey|clientSecret|password|accessToken|refreshToken|token|secret)"\s*:\s*")[^"]*(")',
        '$1[REDACTED]$2',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    return Mask-EmailPhone $Value
}

function Protect-Object {
    param(
        [AllowNull()][object]$InputObject,
        [string]$PropertyName
    )
    if ($null -eq $InputObject) { return $null }
    if ($PropertyName -match '^(?i:instrumentationKey|connectionString|primaryKey|secondaryKey|sharedAccessKey|clientSecret|password|accessToken|refreshToken|token|secret)$') {
        return '[REDACTED]'
    }
    if ($InputObject -is [string]) {
        if ($InputObject -match '^\s*[\{\[]') {
            try {
                $parsed = $InputObject | ConvertFrom-Json -Depth 100 -ErrorAction Stop
                return Protect-Object $parsed
            } catch { }
        }
        return Protect-ExportText $InputObject
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $safe = [ordered]@{}
        foreach ($key in $InputObject.Keys) { $safe["$key"] = Protect-Object $InputObject[$key] "$key" }
        return $safe
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $safe = [ordered]@{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $safe[$property.Name] = Protect-Object $property.Value $property.Name
        }
        return $safe
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        $safe = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $InputObject) { $safe.Add((Protect-Object $item)) }
        return ,$safe.ToArray()
    }
    return $InputObject
}

function ConvertTo-FlatObject {
    param([Parameter(Mandatory = $true)][object]$InputObject)
    $flat = [ordered]@{}
    $properties = if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) { [pscustomobject]@{ Name="$key"; Value=$InputObject[$key] } }
    } else { $InputObject.PSObject.Properties }
    foreach ($p in $properties) {
        $name = $p.Name
        $value = $p.Value
        if ($null -eq $value) { $flat[$name] = $null }
        elseif ($value -is [string] -or $value -is [int] -or $value -is [long] -or $value -is [bool] -or
                $value -is [decimal] -or $value -is [double] -or $value -is [single] -or
                $value -is [datetime] -or $value -is [guid]) { $flat[$name] = $value }
        elseif ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) {
            $flat[$name] = (@($value) | ConvertTo-Json -Depth 10 -Compress)
        } else {
            $flat[$name] = ($value | ConvertTo-Json -Depth 10 -Compress)
        }
    }
    [pscustomobject]$flat
}

function Format-SheetRow {
    param([object]$Row)
    $obj = if ($Row -is [System.Management.Automation.PSCustomObject]) { ConvertTo-FlatObject $Row } else { $Row }
    $props = [ordered]@{}
    foreach ($p in $obj.PSObject.Properties) {
        $value = $p.Value
        if ($value -is [System.Array]) { $value = (Protect-Object $value | ConvertTo-Json -Depth 10 -Compress) }
        elseif ($value -isnot [string] -and $value -isnot [int] -and $value -isnot [long] -and
                $value -isnot [bool] -and $value -isnot [decimal] -and $value -isnot [double] -and
                $value -isnot [single] -and $value -isnot [datetime]) {
            if ($null -ne $value) { $value = (Protect-Object $value | ConvertTo-Json -Depth 10 -Compress) }
        }
        if ($p.Name -in @('BillableGB','NonBillableGB','GB','GBIngested','GBIngestedLookback') -and $value -is [string]) {
            $number = 0.0
            if ([double]::TryParse($value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number)) {
                $value = $number
            }
        }
        if ($value -is [string] -and $value.Length -gt 32000) {
            $value = $value.Substring(0, 32000)
            $props[($p.Name + 'Truncated')] = $true
        }
        if ($value -is [string]) {
            if ($p.Name -eq 'RawJson') {
                try {
                    $parsed = $value | ConvertFrom-Json -Depth 100 -ErrorAction Stop
                    $value = Protect-Object $parsed | ConvertTo-Json -Depth 100 -Compress
                } catch {
                    $value = Protect-ExportText $value
                }
            } else { $value = Protect-ExportText $value }
        }
        $props[$p.Name] = $value
    }
    [pscustomobject]$props
}

function Add-CommonColumns {
    param([object]$Row, [object]$Resource)
    $result = [ordered]@{}
    $resourceId = if ($Resource.ResourceId) { "$($Resource.ResourceId)" } elseif ($Resource.id) { "$($Resource.id)" } else { '' }
    $result.TenantId = $TenantId
    $result.SubscriptionId = $(if ($Resource.subscriptionId) { $Resource.subscriptionId } elseif ($Resource.SubscriptionId) { $Resource.SubscriptionId } else { '' })
    $result.SubscriptionName = $(if ($SubscriptionNames[$result.SubscriptionId]) { $SubscriptionNames[$result.SubscriptionId] } else { '' })
    $result.ResourceGroup = $(if ($Resource.resourceGroup) { $Resource.resourceGroup } elseif ($Resource.ResourceGroup) { $Resource.ResourceGroup } else { '' })
    $result.ResourceName = $(if ($Resource.name) { $Resource.name } elseif ($Resource.ResourceName) { $Resource.ResourceName } else { '' })
    $result.ResourceType = $(if ($Resource.type) { "$($Resource.type)" } elseif ($Resource.ResourceType) { "$($Resource.ResourceType)" } else { '' })
    $result.ResourceId = $resourceId.ToLowerInvariant()
    $result.Location = $(if ($Resource.location) { $Resource.location } elseif ($Resource.Location) { $Resource.Location } else { '' })
    $tags = $(if ($Resource.tags) { $Resource.tags } elseif ($Resource.Tags) { $Resource.Tags } else { @{} })
    $result.Tags = if ($tags -is [string]) { $tags } else { ($tags | ConvertTo-Json -Depth 10 -Compress) }
    if ($Row -is [System.Collections.IDictionary]) {
        foreach ($key in $Row.Keys) { $result[$key] = $Row[$key] }
    } else {
        foreach ($p in $Row.PSObject.Properties) { $result[$p.Name] = $p.Value }
    }
    if ($result.ResourceId) { $result.ResourceId = "$($result.ResourceId)".ToLowerInvariant() }
    [pscustomobject]$result
}

function Invoke-WithRetry {
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [int]$MaxAttempts = 5)
    $attempt = 0
    while ($attempt -lt $MaxAttempts) {
        $attempt++
        try { return & $Script }
        catch {
            $status = $null
            $exception = $_.Exception
            while ($exception -and $null -eq $status) {
                if ($exception.Data.Contains('StatusCode')) { $status = [int]$exception.Data['StatusCode'] }
                elseif ($exception.Response -and $exception.Response.StatusCode) { $status = [int]$exception.Response.StatusCode }
                $exception = $exception.InnerException
            }
            $isTransportFailure = $_.Exception -is [System.Net.Http.HttpRequestException] -or
                $_.Exception -is [System.Net.WebException] -or
                ($_.Exception.InnerException -is [System.Net.Http.HttpRequestException])
            if ($status -eq 429 -or ($status -ge 500 -and $status -le 599) -or ($null -eq $status -and $isTransportFailure)) {
                if ($attempt -ge $MaxAttempts) { throw }
                Start-Sleep -Seconds ([Math]::Pow(2, $attempt))
            } else { throw }
        }
    }
}

function Invoke-GraphQuery {
    param([Parameter(Mandatory = $true)][string]$Query, [string]$Section = 'Graph')
    $all = [System.Collections.Generic.List[object]]::new()
    $skipToken = $null
    do {
        try {
            $params = @{ Query = $Query; First = 1000 }
            if ($skipToken) { $params.SkipToken = $skipToken }
            if ($ManagementGroupId) { $params.ManagementGroup = $ManagementGroupId }
            elseif ($SubscriptionId) { $params.Subscription = $SubscriptionId }
            else { $params.UseTenantScope = $true }
            $page = Invoke-WithRetry -Script { Search-AzGraph @params -ErrorAction Stop }
            $pageData = if ($page.PSObject.Properties.Name -contains 'Data') { @($page.Data) } else { @($page) }
            foreach ($item in $pageData) { $all.Add($item) }
            Save-RawJson -Name "Response_ARG_$Section" -Data @($pageData)
            $skipToken = $page.SkipToken
        } catch {
            Add-ErrorRow $Section 'Tenant/Scope' '' 'Search-AzGraph' $_
            break
        }
    } while ($skipToken)
    return @($all)
}

function Invoke-AzRestRead {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$ApiVersion,
        [string]$Section = 'Rest',
        [switch]$AllowNotFound,
        [string]$NotFoundErrorCode
    )
    $separator = if ($Path.Contains('?')) { '&' } else { '?' }
    $uri = "$($Path.TrimEnd('/'))${separator}api-version=$ApiVersion"
    try {
        $response = Invoke-WithRetry -Script {
            $result = Invoke-AzRestMethod -Method GET -Path $uri -ErrorAction Stop
            if ($result.StatusCode -eq 429 -or ($result.StatusCode -ge 500 -and $result.StatusCode -le 599)) {
                $retryException = [System.Exception]::new("HTTP $($result.StatusCode): $($result.Content)")
                $retryException.Data['StatusCode'] = [int]$result.StatusCode
                throw $retryException
            }
            return $result
        }
        if ($AllowNotFound -and $response.StatusCode -eq 404) { return $null }
        if ($NotFoundErrorCode -and $response.StatusCode -eq 400) {
            $errorBody = $response.Content | ConvertFrom-Json -Depth 100 -ErrorAction Stop
            if ($errorBody.error.code -eq $NotFoundErrorCode) { return $null }
        }
        if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 300) {
            $body = $response.Content | ConvertFrom-Json -Depth 100
            Save-RawJson -Name "Response_ARM_${Section}_$(($Path -split '/')[-1])" -Data $body
            return $body
        }
        throw "HTTP $($response.StatusCode): $($response.Content)"
    } catch {
        Add-ErrorRow $Section $uri '' 'Invoke-AzRestMethod' $_
        return $null
    }
}

function Invoke-LawQuery {
    param(
        [Parameter(Mandatory = $true)][string]$WorkspaceId,
        [Parameter(Mandatory = $true)][string]$Query,
        [Parameter(Mandatory = $true)][string]$Section
    )
    $result = Invoke-WithRetry -Script {
        Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $Query -ErrorAction Stop
    }
    Save-RawJson -Name "Response_Kusto_${Section}_$WorkspaceId" -Data $result
    return $result
}

function ConvertTo-NumericValue {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [ValueType]) { return $Value }
    $parsed = 0.0
    if ([double]::TryParse([string]$Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)) {
        return $parsed
    }
    return $Value
}

function Save-RawJson {
    param([Parameter(Mandatory = $true)][string]$Name, [object]$Data)
    $safe = ($Name -replace '[^A-Za-z0-9_.-]','_')
    if ($safe.StartsWith('Response_')) {
        $script:RawResponseCounter++
        $safe = '{0:D6}_{1}' -f $script:RawResponseCounter, $safe
    }
    if ($safe.Length -gt 150) { $safe = $safe.Substring(0,150) }
    $json = Protect-Object $Data | ConvertTo-Json -Depth 100
    $json | Set-Content -Encoding utf8 (Join-Path $RawFolder "$safe.json")
}

function Show-SectionProgress {
    param([string]$Activity, [int]$Index, [int]$Total)
    Write-Progress -Id 2 -Activity 'Items' -Completed
    Write-Progress -Id 1 -Activity $Activity -Status "Section $Index of $Total" -PercentComplete (($Index / [Math]::Max($Total,1))*100)
}

function Start-ItemProgress {
    param([string]$Activity, [int]$Total)
    $script:ItemProgressActivity = $Activity
    $script:ItemProgressTotal = $Total
    $script:ItemProgressStarted = [DateTimeOffset]::UtcNow
    $script:ItemProgressIndex = 0
    Show-ItemProgress -Completed 0 -Current 'Starting'
}

function Show-ItemProgress {
    param([int]$Completed, [string]$Current)
    $elapsed = [DateTimeOffset]::UtcNow - $script:ItemProgressStarted
    $percent = if ($script:ItemProgressTotal -gt 0) { [Math]::Min(100, 100 * $Completed / $script:ItemProgressTotal) } else { 100 }
    Write-Progress -Id 2 -ParentId 1 -Activity $script:ItemProgressActivity `
        -Status "$Completed / $script:ItemProgressTotal completed | elapsed $($elapsed.ToString('hh\:mm\:ss'))" `
        -CurrentOperation $Current -PercentComplete $percent
}

function Show-NextItemProgress {
    param([string]$Current)
    Show-ItemProgress -Completed $script:ItemProgressIndex -Current $Current
    $script:ItemProgressIndex++
}

function Complete-ItemProgress {
    Show-ItemProgress -Completed $script:ItemProgressTotal -Current 'Finished'
    Write-Progress -Id 2 -Activity $script:ItemProgressActivity -Completed
}

function New-EmptySheetRow {
    param([string]$Name)
    switch ($Name) {
        'Errors' {
            return [pscustomobject][ordered]@{
                Section=''; Scope=''; Resource=''; Operation=''; ErrorMessage=''; Status='No errors'
            }
        }
        'ExcludedResources' {
            return [pscustomobject][ordered]@{
                ResourceType=''; ResourceCount=0; ExclusionReason=''; Status='No excluded resources'
            }
        }
        default { return [pscustomobject][ordered]@{ Status='No data returned' } }
    }
}

function Format-SheetRows {
    param([object[]]$Rows, [string]$Name)
    if (-not $Rows.Count) { $Rows = @(New-EmptySheetRow $Name) }
    $formatted = [System.Collections.Generic.List[object]]::new()
    $columns = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $Rows) {
        $item = Format-SheetRow $row
        $formatted.Add($item)
        foreach ($property in $item.PSObject.Properties) {
            if ($seen.Add($property.Name)) { $columns.Add($property.Name) }
        }
    }
    foreach ($item in $formatted) {
        $values = [ordered]@{}
        foreach ($column in $columns) {
            $property = $item.PSObject.Properties[$column]
            $values[$column] = if ($null -ne $property) { $property.Value } else { $null }
        }
        [pscustomobject]$values
    }
}

function Export-Sheets {
    param([string]$Workbook, [System.Collections.IDictionary]$RowsBySheet)
    Start-ItemProgress 'Exporting Excel sheets' $RowsBySheet.Count
    foreach ($name in $RowsBySheet.Keys) {
        Show-NextItemProgress $name
        $rows = $RowsBySheet[$name]
        $tableName = ($name -replace '[^A-Za-z0-9]','')
        if ($tableName.Length -eq 0) { $tableName = 'Sheet1' }
        if ($tableName.Length -gt 100) { $tableName = $tableName.Substring(0,100) }
        $params = @{ WorksheetName = $name; TableName = $tableName; TableStyle = 'Medium2'; AutoSize = $true; FreezeTopRow = $true }
        if (Test-Path $Workbook) { $params.Append = $true }
        $rows | Export-Excel -Path $Workbook @params
    }
    Complete-ItemProgress
}

# Prerequisite checks
$requiredModules = @('Az.Accounts','Az.ResourceGraph','Az.OperationalInsights','Az.Monitor','ImportExcel')
$missing = @()
foreach ($module in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $module)) { $missing += $module }
}
if ($missing.Count -gt 0) {
    throw "Missing required modules: $($missing -join ', '). Install-Module Az.Accounts,Az.ResourceGraph,Az.OperationalInsights,Az.Monitor,ImportExcel -Scope CurrentUser"
}
foreach ($module in $requiredModules) { Import-Module $module -ErrorAction Stop }

try {
    $context = Get-AzContext
    if (-not $context -or ($TenantId -and $context.Tenant.Id -ne $TenantId)) {
        Write-Host 'No matching Azure context found. Starting device-code sign-in...' -ForegroundColor Cyan
        Connect-AzAccount -Tenant $TenantId -UseDeviceAuthentication | Out-Null
    }
    $context = Get-AzContext
    if ($context.Tenant.Id -ne $TenantId) { throw "Connected tenant '$($context.Tenant.Id)' does not match requested tenant '$TenantId'." }
} catch {
    Write-Error "Azure sign-in failed: $_"
    throw
}

try {
    $allSubscriptions = @(Get-AzSubscription -TenantId $TenantId -ErrorAction Stop)
} catch {
    Add-ErrorRow 'Scope' $TenantId '' 'Get-AzSubscription' $_
    $allSubscriptions = @()
}
$enabledSubscriptions = @($allSubscriptions | Where-Object { $_.State -eq 'Enabled' })
if ($SubscriptionId) {
    $Subscriptions = @($enabledSubscriptions | Where-Object { $_.Id -in $SubscriptionId })
} else { $Subscriptions = $enabledSubscriptions }
if ($Subscriptions.Count -eq 0) {
    throw "No enabled subscriptions are accessible or match the requested scope in tenant '$TenantId'. No assessment workbook will be generated. Check tenant access, refresh the Azure sign-in with Connect-AzAccount -Tenant '$TenantId', and verify Get-AzSubscription -TenantId '$TenantId' returns the expected subscriptions before retrying."
}
$SubscriptionNames = @{}
foreach ($sub in $allSubscriptions) { $SubscriptionNames[$sub.Id] = $sub.Name }

$SkippedSubscriptions = @($allSubscriptions | Where-Object {
    $_.State -ne 'Enabled' -or (-not $Subscriptions.Id -contains $_.Id)
} | ForEach-Object {
    [pscustomobject]@{ SubscriptionId=$_.Id; SubscriptionName=$_.Name; State=$_.State; Reason='Disabled or not selected' }
})

$ScopeRows = [System.Collections.Generic.List[object]]::new()
$WorkspaceRows = [System.Collections.Generic.List[object]]::new()
$AmplSRows = [System.Collections.Generic.List[object]]::new()
$AmplSResourceRows = [System.Collections.Generic.List[object]]::new()
$AmplSPERows = [System.Collections.Generic.List[object]]::new()
$AmplSDnsRows = [System.Collections.Generic.List[object]]::new()
$DceRows = [System.Collections.Generic.List[object]]::new()
$DcrRows = [System.Collections.Generic.List[object]]::new()
$DcrAssociationRows = [System.Collections.Generic.List[object]]::new()
$CoverageRows = [System.Collections.Generic.List[object]]::new()
$ActivityLogRows = [System.Collections.Generic.List[object]]::new()
$EntraRows = [System.Collections.Generic.List[object]]::new()
$LawDailyRows = [System.Collections.Generic.List[object]]::new()
$LawTableIngestionRows = [System.Collections.Generic.List[object]]::new()
$LawSourceRows = [System.Collections.Generic.List[object]]::new()
$AppRows = [System.Collections.Generic.List[object]]::new()
$AvailabilityRows = [System.Collections.Generic.List[object]]::new()
$SmartDetectionRows = [System.Collections.Generic.List[object]]::new()
$AlertRows = [System.Collections.Generic.List[object]]::new()
$ActionRows = [System.Collections.Generic.List[object]]::new()
$ProcessingRows = [System.Collections.Generic.List[object]]::new()
$RoutingRows = [System.Collections.Generic.List[object]]::new()
$ServiceHealthRows = [System.Collections.Generic.List[object]]::new()
$ResourceHealthRows = [System.Collections.Generic.List[object]]::new()
$PolicyRows = [System.Collections.Generic.List[object]]::new()
$RemediationRows = [System.Collections.Generic.List[object]]::new()
$SentinelRows = [System.Collections.Generic.List[object]]::new()
$VNetFlowRows = [System.Collections.Generic.List[object]]::new()
$FlowRows = [System.Collections.Generic.List[object]]::new()
$VNetRows = [System.Collections.Generic.List[object]]::new()
$PrometheusRows = [System.Collections.Generic.List[object]]::new()
$DestRows = [System.Collections.Generic.List[object]]::new()

$SectionIndex = 0
$SectionTotal = $Sections.Count

if ($Sections -contains 'Scope') {
    Show-SectionProgress 'Collecting scope' (++$SectionIndex) $SectionTotal
    $mgQuery = "resourcecontainers | where type =~ 'microsoft.management/managementgroups' | project id,name,type,properties,tags"
    $mgRows = @(Invoke-GraphQuery $mgQuery 'Scope')
    $mgPathQuery = "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project id,name,type,subscriptionId,properties,tags"
    $subResources = @(Invoke-GraphQuery $mgPathQuery 'Scope')
    Start-ItemProgress 'Collecting subscription scope' $Subscriptions.Count
    foreach ($sub in $Subscriptions) {
        Show-NextItemProgress $sub.Name
        $subResource = $subResources | Where-Object { $_.subscriptionId -eq $sub.Id -or $_.name -eq $sub.Id }
        $managementGroupPath = (@($subResource.properties.managementGroupAncestorsChain | ForEach-Object { $_.name }) -join '/')
        $row = [ordered]@{
            SubscriptionId=$sub.Id; SubscriptionName=$sub.Name; State=$sub.State
            ManagementGroupPath=$managementGroupPath
            Tags=$(if ($subResource.tags) { $subResource.tags | ConvertTo-Json -Depth 10 -Compress } else { '{}' })
            HasServiceHealthAlert=$false
        }
        $ScopeRows.Add([pscustomobject]$row)
    }
    Complete-ItemProgress
    foreach ($sub in @($SkippedSubscriptions)) {
        $ScopeRows.Add([pscustomobject][ordered]@{
            SubscriptionId=$sub.SubscriptionId; SubscriptionName=$sub.SubscriptionName; State=$sub.State
            ManagementGroupPath=''; Tags='{}'; HasServiceHealthAlert=$false; AccessStatus=$sub.Reason
        })
    }
    $Sheets['Scope'] = @($ScopeRows)
    $Sheets['ManagementGroups'] = @($mgRows)
}

if ($Sections -contains 'LogAnalytics') {
    Show-SectionProgress 'Collecting Log Analytics workspaces' (++$SectionIndex) $SectionTotal
    $lawResources = @(Invoke-GraphQuery "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'LogAnalytics')
    Start-ItemProgress 'Collecting workspace details and ingestion' $lawResources.Count
    foreach ($law in $lawResources) {
        Show-NextItemProgress $law.name
        $details = Invoke-AzRestRead -Path $law.id -ApiVersion '2023-09-01' -Section 'LogAnalytics'
        $props = if ($details.properties) { $details.properties } else { $law.properties }
        $row = [ordered]@{
            WorkspaceId = $props.customerId
            Sku = $props.sku.name
            PricingTier = $props.sku.name
            CommitmentTier = $props.sku.tier
            DailyCap = $props.workspaceCapping.dailyQuotaGb
            ResetTime = $props.workspaceCapping.dataIngestionCapResetTime
            RetentionDays = $props.retentionInDays
            CreatedDate = $props.createdDate
            AccessControlMode = $props.features.enableLogAccessUsingOnlyResourcePermissions
            LocalAuthenticationDisabled = $props.features.disableLocalAuth
            PublicNetworkAccessForIngestion = $props.publicNetworkAccessForIngestion
            PublicNetworkAccessForQuery = $props.publicNetworkAccessForQuery
            CustomerManagedKey = $props.customerManagedKey
            DedicatedCluster = $props.defaultDataCollectionRuleResourceId
            DefaultDcr = $props.defaultDataCollectionRuleResourceId
            LinkedAmplS = $props.privateLinkScopedResources
            RawJson = ($details | ConvertTo-Json -Depth 100 -Compress)
        }
        $WorkspaceRows.Add((Add-CommonColumns $row $law))

        if (-not $SkipLogQueries) {
            $dailyQuery = "Usage | where TimeGenerated >= ago($LookbackDays`d) | summarize BillableGB=sumif(Quantity, IsBillable==true)/1000.0, NonBillableGB=sumif(Quantity, IsBillable==false)/1000.0 by Day=bin(TimeGenerated,1d)"
            $tableQuery = "Usage | where TimeGenerated >= ago($LookbackDays`d) | summarize GB=sum(Quantity)/1000.0 by DataType, Solution"
            try {
                $daily = Invoke-LawQuery -WorkspaceId $props.customerId -Query $dailyQuery -Section 'LAW_DailyIngestion'
                foreach ($r in @($daily.Results)) {
                    $LawDailyRows.Add((Add-CommonColumns ([ordered]@{
                        WorkspaceId=$props.customerId
                        Date=$r.Day
                        BillableGB=(ConvertTo-NumericValue $r.BillableGB)
                        NonBillableGB=(ConvertTo-NumericValue $r.NonBillableGB)
                    }) $law))
                }
            } catch { Add-ErrorRow 'LAW_DailyIngestion' $law.id $law.name 'Usage query' $_ }
            try {
                $tableUse = Invoke-LawQuery -WorkspaceId $props.customerId -Query $tableQuery -Section 'LAW_TableIngestion'
                foreach ($r in @($tableUse.Results)) {
                    $LawTableIngestionRows.Add((Add-CommonColumns ([ordered]@{
                        WorkspaceId=$props.customerId
                        TableName=$r.DataType
                        Solution=$r.Solution
                        GBIngested=(ConvertTo-NumericValue $r.GB)
                    }) $law))
                }
            } catch { Add-ErrorRow 'LAW_TableIngestion' $law.id $law.name 'Usage query' $_ }

            try {
                $heartbeatQuery = "Heartbeat | summarize AgentChannel=max(SCAgentChannel), AgentSourceSystem=max(SourceSystem), OSName=max(OSName), OSMajorVersion=max(OSMajorVersion), OSMinorVersion=max(OSMinorVersion), AgentVersion=max(Version), LastHeartbeat=max(TimeGenerated), ResourceId=max(_ResourceId) by Computer"
                $heartbeat = Invoke-LawQuery -WorkspaceId $props.customerId -Query $heartbeatQuery -Section 'LAW_Sources'
                foreach ($r in @($heartbeat.Results)) {
                    $LawSourceRows.Add((Add-CommonColumns ([ordered]@{
                        WorkspaceId=$props.customerId
                        SourceType='Heartbeat'
                        Computer=$r.Computer
                        AgentType=$r.AgentChannel
                        AgentSourceSystem=$r.AgentSourceSystem
                        OSName=$r.OSName
                        OSVersion=("$($r.OSMajorVersion).$($r.OSMinorVersion)".Trim('.'))
                        AgentVersion=$r.AgentVersion
                        LastHeartbeat=$r.LastHeartbeat
                        SourceResourceId=$r.ResourceId
                    }) $law))
                }
            } catch { Add-ErrorRow 'LAW_Sources' $law.id $law.name 'Heartbeat query' $_ }

            if ($IncludeResourceLevelIngestion) {
                $shortWindow = [Math]::Max(1,[Math]::Min(7,$LookbackDays))
                $resourceQuery = "union withsource=TableName * | where TimeGenerated >= ago($shortWindow`d) | where isnotempty(_ResourceId) | summarize GB=sum(_BilledSize)/1000000000.0 by _ResourceId | top 100 by GB desc"
                try {
                    $resourceUse = Invoke-LawQuery -WorkspaceId $props.customerId -Query $resourceQuery -Section 'LAW_Sources_ResourceLevel'
                    foreach ($r in @($resourceUse.Results)) {
                        $LawSourceRows.Add((Add-CommonColumns ([ordered]@{
                            WorkspaceId=$props.customerId; SourceType='ResourceLevelIngestion'; ResourceId=$r._ResourceId
                            GBIngested=$r.GB; ShortWindowDays=$shortWindow
                        }) $law))
                    }
                } catch { Add-ErrorRow 'LAW_Sources' $law.id $law.name 'Resource-level usage query' $_ }
            }
        }

        # Linked services and solutions
        $solutions = Invoke-AzRestRead -Path "/subscriptions/$($law.subscriptionId)/resourceGroups/$($law.resourceGroup)/providers/Microsoft.OperationsManagement/solutions" -ApiVersion '2015-11-01-preview' -Section 'LogAnalytics'
        foreach ($solution in @($solutions.value)) {
            $LawSourceRows.Add((Add-CommonColumns ([ordered]@{
                WorkspaceId=$props.customerId; SourceType='InstalledSolution'; SourceName=$solution.name
                RawJson=($solution|ConvertTo-Json -Depth 50 -Compress)
            }) $solution))
        }

    }

    Complete-ItemProgress
    $diagSettings = @()
    Start-ItemProgress 'Collecting workspace diagnostic sources' $lawResources.Count
    foreach ($law in $lawResources) {
        Show-NextItemProgress $law.name
        $settings = Invoke-AzRestRead -Path "$($law.id)/providers/microsoft.insights/diagnosticSettings" -ApiVersion '2021-05-01-preview' -Section 'LAW_Sources'
        foreach ($setting in @($settings.value)) {
            foreach ($dst in @($setting.properties.logs)) {
                if ($dst.enabled) {
                    $LawSourceRows.Add((Add-CommonColumns ([ordered]@{
                        WorkspaceId=$law.name; SourceType='DiagnosticSetting'; SourceName=$setting.name
                        SourceResourceId=$law.id; DestinationWorkspaceId=$($setting.properties.workspaceId)
                        Category=$dst.category; CategoryGroup=$dst.categoryGroup
                    }) $law))
                }
            }
        }
    }

    Complete-ItemProgress
    $Sheets['LogAnalytics'] = @($WorkspaceRows)
    $Sheets['LAW_DailyIngestion'] = @($LawDailyRows)
    $Sheets['LAW_TableIngestion'] = @($LawTableIngestionRows)
    $Sheets['LAW_Sources'] = @($LawSourceRows)
}

if ($Sections -contains 'AMPLS') {
    Show-SectionProgress 'Collecting AMPLS' (++$SectionIndex) $SectionTotal
    $amplsResources = @(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/privateLinkScopes' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AMPLS')
    Start-ItemProgress 'Collecting private link scopes and endpoints' $amplsResources.Count
    foreach ($scope in $amplsResources) {
        Show-NextItemProgress $scope.name
        $details = Invoke-AzRestRead -Path $scope.id -ApiVersion '2021-07-01-preview' -Section 'AMPLS'
        $props = if ($details.properties) { $details.properties } else { $scope.properties }
        $AmplSRows.Add((Add-CommonColumns ([ordered]@{
            IngestionAccessMode=$props.accessModeSettings.ingestionAccessMode
            QueryAccessMode=$props.accessModeSettings.queryAccessMode
            Exclusions=($props.accessModeSettings.exclusions|ConvertTo-Json -Depth 20 -Compress)
            RawJson=($details|ConvertTo-Json -Depth 100 -Compress)
        }) $scope))

        $scoped = Invoke-AzRestRead -Path "$($scope.id)/scopedResources" -ApiVersion '2021-07-01-preview' -Section 'AMPLS'
        foreach ($item in @($scoped.value)) {
            $AmplSResourceRows.Add((Add-CommonColumns ([ordered]@{
                AMPLSName=$scope.name
                ScopedResourceName=$item.name
                ScopedResourceId=$item.properties.linkedResourceId
                ProvisioningState=$item.properties.provisioningState
            }) $scope))
        }

        $privateEndpoints = Invoke-AzRestRead -Path "$($scope.id)/privateEndpointConnections" -ApiVersion '2021-07-01-preview' -Section 'AMPLS'
        foreach ($pe in @($privateEndpoints.value)) {
            $peId = $pe.properties.privateEndpoint.id
            if (-not $peId) {
                Add-ErrorRow 'AMPLS' $scope.id $pe.name 'Read private endpoint details' 'Private endpoint resource ID was not returned by the connection.'
                continue
            }
            $peDetails = Invoke-AzRestRead -Path $peId -ApiVersion '2023-11-01' -Section 'AMPLS'
            $subnetId = $peDetails.properties.subnet.id
            $networkInterfaces = @($peDetails.properties.networkInterfaces)
            $privateIps = @(
                $peDetails.properties.ipConfigurations | ForEach-Object { $_.properties.privateIPAddress }
                $peDetails.properties.customDnsConfigs | ForEach-Object { $_.ipAddresses }
            )
            foreach ($nic in $networkInterfaces) {
                if ($nic.id) {
                    $nicDetails = Invoke-AzRestRead -Path $nic.id -ApiVersion '2023-09-01' -Section 'AMPLS_PrivateEndpoints'
                    $privateIps += @($nicDetails.properties.ipConfigurations | ForEach-Object { $_.properties.privateIPAddress })
                }
            }
            $privateIps = @($privateIps | Where-Object { $_ } | Sort-Object -Unique)
            $AmplSPERows.Add((Add-CommonColumns ([ordered]@{
                AMPLSName=$scope.name
                PrivateEndpointName=$pe.name
                Subnet=$subnetId
                VNet=$($subnetId -replace '/subnets.*$','')
                ConnectionState=$pe.properties.privateLinkServiceConnectionState.status
                PrivateIPs=($privateIps -join ';')
                NetworkInterfaceId=$(if($networkInterfaces.Count){$networkInterfaces[0].id}else{''})
            }) $scope))
        }
    }

    Complete-ItemProgress
    $dnsNames = @(
        'privatelink.monitor.azure.com','privatelink.oms.opinsights.azure.com',
        'privatelink.ods.opinsights.azure.com','privatelink.agentsvc.azure-automation.net',
        'privatelink.blob.core.windows.net'
    )
    $dnsZones = @(Invoke-GraphQuery "resources | where type =~ 'microsoft.network/privatednszones' | where name in~ ('$($dnsNames -join "','")') | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AMPLS_DNS')
    Start-ItemProgress 'Collecting private DNS zones' $dnsZones.Count
    foreach ($zone in $dnsZones) {
        Show-NextItemProgress $zone.name
        $vnetLinks = Invoke-AzRestRead -Path "$($zone.id)/virtualNetworkLinks" -ApiVersion '2020-06-01' -Section 'AMPLS_DNS'
        $records = Invoke-AzRestRead -Path "$($zone.id)/a" -ApiVersion '2020-06-01' -Section 'AMPLS_DNS'
        $AmplSDnsRows.Add((Add-CommonColumns ([ordered]@{
            ZoneName=$zone.name
            VnetLinkCount=@($vnetLinks.value).Count
            VnetLinks=(@($vnetLinks.value)|ForEach-Object{$_.properties.virtualNetwork.id}|ConvertTo-Json -Depth 10 -Compress)
            ARecordCount=@($records.value).Count
            ARecords=(@($records.value)|ConvertTo-Json -Depth 20 -Compress)
            AMPLSAssociation='None or not directly discoverable'
        }) $zone))
    }

    Complete-ItemProgress
    $Sheets['AMPLS'] = @($AmplSRows)
    $Sheets['AMPLS_ScopedResources'] = @($AmplSResourceRows)
    $Sheets['AMPLS_PrivateEndpoints'] = @($AmplSPERows)
    $Sheets['AMPLS_DNS'] = @($AmplSDnsRows)
}

if ($Sections -contains 'DCR') {
    Show-SectionProgress 'Collecting DCE and DCR' (++$SectionIndex) $SectionTotal
    $dceResources = @(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/datacollectionendpoints' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'DCE')
    Start-ItemProgress 'Collecting data collection endpoints' $dceResources.Count
    foreach ($dce in $dceResources) {
        Show-NextItemProgress $dce.name
        $details = Invoke-AzRestRead -Path $dce.id -ApiVersion '2022-06-01' -Section 'DCE'
        $p = if ($details.properties) { $details.properties } else { $dce.properties }
        $DceRows.Add((Add-CommonColumns ([ordered]@{
            DetailsSource=$(if($details.properties){'ARM REST'}else{'Resource Graph'})
            PublicNetworkAccess=$p.publicNetworkAccess
            AMPLSAssociation=$p.privateLinkScopedResources
            LogsIngestionEndpoint=$p.logsIngestion.endpoint
            ConfigurationAccessEndpoint=$p.configurationAccess.endpoint
            RawJson=($details|ConvertTo-Json -Depth 100 -Compress)
        }) $dce))
    }

    Complete-ItemProgress
    $dcrResources = @(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/datacollectionrules' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'DCR')
    Start-ItemProgress 'Collecting data collection rules' $dcrResources.Count
    foreach ($dcr in $dcrResources) {
        Show-NextItemProgress $dcr.name
        $details = Invoke-AzRestRead -Path $dcr.id -ApiVersion '2022-06-01' -Section 'DCR'
        $p = $details.properties
        $destinationText = if ($p.destinations) { ($p.destinations|ConvertTo-Json -Depth 50 -Compress) } else { '' }
        $dataSourcesText = if ($p.dataSources) { ($p.dataSources|ConvertTo-Json -Depth 50 -Compress) } else { '' }
        $purposeParts = @()
        if ($p.dataSources.windowsEventLogs) { $purposeParts += 'Windows Event Logs' }
        if ($p.dataSources.performanceCounters) { $purposeParts += 'Perf' }
        if ($p.dataSources.syslog) { $purposeParts += 'Syslog' }
        if ($p.dataSources.extensions) { $purposeParts += (@($p.dataSources.extensions.name) -join ',') }
        if ($p.destinations.logAnalytics) { $purposeParts += (@($p.destinations.logAnalytics.name) -join ',') }
        $DcrRows.Add((Add-CommonColumns ([ordered]@{
            Kind=$details.kind
            Description=$p.description
            DCE=$p.dataCollectionEndpointId
            DataSources=$dataSourcesText
            Streams=($p.streams|ConvertTo-Json -Depth 50 -Compress)
            Destinations=$destinationText
            TransformKql=$p.transformKql
            Purpose=($purposeParts -join ' -> ')
            RawJson=($details|ConvertTo-Json -Depth 100 -Compress)
        }) $dcr))
    }

    Complete-ItemProgress
    $associations = @(Invoke-GraphQuery "insightsresources | where type =~ 'microsoft.insights/datacollectionruleassociations' or type =~ 'microsoft.insights/datacollectionendpointassociations' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'DCR_Associations')
    Start-ItemProgress 'Collecting data collection associations' $associations.Count
    foreach ($a in $associations) {
        Show-NextItemProgress $a.name
        $DcrAssociationRows.Add((Add-CommonColumns ([ordered]@{
            AssociationName=$a.name
            MappedResourceId=$a.properties.resourceId
            DCROrDCE=$a.properties.dataCollectionRuleId
            DCE=$a.properties.dataCollectionEndpointId
            ProvisioningState=$a.properties.provisioningState
            RawJson=($a|ConvertTo-Json -Depth 100 -Compress)
        }) $a))
        $LawSourceRows.Add((Add-CommonColumns ([ordered]@{
            SourceType='DCRAssociation'
            SourceResourceId=$a.properties.resourceId
            DCRResourceId=$a.properties.dataCollectionRuleId
            DCEResourceId=$a.properties.dataCollectionEndpointId
            ProvisioningState=$a.properties.provisioningState
        }) $a))
    }
    Complete-ItemProgress
    $Sheets['DCE'] = @($DceRows)
    $Sheets['DCR'] = @($DcrRows)
    $Sheets['DCR_Associations'] = @($DcrAssociationRows)
}

function Test-ExcludedType {
    param([string]$Type)
    $t = $Type.ToLowerInvariant()
    foreach ($never in @($ProtectedResourceTypes + $NeverExclude)) {
        if ($t -eq $never -or $t.StartsWith("$never/")) { return $false }
    }
    foreach ($pattern in $AppliedExclusions) {
        $p = $pattern.ToLowerInvariant()
        if ($p.EndsWith('/*')) {
            if ($t.StartsWith($p.TrimEnd('*'))) { return $true }
        } elseif ($t -eq $p) { return $true }
    }
    return $false
}

if ($Sections -contains 'MonitoringCoverage') {
    Show-SectionProgress 'Collecting monitoring coverage' (++$SectionIndex) $SectionTotal
    $resourceQuery = "resources | where type !startswith 'microsoft.security/' and type !startswith 'microsoft.automation/automationaccounts' and type !startswith 'microsoft.dashboard/grafana' | where type !in~ ('microsoft.insights/workbooks','microsoft.portal/dashboards','microsoft.network/networkwatchers') | project id,name,type,location,tags,resourceGroup,subscriptionId,managedBy"
    $resources = @(Invoke-GraphQuery $resourceQuery 'MonitoringCoverage')
    $rgQuery = "resourcecontainers | where type =~ 'microsoft.resources/resourcegroups' | project id,name,type,properties,tags,managedBy"
    $resourceGroups = @(Invoke-GraphQuery $rgQuery 'MonitoringCoverage')
    $managedRgIds = @($resourceGroups | Where-Object { $_.managedBy -or $_.properties.managedBy } | ForEach-Object { $_.id.ToLowerInvariant() })

    foreach ($rg in $resourceGroups) {
        $parent = $rg.managedBy; if (-not $parent) { $parent = $rg.properties.managedBy }
        if ($parent) {
            $ExcludedResources.Add([pscustomobject][ordered]@{
                ResourceType='Managed resource group'
                ResourceCount=@($resources | Where-Object { $_.resourceGroup -ieq $rg.name }).Count
                ExclusionReason="Managed resource group managedBy=$parent"
                ManagedBy=$parent
                ResourceGroup=$rg.name
            })
        }
    }

    $eligibleResources = @($resources | Where-Object {
        $resourceGroupId = "/subscriptions/$($_.subscriptionId)/resourcegroups/$($_.resourceGroup)"
        -not ($managedRgIds -contains $resourceGroupId.ToLowerInvariant()) -and
            -not (Test-ExcludedType "$($_.type)")
    })
    $categorySamples = @($eligibleResources | Group-Object { "$($_.type)".ToLowerInvariant() } | ForEach-Object { $_.Group[0] })
    Start-ItemProgress 'Checking diagnostic support (parallel)' $categorySamples.Count
    $categoryCompleted = 0
    $categoryResults = @($categorySamples | ForEach-Object -Parallel {
        $resource = $_
        $support = 'Unknown'
        $errorMessage = ''
        $body = $null
        $path = "$($resource.id)/providers/microsoft.insights/diagnosticSettingsCategories?api-version=2021-05-01-preview"
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                Import-Module Az.Accounts -ErrorAction Stop
                $response = Invoke-AzRestMethod -Method GET -Path $path -DefaultProfile $using:context -ErrorAction Stop
                if ($response.StatusCode -eq 429 -or ($response.StatusCode -ge 500 -and $response.StatusCode -le 599)) {
                    $retryException = [System.Exception]::new("HTTP $($response.StatusCode): $($response.Content)")
                    $retryException.Data['StatusCode'] = [int]$response.StatusCode
                    throw $retryException
                }
                if ($response.StatusCode -eq 400) {
                    $errorBody = $response.Content | ConvertFrom-Json -Depth 100 -ErrorAction Stop
                    if ($errorBody.code -eq 'ResourceTypeNotSupported' -or $errorBody.error.code -eq 'ResourceTypeNotSupported') {
                        $body = $errorBody
                        $support = 'NotSupported'
                        break
                    }
                }
                if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
                    throw "HTTP $($response.StatusCode): $($response.Content)"
                }
                $body = $response.Content | ConvertFrom-Json -Depth 100
                $logs = @($body.value | Where-Object { $_.properties.categoryType -in @('Logs','Log') })
                $metrics = @($body.value | Where-Object { $_.properties.categoryType -in @('Metrics','Metric') })
                if ($logs.Count -gt 0) { $support = 'LogsSupported' }
                elseif ($metrics.Count -gt 0) { $support = 'MetricsOnly' }
                else { $support = 'NotSupported' }
                break
            } catch {
                $status = $null
                if ($_.Exception.Data.Contains('StatusCode')) { $status = [int]$_.Exception.Data['StatusCode'] }
                elseif ($_.Exception.Response -and $_.Exception.Response.StatusCode) { $status = [int]$_.Exception.Response.StatusCode }
                $transient = $status -eq 429 -or ($status -ge 500 -and $status -le 599) -or
                    $_.Exception -is [System.Net.Http.HttpRequestException] -or
                    $_.Exception -is [System.Net.WebException]
                if ($transient -and $attempt -lt 5) { Start-Sleep -Seconds ([Math]::Pow(2, $attempt)); continue }
                $errorMessage = $_.Exception.Message
                break
            }
        }
        [pscustomobject]@{ ResourceType="$($resource.type)".ToLowerInvariant(); Support=$support; ErrorMessage=$errorMessage; RawResponse=$body }
    } -ThrottleLimit $ThrottleLimit | ForEach-Object {
        $categoryCompleted++
        Show-ItemProgress -Completed $categoryCompleted -Current $_.ResourceType
        $_
    })
    Complete-ItemProgress
    foreach ($result in $categoryResults) {
        $CategoryCache[$result.ResourceType] = $result.Support
        if ($result.RawResponse) { Save-RawJson -Name "Response_ARM_DiagnosticSettingCategories_$($result.ResourceType)" -Data $result.RawResponse }
        if ($result.ErrorMessage) {
            Add-ErrorRow 'MonitoringCoverage' 'Tenant/Scope' $result.ResourceType 'Read diagnostic setting categories' $result.ErrorMessage
        }
    }

    $diagnosticResources = @($eligibleResources | Where-Object {
        -not $SkipDiagnosticSettings -and $CategoryCache["$($_.type)".ToLowerInvariant()] -ne 'NotSupported'
    })
    Start-ItemProgress 'Reading diagnostic settings (parallel)' $diagnosticResources.Count
    $diagnosticCompleted = 0
    $diagnosticResults = @($diagnosticResources | ForEach-Object -Parallel {
        $resource = $_
        $settings = @()
        $errorMessage = ''
        $body = $null
        $path = "$($resource.id)/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview"
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                Import-Module Az.Accounts -ErrorAction Stop
                $response = Invoke-AzRestMethod -Method GET -Path $path -DefaultProfile $using:context -ErrorAction Stop
                if ($response.StatusCode -eq 429 -or ($response.StatusCode -ge 500 -and $response.StatusCode -le 599)) {
                    $retryException = [System.Exception]::new("HTTP $($response.StatusCode): $($response.Content)")
                    $retryException.Data['StatusCode'] = [int]$response.StatusCode
                    throw $retryException
                }
                if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
                    throw "HTTP $($response.StatusCode): $($response.Content)"
                }
                $body = $response.Content | ConvertFrom-Json -Depth 100
                $settings = @($body.value)
                break
            } catch {
                $status = $null
                if ($_.Exception.Data.Contains('StatusCode')) { $status = [int]$_.Exception.Data['StatusCode'] }
                elseif ($_.Exception.Response -and $_.Exception.Response.StatusCode) { $status = [int]$_.Exception.Response.StatusCode }
                $transient = $status -eq 429 -or ($status -ge 500 -and $status -le 599) -or
                    $_.Exception -is [System.Net.Http.HttpRequestException] -or
                    $_.Exception -is [System.Net.WebException]
                if ($transient -and $attempt -lt 5) { Start-Sleep -Seconds ([Math]::Pow(2, $attempt)); continue }
                $errorMessage = $_.Exception.Message
                break
            }
        }
        [pscustomobject]@{ ResourceId="$($resource.id)".ToLowerInvariant(); Settings=$settings; ErrorMessage=$errorMessage; RawResponse=$body }
    } -ThrottleLimit $ThrottleLimit | ForEach-Object {
        $diagnosticCompleted++
        Show-ItemProgress -Completed $diagnosticCompleted -Current $_.ResourceId
        $_
    })
    Complete-ItemProgress
    $diagnosticSettingsByResourceId = @{}
    $diagnosticErrorsByResourceId = @{}
    foreach ($result in $diagnosticResults) {
        $diagnosticSettingsByResourceId[$result.ResourceId] = @($result.Settings)
        if ($result.RawResponse) { Save-RawJson -Name "Response_ARM_DiagnosticSettings_$($result.ResourceId)" -Data $result.RawResponse }
        if ($result.ErrorMessage) {
            $diagnosticErrorsByResourceId[$result.ResourceId] = $true
            Add-ErrorRow 'MonitoringCoverage' $result.ResourceId '' 'Read diagnostic settings' $result.ErrorMessage
        }
    }

    Start-ItemProgress 'Assessing resource monitoring coverage' $resources.Count
    foreach ($resource in $resources) {
        Show-NextItemProgress $resource.name
        $type = "$($resource.type)"
        $typeLower = $type.ToLowerInvariant()
        $rgId = "/subscriptions/$($resource.subscriptionId)/resourcegroups/$($resource.resourceGroup)"
        $isManaged = $managedRgIds -contains $rgId.ToLowerInvariant()
        if ($isManaged) { continue }
        if (Test-ExcludedType $typeLower) {
            $reason = if ($LowValueTypes -contains $typeLower) { 'Low-value type excluded unless -IncludeLowValueTypes' } else { 'Default exclusion list' }
            $excluded = $ExcludedResources | Where-Object { $_.ResourceType -ieq $type }
            if ($excluded) { $excluded.ResourceCount++ } else {
                $ExcludedResources.Add([pscustomobject][ordered]@{
                    ResourceType=$type; ResourceCount=1; ExclusionReason=$reason
                })
            }
            continue
        }

        $support = if ($CategoryCache.ContainsKey($typeLower)) { $CategoryCache[$typeLower] } else { 'Unknown' }

        $settingCount=0; $enabledLogs=@(); $enabledGroups=@(); $metricsEnabled=$false
        $diagnosticLogConfiguration=[System.Collections.Generic.List[object]]::new()
        $diagnosticMetricConfiguration=[System.Collections.Generic.List[object]]::new()
        $destinations=@(); $crossSub=$false; $tableType=''
        if ($support -ne 'NotSupported' -and -not $SkipDiagnosticSettings) {
            $settings = $diagnosticSettingsByResourceId[$resource.id.ToLowerInvariant()]
            foreach ($setting in @($settings)) {
                if ($null -eq $setting) { continue }
                $settingCount++
                $configuredLogs = @($setting.properties.logs | ForEach-Object {
                    [pscustomobject][ordered]@{
                        Category=$_.category
                        CategoryGroup=$_.categoryGroup
                        Enabled=$_.enabled
                    }
                })
                $diagnosticLogConfiguration.Add([pscustomobject][ordered]@{
                    SettingName=$setting.name
                    Logs=$configuredLogs
                })
                foreach ($log in @($setting.properties.logs)) {
                    if ($log.enabled) {
                        if ($log.category) { $enabledLogs += $log.category }
                        if ($log.categoryGroup) { $enabledGroups += $log.categoryGroup }
                    }
                }
                $configuredMetrics = @($setting.properties.metrics | ForEach-Object {
                    [pscustomobject][ordered]@{ Category=$_.category; Enabled=$_.enabled }
                })
                $diagnosticMetricConfiguration.Add([pscustomobject][ordered]@{
                    SettingName=$setting.name
                    Metrics=$configuredMetrics
                })
                foreach ($metric in @($setting.properties.metrics)) { if ($metric.enabled) { $metricsEnabled=$true } }
                if ($setting.properties.workspaceId) {
                    $destinations += 'Log Analytics'
                    $tableType=$setting.properties.destinationDetails.tableType
                    if ($setting.properties.workspaceId -match '/subscriptions/([^/]+)' -and $Matches[1] -ne $resource.subscriptionId) { $crossSub=$true }
                    $LawSourceRows.Add((Add-CommonColumns ([ordered]@{
                        WorkspaceId=$setting.properties.workspaceId
                        SourceType='DiagnosticSetting'
                        SourceResourceId=$resource.id
                        DiagnosticSettingName=$setting.name
                        EnabledLogCategories=(@($setting.properties.logs|Where-Object enabled|ForEach-Object{$_.category;$_.categoryGroup})-join ';')
                        MetricsEnabled=$(@($setting.properties.metrics|Where-Object enabled).Count -gt 0)
                    }) $resource))
                }
                if ($setting.properties.storageAccountId) { $destinations += 'Storage' }
                if ($setting.properties.eventHubAuthorizationRuleId) { $destinations += 'Event Hub' }
                if ($setting.properties.marketplacePartnerId) { $destinations += 'Partner solution' }
            }
        }

        $amaExt=''; $legacyExt=''; $dependencyExt=''; $isLegacy=$false
        $associatedDcr=@()
        $powerState=''
        $arcStatus=''
        if ($typeLower -in @('microsoft.compute/virtualmachines','microsoft.compute/virtualmachinescalesets','microsoft.hybridcompute/machines')) {
            $extensionsPath = "$($resource.id)/extensions"
            $extensionApiVersion = if ($typeLower -eq 'microsoft.hybridcompute/machines') { '2024-07-10' } else { '2023-09-01' }
            $ext = Invoke-AzRestRead -Path $extensionsPath -ApiVersion $extensionApiVersion -Section 'MonitoringCoverage'
            foreach ($e in @($ext.value)) {
                $publisher = "$($e.properties.publisher)"
                $typeName = "$($e.properties.type)"
                $name = "$($e.name)"
                $version = "$($e.properties.typeHandlerVersion)"
                if ($publisher -ieq 'Microsoft.Azure.Monitor' -or $typeName -match 'AzureMonitor') { $amaExt="$name $version" }
                if ($publisher -ieq 'Microsoft.EnterpriseCloud.Monitoring' -or $typeName -match 'MMA|OmsAgent') { $legacyExt="$name $version"; $isLegacy=$true }
                if ($typeName -match 'Dependency') { $dependencyExt="$name $version" }
            }
            $assoc = Invoke-AzRestRead -Path "$($resource.id)/providers/microsoft.insights/dataCollectionRuleAssociations" -ApiVersion '2022-06-01' -Section 'DCR_Associations'
            $associatedDcr=@($assoc.value.properties.dataCollectionRuleId)
            if ($typeLower -eq 'microsoft.hybridcompute/machines') {
                $arcMachine = Invoke-AzRestRead -Path $resource.id -ApiVersion '2024-07-10' -Section 'MonitoringCoverage'
                $arcStatus = $arcMachine.properties.status
            } else {
                $vmView = Invoke-AzRestRead -Path "$($resource.id)/instanceView" -ApiVersion '2023-09-01' -Section 'MonitoringCoverage'
                $powerState=@($vmView.statuses | Where-Object {$_.code -like 'PowerState/*'}).displayStatus -join ';'
            }
        }

        $aksAddOn=''; $aksWorkspace=''; $promWorkspace=''; $nodeRgCount=$null
        if ($typeLower -eq 'microsoft.containerservice/managedclusters') {
            $aks = Invoke-AzRestRead -Path $resource.id -ApiVersion '2024-05-01' -Section 'MonitoringCoverage'
            $addons=$aks.properties.addonProfiles
            $oms=$addons.omsagent
            if ($oms.enabled) { $aksAddOn='Enabled'; $aksWorkspace=$oms.config.logAnalyticsWorkspaceResourceID }
            $azureMonitor=$addons.azuremonitor
            if ($azureMonitor.enabled) { $promWorkspace=$azureMonitor.config.AzureMonitorWorkspaceResourceId }
            $nodeRg=$aks.properties.nodeResourceGroup
            if ($nodeRg) {
                $nodeResources=@(Invoke-GraphQuery "resources | where resourceGroup =~ '$nodeRg' | summarize resourceCount=count()" 'MonitoringCoverage')
                $nodeRgCount=if($nodeResources.Count){$nodeResources[0].resourceCount}else{$null}
            }
        }

        $appInsightsResource=''
        if ($typeLower -in @('microsoft.web/sites','microsoft.web/sites/slots')) {
            $hidden = $resource.tags.'hidden-link:Application Insights'
            if ($hidden) { $appInsightsResource=$hidden }
        }

        $row=[ordered]@{
            DiagnosticSupport=$support
            DiagnosticSettingsStatus=$(if($SkipDiagnosticSettings){'Skipped'}elseif($support -eq 'NotSupported'){'Not supported'}elseif($diagnosticErrorsByResourceId.ContainsKey($resource.id.ToLowerInvariant())){'Error'}else{'Collected'})
            DiagnosticSettingCount=$settingCount
            EnabledLogCategories=(@($enabledLogs)|Sort-Object -Unique)-join ';'
            EnabledCategoryGroups=(@($enabledGroups)|Sort-Object -Unique)-join ';'
            DiagnosticLogConfiguration=($diagnosticLogConfiguration.ToArray()|ConvertTo-Json -Depth 30 -Compress)
            DiagnosticMetricConfiguration=($diagnosticMetricConfiguration.ToArray()|ConvertTo-Json -Depth 20 -Compress)
            MetricsEnabled=$metricsEnabled
            Destinations=(@($destinations)|Sort-Object -Unique)-join ';'
            DestinationSubscriptionIsDifferent=$crossSub
            WorkspaceDestinationTableType=$tableType
            AMAExtension=$amaExt
            LegacyMMAExtension=$legacyExt
            IsLegacyAgent=$isLegacy
            DependencyAgent=$dependencyExt
            AssociatedDCRs=(@($associatedDcr)|Join-String -Separator ';')
            PowerState=$powerState
            ArcAgentStatus=$arcStatus
            AksContainerInsights=$aksAddOn
            AksLogAnalyticsWorkspace=$aksWorkspace
            ManagedPrometheusWorkspace=$promWorkspace
            ManagedNodeResourceGroupCount=$nodeRgCount
            LinkedApplicationInsights=$appInsightsResource
            EnvironmentTag=$(if($resource.tags.Environment){$resource.tags.Environment}else{$resource.tags.environment})
            CriticalityTag=$(if($resource.tags.Criticality){$resource.tags.Criticality}else{$resource.tags.criticality})
            HasAlertRule=$false
        }
        $CoverageRows.Add((Add-CommonColumns $row $resource))
    }

    Complete-ItemProgress
    Start-ItemProgress 'Collecting subscription activity diagnostics' $Subscriptions.Count
    foreach ($sub in $Subscriptions) {
        Show-NextItemProgress $sub.Name
        $settingsPath="/subscriptions/$($sub.Id)/providers/microsoft.insights/diagnosticSettings"
        $settings=Invoke-AzRestRead -Path $settingsPath -ApiVersion '2021-05-01-preview' -Section 'ActivityLogDiagnostics'
        foreach ($setting in @($settings.value)) {
            $ActivityLogRows.Add([pscustomobject][ordered]@{
                TenantId=$TenantId; SubscriptionId=$sub.Id; SubscriptionName=$sub.Name
                Name=$setting.name; EnabledCategories=(@($setting.properties.logs|Where-Object enabled|ForEach-Object{$_.categoryGroup;$_.category})-join ';')
                WorkspaceId=$setting.properties.workspaceId; StorageAccountId=$setting.properties.storageAccountId
                EventHubAuthorizationRuleId=$setting.properties.eventHubAuthorizationRuleId
                MarketplacePartnerId=$setting.properties.marketplacePartnerId
                RawJson=($setting|ConvertTo-Json -Depth 100 -Compress)
            })
        }
    }

    Complete-ItemProgress
    $Sheets['MonitoringCoverage']=@($CoverageRows)
    $Sheets['ActivityLogDiagnosticSettings']=@($ActivityLogRows)
    $Sheets['ExcludedResources']=@($ExcludedResources)
}

$smartRules = @()
if ($Sections -contains 'AppInsights' -or $Sections -contains 'Alerts') {
    $smartRules = @(Invoke-GraphQuery "resources | where type =~ 'microsoft.alertsmanagement/smartdetectoralertrules' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'SmartDetection')
}

if ($Sections -contains 'AppInsights') {
    Show-SectionProgress 'Collecting Application Insights' (++$SectionIndex) $SectionTotal
    $apps=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/components' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AppInsights')
    Start-ItemProgress 'Collecting Application Insights details' $apps.Count
    foreach ($app in $apps) {
        Show-NextItemProgress $app.name
        $details=Invoke-AzRestRead -Path $app.id -ApiVersion '2020-02-02' -Section 'AppInsights'
        $p=if($details.properties){$details.properties}else{$app.properties}
        $workspace=$p.WorkspaceResourceId
        $classic=([string]::IsNullOrWhiteSpace($workspace))
        $AppRows.Add((Add-CommonColumns ([ordered]@{
            WorkspaceBased=$(-not $classic)
            Classic=$classic
            LinkedWorkspace=$workspace
            IngestionMode=$p.IngestionMode
            RetentionDays=$p.retentionInDays
            DailyCap=$p.DailyDataVolumeInGB
            SamplingPercentage=$p.SamplingPercentage
            LocalAuthenticationDisabled=$p.DisableLocalAuth
            PublicNetworkAccessForIngestion=$p.publicNetworkAccessForIngestion
            PublicNetworkAccessForQuery=$p.publicNetworkAccessForQuery
            AMPLSLink=$p.privateLinkScopedResources
            ApplicationType=$p.Application_Type
            RawJson=($details|ConvertTo-Json -Depth 100 -Compress)
        }) $app))

        $tests=Invoke-AzRestRead -Path "$($app.id)/webtests" -ApiVersion '2015-05-01' -Section 'AvailabilityTests'
        foreach($test in @($tests.value)){
            $tp=$test.properties
            $AvailabilityRows.Add((Add-CommonColumns ([ordered]@{
                AvailabilityTestName=$test.name
                Kind=$test.kind
                Frequency=$tp.frequency
                TestLocations=($tp.locations|ConvertTo-Json -Depth 20 -Compress)
                Enabled=$tp.enabled
                AppInsightsResourceId=$app.id
                LinkedAlert=$false
            }) $test))
        }

        if ($classic) {
            $export=Invoke-AzRestRead -Path "$($app.id)/exportconfiguration" -ApiVersion '2015-05-01' -Section 'AppInsights'
            $exports=if($export -is [array]){@($export)}elseif($export.value){@($export.value)}elseif($export){@($export)}else{@()}
            foreach($item in $exports){
                $DestRows.Add((Add-CommonColumns ([ordered]@{
                    DestinationType='LegacyContinuousExport'
                    SourceResourceId=$app.id
                    StorageAccountId=$item.DestinationStorageLocationId
                    RawJson=($item|ConvertTo-Json -Depth 100 -Compress)
                }) $app))
            }
        }
    }
    Complete-ItemProgress
    foreach($rule in $smartRules){
        $SmartDetectionRows.Add((Add-CommonColumns ([ordered]@{
            AppInsightsResourceId=(@($rule.properties.scope) -join ';')
            RuleName=$rule.name
            Enabled=$rule.properties.state
            Detector=$rule.properties.detector.id
            RawJson=($rule|ConvertTo-Json -Depth 100 -Compress)
        }) $rule))
    }
    $Sheets['ApplicationInsights']=@($AppRows)
    $Sheets['AvailabilityTests']=@($AvailabilityRows)
    $Sheets['SmartDetectionRules']=@($SmartDetectionRows)
}

if ($Sections -contains 'Alerts') {
    Show-SectionProgress 'Collecting alerts and actions' (++$SectionIndex) $SectionTotal
    $metricAlerts=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/metricalerts' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AlertRules')
    $logAlerts=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/scheduledqueryrules' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AlertRules')
    $activityAlerts=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/activitylogalerts' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AlertRules')
    $promAlerts=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.alertsmanagement/prometheusrulegroups' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AlertRules')
    $allRules=@($metricAlerts|ForEach-Object{@{Item=$_;RuleType='Metric alert'}})+
              @($logAlerts|ForEach-Object{@{Item=$_;RuleType='Log search alert'}})+
              @($activityAlerts|ForEach-Object{@{Item=$_;RuleType='Activity log alert'}})+
              @($promAlerts|ForEach-Object{@{Item=$_;RuleType='Prometheus rule group'}})+
              @($smartRules|ForEach-Object{@{Item=$_;RuleType='Smart detector alert'}})
    Start-ItemProgress 'Collecting alert rules' $allRules.Count
    foreach($entry in $allRules){
        Show-NextItemProgress $entry.Item.name
        $r=$entry.Item;$p=$r.properties
        $scope=if($p.scopes){$p.scopes}else{$p.scope}
        $targets=@($scope|ForEach-Object{$_})
        foreach($target in $targets){[void]$RuleTargets.Add("$target")}
        $actions=@(
            foreach($action in @($p.actions)){
                if($action.actionGroupId){$action.actionGroupId}
                foreach($group in @($action.actionGroups)){
                    if($group -is [string]){$group}
                    elseif($group.actionGroupId){$group.actionGroupId}
                }
            }
            foreach($groupId in @($p.actionGroups.groupIds)){
                if($groupId){$groupId}
            }
        )
        $condition=if($p.criteria){$p.criteria}elseif($p.condition){$p.condition}else{$p.detector}
        $frequency=if($p.evaluationFrequency){$p.evaluationFrequency}else{$p.frequency};$window=$p.windowSize
        $AlertRows.Add((Add-CommonColumns ([ordered]@{
            RuleType=$entry.RuleType
            Enabled=$(if($null -ne $p.enabled){$p.enabled}elseif($p.state){$p.state -eq 'Enabled'}else{$null})
            Severity=$p.severity
            Description=$p.description
            TargetScopes=($targets-join ';')
            TargetResourceType=$p.targetResourceType
            FullConditionOrKql=($condition|ConvertTo-Json -Depth 50 -Compress)
            Threshold=(@($p.criteria.allOf | ForEach-Object {$_.threshold} | Where-Object {$null -ne $_}) -join ';')
            Operator=(@($p.criteria.allOf | ForEach-Object {$_.operator} | Where-Object {$_}) -join ';')
            EvaluationFrequency=$frequency
            WindowSize=$window
            AutoMitigate=$p.autoMitigate
            ActionGroupIds=($actions-join ';')
            CustomProperties=($p.customProperties|ConvertTo-Json -Depth 20 -Compress)
            Legacy='Unknown'
            ApiVersion=''
            RawJson=($r|ConvertTo-Json -Depth 100 -Compress)
        }) $r))
        foreach($action in $actions){
            $RoutingRows.Add([pscustomobject][ordered]@{
                TenantId=$TenantId;SubscriptionId=$r.subscriptionId;SubscriptionName=$SubscriptionNames[$r.subscriptionId]
                AlertRuleName=$r.name;AlertRuleId=$r.id.ToLowerInvariant();ActionGroupId=$action
            })
        }
    }

    Complete-ItemProgress
    $actionGroups=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/actiongroups' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'ActionGroups')
    Start-ItemProgress 'Collecting action groups' $actionGroups.Count
    foreach($ag in $actionGroups){
        Show-NextItemProgress $ag.name
        $details=Invoke-AzRestRead -Path $ag.id -ApiVersion '2023-01-01' -Section 'ActionGroups'
        $p=if($details.properties){$details.properties}else{$ag.properties}
        $receivers=@()
        foreach($field in @('emailReceivers','smsReceivers','voiceReceivers','azureAppPushReceivers','webhookReceivers','logicAppReceivers','azureFunctionReceivers','runbookReceivers','itsmReceivers','eventHubReceivers','armRoleReceivers')){
            foreach($receiver in @($p.$field)){
                $typeName=$field -replace 'Receivers$','' -replace 'azureAppPush','Push' -replace 'armRole','ARMRole'
                $destination=$receiver.emailAddress;$destination=if($destination){Mask-EmailPhone $destination}else{$null}
                if(-not $destination){$destination=$receiver.phoneNumber;$destination=if($destination){Mask-EmailPhone $destination}else{$null}}
                if(-not $destination){$destination=$receiver.uri;$destination=if($destination){Test-RedactedUri $destination}else{$null}}
                if(-not $destination){$destination=$receiver.callbackUrl;$destination=if($destination){Test-RedactedUri $destination}else{$null}}
                if(-not $destination){$destination=$receiver.name}
                $ActionRows.Add((Add-CommonColumns ([ordered]@{
                    ActionGroupName=$ag.name
                    ShortName=$p.groupShortName
                    Enabled=$p.enabled
                    ReceiverType=$typeName
                    MaskedDestination=$destination
                    CommonAlertSchema=$p.$field.useCommonAlertSchema
                }) $ag))
                $RoutingRows.Add([pscustomobject][ordered]@{
                    TenantId=$TenantId;SubscriptionId=$ag.subscriptionId;SubscriptionName=$SubscriptionNames[$ag.subscriptionId]
                    AlertRuleName='';AlertRuleId='';ActionGroupId=$ag.id.ToLowerInvariant()
                    ReceiverType=$typeName;MaskedDestination=$destination
                })
            }
        }
    }

    Complete-ItemProgress
    $processing=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.alertsmanagement/actionrules' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AlertProcessingRules')
    foreach($r in $processing){
        $p=$r.properties
        $ProcessingRows.Add((Add-CommonColumns ([ordered]@{
            Scope=($p.scopes-join ';')
            Filters=($p.conditions|ConvertTo-Json -Depth 30 -Compress)
            Schedule=($p.schedule|ConvertTo-Json -Depth 30 -Compress)
            Action=($p.actions|ConvertTo-Json -Depth 30 -Compress)
            RawJson=($r|ConvertTo-Json -Depth 100 -Compress)
        }) $r))
    }

    foreach($coverage in $CoverageRows){
        $resourceId=$coverage.ResourceId
        $hasDirect=$RuleTargets.Contains($resourceId)
        $groupScope="/subscriptions/$($coverage.SubscriptionId)/resourcegroups/$($coverage.ResourceGroup)"
        $subScope="/subscriptions/$($coverage.SubscriptionId)"
        $coverage.HasAlertRule=$hasDirect -or $RuleTargets.Contains($groupScope) -or $RuleTargets.Contains($subScope)
    }

    $Sheets['AlertRules']=@($AlertRows)
    $Sheets['ActionGroups']=@($ActionRows)
    $Sheets['AlertProcessingRules']=@($ProcessingRows)
    $Sheets['AlertRouting']=@($RoutingRows)
}

if ($Sections -contains 'ServiceHealth') {
    Show-SectionProgress 'Collecting service health alerts' (++$SectionIndex) $SectionTotal
    $health=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.insights/activitylogalerts' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'ServiceHealth')
    Start-ItemProgress 'Inspecting service health rules' $health.Count
    foreach($r in $health){
        Show-NextItemProgress $r.name
        $p=$r.properties
        $conditionJson=$p.condition|ConvertTo-Json -Depth 50 -Compress
        $isService=$conditionJson -match 'ServiceHealth'
        $isResource=$conditionJson -match 'ResourceHealth'
        if($isService){
            $ServiceHealthRows.Add((Add-CommonColumns ([ordered]@{
                EventTypes=$($p.condition.allOf|Where-Object field -eq 'properties.incidentType'|ForEach-Object{$_.equals})
                Services=$($p.condition.allOf|Where-Object field -eq 'properties.impactedServices'|ForEach-Object{$_.containsAny})
                Regions=$($p.condition.allOf|Where-Object field -eq 'properties.impactedRegions'|ForEach-Object{$_.containsAny})
                ActionGroups=($p.actions.actionGroups.actionGroupId-join ';')
                Enabled=$p.enabled
                RawJson=($r|ConvertTo-Json -Depth 100 -Compress)
            }) $r))
            foreach($scope in $p.scopes){
                if($scope -match '/subscriptions/([^/]+)'){
                    $subRow=$ScopeRows|Where-Object SubscriptionId -eq $Matches[1]
                    if($subRow){$subRow.HasServiceHealthAlert=$true}
                }
            }
        }
        if($isResource){
            $ResourceHealthRows.Add((Add-CommonColumns ([ordered]@{
                EventTypes=$($p.condition.allOf|Where-Object field -eq 'properties.eventType'|ForEach-Object{$_.equals})
                Resources=$($p.condition.allOf|Where-Object field -eq 'properties.resourceType'|ForEach-Object{$_.equals})
                Regions=$($p.condition.allOf|Where-Object field -eq 'properties.region'|ForEach-Object{$_.equals})
                ActionGroups=($p.actions.actionGroups.actionGroupId-join ';')
                Enabled=$p.enabled
                RawJson=($r|ConvertTo-Json -Depth 100 -Compress)
            }) $r))
        }
    }
    Complete-ItemProgress
    $Sheets['ServiceHealthAlerts']=@($ServiceHealthRows)
    $Sheets['ResourceHealthAlerts']=@($ResourceHealthRows)
}

if($Sections -contains 'Policy'){
    Show-SectionProgress 'Collecting Azure Policy' (++$SectionIndex) $SectionTotal
    $assignments=@(Invoke-GraphQuery "policyresources | where type =~ 'microsoft.authorization/policyassignments' | extend scope=tostring(properties.scope) | project id,name,type,properties,scope" 'Policy')
    Start-ItemProgress 'Inspecting policy assignments' $assignments.Count
    foreach($a in $assignments){
        Show-NextItemProgress $a.name
        $p=$a.properties
        $defId=$p.policyDefinitionId
        $def=$null
        if($defId){
            $def=Invoke-AzRestRead -Path $defId -ApiVersion '2021-06-01' -Section 'Policy'
        }
        $text=(@($def.properties.displayName;$def.properties.description;$def.properties.metadata.category;$def.properties.policyRule)-join ' ')
        $monitorTerms=@('Monitoring','diagnostic settings','Log Analytics','Azure Monitor Agent','data collection rule','VM insights','Container insights','Application Insights','private link scope','Azure Monitor Baseline Alerts','AMBA')
        $monitorRelated=$false
        foreach($term in $monitorTerms){if($text -match [regex]::Escape($term)){$monitorRelated=$true}}
        if(-not $monitorRelated){continue}
        $identityId=$p.identity.principalId
        $PolicyRows.Add((Add-CommonColumns ([ordered]@{
            AssignmentScope=$a.scope
            DefinitionOrInitiativeName=$p.displayName
            DefinitionOrInitiativeId=$defId
            Effect=$p.policyRule.then.effect
            KeyParameters=($p.parameters|ConvertTo-Json -Depth 30 -Compress)
            EnforcementMode=$p.enforcementMode
            ManagedIdentityId=$identityId
            IdentityType=$p.identity.type
            NonComplianceMessage=$p.nonComplianceMessages.message
            RawJson=($a|ConvertTo-Json -Depth 100 -Compress)
        }) $a))

        $errorCount=$Errors.Count
        $compliance=Invoke-GraphQuery "policyresources | where type =~ 'microsoft.policyinsights/policystates' | where properties.policyAssignmentId =~ '$($a.id)' | summarize Total=count() by ComplianceState=tostring(properties.complianceState)" 'PolicyCompliance'
        $counts=@{compliant=0;noncompliant=0;exempt=0;error=0;unknown=0;conflict=0}
        $stateCounts=[ordered]@{}
        foreach($c in $compliance){
            $stateCounts["$($c.ComplianceState)"]=$c.Total
            $state=("$($c.ComplianceState)" -replace '-','').ToLowerInvariant()
            if($state -and $counts.ContainsKey($state)){ $counts[$state]=$c.Total }
        }
        $PolicyRows[-1] | Add-Member -NotePropertyName CompliantCount -NotePropertyValue $(if($Errors.Count -eq $errorCount){$counts.compliant}else{$null}) -Force
        $PolicyRows[-1] | Add-Member -NotePropertyName NonCompliantCount -NotePropertyValue $(if($Errors.Count -eq $errorCount){$counts.noncompliant}else{$null}) -Force
        $PolicyRows[-1] | Add-Member -NotePropertyName ExemptCount -NotePropertyValue $(if($Errors.Count -eq $errorCount){$counts.exempt}else{$null}) -Force
        $PolicyRows[-1] | Add-Member -NotePropertyName ErrorCount -NotePropertyValue $(if($Errors.Count -eq $errorCount){$counts.error}else{$null}) -Force
        $PolicyRows[-1] | Add-Member -NotePropertyName UnknownCount -NotePropertyValue $(if($Errors.Count -eq $errorCount){$counts.unknown}else{$null}) -Force
        $PolicyRows[-1] | Add-Member -NotePropertyName ConflictCount -NotePropertyValue $(if($Errors.Count -eq $errorCount){$counts.conflict}else{$null}) -Force
        $PolicyRows[-1] | Add-Member -NotePropertyName ComplianceStateCounts -NotePropertyValue $(if($Errors.Count -eq $errorCount){$stateCounts|ConvertTo-Json -Depth 10 -Compress}else{$null}) -Force
    }
    Complete-ItemProgress
    $tasks=@(Invoke-GraphQuery "policyresources | where type =~ 'microsoft.policyinsights/remediationtasks' | extend scope=tostring(properties.scope) | project id,name,type,properties,scope" 'PolicyRemediations')
    foreach($task in $tasks){
        $RemediationRows.Add((Add-CommonColumns ([ordered]@{
            RemediationName=$task.name
            Scope=$task.scope
            ProvisioningState=$task.properties.provisioningState
            Status=$task.properties.status
            RawJson=($task|ConvertTo-Json -Depth 100 -Compress)
        }) $task))
    }
    $exemptions=@(Invoke-GraphQuery "policyresources | where type =~ 'microsoft.authorization/policyexemptions' | extend scope=tostring(properties.scope) | project id,name,type,properties,scope" 'PolicyExemptions')
    foreach($ex in $exemptions){
        $RemediationRows.Add((Add-CommonColumns ([ordered]@{
            RemediationName=$ex.name
            Scope=$ex.scope
            ProvisioningState='Exemption'
            Status=$ex.properties.exemptionCategory
            RawJson=($ex|ConvertTo-Json -Depth 100 -Compress)
        }) $ex))
    }
    $Sheets['PolicyAssignments']=@($PolicyRows)
    $Sheets['PolicyRemediations']=@($RemediationRows)
}

if($Sections -contains 'RelatedSignals'){
    Show-SectionProgress 'Collecting related monitoring signals' (++$SectionIndex) $SectionTotal

    $flowQueryFailed=$false
    Start-ItemProgress 'Collecting subscription flow logs' $Subscriptions.Count
    foreach($sub in $Subscriptions){
        Show-NextItemProgress $sub.Name
        $errorCount=$Errors.Count
        $flowRules=@(Invoke-GraphQuery "resources | where type in~ ('microsoft.network/networkwatchers/flowlogs','microsoft.network/virtualnetworks/flowlogs') and subscriptionId =~ '$($sub.Id)' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'FlowLogs')
        if($Errors.Count -gt $errorCount){$flowQueryFailed=$true}
        foreach($flow in $flowRules){
            $p=$flow.properties
            $targetId=$p.targetResourceId
            $targetType=if($targetId -match '/virtualNetworks/[^/]+/?$'){ 'VirtualNetwork' } elseif($targetId -match '/networkSecurityGroups/[^/]+/?$'){ 'NetworkSecurityGroup' } else { 'Other' }
            $flowRow=Add-CommonColumns ([ordered]@{
                FlowLogStatus=$p.enabled
                FlowTargetType=$targetType
                TargetResourceId=$targetId
                StorageAccountId=$p.storageId
                RetentionDays=$p.retentionPolicy.days
                TrafficAnalyticsEnabled=$p.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.enabled
                TrafficAnalyticsWorkspace=$p.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.workspaceResourceId
                TrafficAnalyticsInterval=$p.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.trafficAnalyticsInterval
                RawJson=($flow|ConvertTo-Json -Depth 100 -Compress)
            }) $flow
            $FlowRows.Add($flowRow)
            if($targetType -eq 'VirtualNetwork'){ $VNetFlowRows.Add($flowRow) }
        }
    }

    Complete-ItemProgress
    $vnets=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.network/virtualnetworks' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'VirtualNetworks')
    foreach($vnet in $vnets){
        if($vnet.subscriptionId -notin $Subscriptions.Id){continue}
        $matchingFlows=@($VNetFlowRows | Where-Object { $_.TargetResourceId -ieq $vnet.id })
        $enabledFlows=@($matchingFlows | Where-Object { $_.FlowLogStatus -eq $true })
        $unknownFlows=@($matchingFlows | Where-Object { $null -eq $_.FlowLogStatus })
        $flowStatus=if($enabledFlows.Count){'Enabled'} elseif($flowQueryFailed -or $unknownFlows.Count){'Unknown'} elseif($matchingFlows.Count){'Disabled'} else {'Not configured'}
        $VNetRows.Add((Add-CommonColumns ([ordered]@{
            VNetFlowLogStatus=$flowStatus
            FlowLogCount=$matchingFlows.Count
            EnabledFlowLogCount=$enabledFlows.Count
            FlowLogResourceIds=(($matchingFlows | ForEach-Object {$_.ResourceId}) -join ';')
        }) $vnet))
    }

    $sentinelSolutions=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.operationsmanagement/solutions' | where name contains 'SecurityInsights' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'Sentinel')
    foreach($solution in $sentinelSolutions){
        $workspace=$solution.properties.workspaceResourceId
        $SentinelRows.Add((Add-CommonColumns ([ordered]@{
            SentinelEnabled=$true
            WorkspaceResourceId=$workspace
            DataConnectors='Not fully inventoried; supported connectors require Microsoft Sentinel APIs' # VERIFY
        }) $solution))
    }

    $promResources=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.monitor/accounts' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'AzureMonitorWorkspaces')
    foreach($p in $promResources){
        $PrometheusRows.Add((Add-CommonColumns ([ordered]@{
            LinkedResources=''
            RawJson=($p|ConvertTo-Json -Depth 100 -Compress)
        }) $p))
    }
    $storages=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.storage/storageaccounts' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'DiagnosticDestinations')
    Start-ItemProgress 'Collecting storage destination policies' $storages.Count
    foreach($s in $storages){
        Show-NextItemProgress $s.name
        $lifecycle=Invoke-AzRestRead -Path "$($s.id)/managementPolicies/default" -ApiVersion '2023-05-01' -Section 'DiagnosticDestinations' -AllowNotFound -NotFoundErrorCode 'ManagementPolicyNotFound'
        $DestRows.Add((Add-CommonColumns ([ordered]@{
            DestinationType='Storage Account'
            LifecyclePolicyStatus=$(if($lifecycle){'Configured'}else{'Not configured or not returned'})
            LifecyclePolicy=($lifecycle|ConvertTo-Json -Depth 100 -Compress)
        }) $s))
    }
    Complete-ItemProgress
    $eventHubs=@(Invoke-GraphQuery "resources | where type =~ 'microsoft.eventhub/namespaces' | project id,name,type,location,tags,resourceGroup,subscriptionId,properties" 'DiagnosticDestinations')
    foreach($e in $eventHubs){
        $DestRows.Add((Add-CommonColumns ([ordered]@{DestinationType='Event Hubs Namespace'} ) $e))
    }

    $Sheets['Sentinel']=$SentinelRows
    $Sheets['FlowLogs']=$FlowRows
    $Sheets['VNetFlowLogs']=$VNetFlowRows
    $Sheets['VirtualNetworks']=$VNetRows
    $Sheets['AzureMonitorWorkspaces']=$PrometheusRows
    $Sheets['DiagnosticDestinations']=$DestRows
}

if($IncludeEntraDiagnostics){
    Show-SectionProgress 'Collecting Microsoft Entra diagnostics' (++$SectionIndex) $SectionTotal
    try{
        $token=(Get-AzAccessToken -ResourceUrl 'https://graph.microsoft.com').Token
        $secureHeaders=@{Authorization="Bearer $token"}
        # VERIFY: Microsoft Graph beta API for Entra diagnostic settings.
        $result=Invoke-RestMethod -Method Get -Uri 'https://graph.microsoft.com/beta/directory/auditLogs/signInDiagnosticSettings' -Headers $secureHeaders -MaximumRetryCount 5 -RetryIntervalSec 2
        foreach($setting in @($result.value)){
            $EntraRows.Add([pscustomobject][ordered]@{
                TenantId=$TenantId
                SettingName=$setting.name
                Enabled=$setting.isEnabled
                Destination=($setting.destinations|ConvertTo-Json -Depth 30 -Compress)
                RawJson=($setting|ConvertTo-Json -Depth 100 -Compress)
            })
        }
    }catch{
        Add-ErrorRow 'EntraDiagnostics' 'Tenant' '' 'Microsoft Graph directory diagnostic settings' $_
        $EntraRows.Add([pscustomobject][ordered]@{
            TenantId=$TenantId;SettingName='';Enabled=$false
            Error='Insufficient directory role or Graph access denied'
        })
    }
    $Sheets['EntraDiagnostics']=$EntraRows
}

if ($Sheets.Contains('LAW_Sources')) { $Sheets['LAW_Sources'] = @($LawSourceRows) }
$RunEnd=[DateTimeOffset]::UtcNow
$account=(Get-AzContext).Account.Id
$runInfo=[pscustomobject][ordered]@{
    RunStartUtc=$RunStart.ToUniversalTime().ToString('o')
    RunEndUtc=$RunEnd.ToUniversalTime().ToString('o')
    DurationSeconds=[Math]::Round(($RunEnd-$RunStart).TotalSeconds,2)
    Account=$account
    TenantId=$TenantId
    ScriptVersion=$ScriptVersion
    ManagementGroupId=$ManagementGroupId
    SubscriptionFilter=($SubscriptionId -join ';')
    OutputFolder=$OutputFolder
    LookbackDays=$LookbackDays
    ThrottleLimit=$ThrottleLimit
    Sections=($Sections -join ';')
    SkipDiagnosticSettings=$SkipDiagnosticSettings.IsPresent
    SkipLogQueries=$SkipLogQueries.IsPresent
    IncludeResourceLevelIngestion=$IncludeResourceLevelIngestion.IsPresent
    IncludeEntraDiagnostics=$IncludeEntraDiagnostics.IsPresent
    IncludeContactDetails=$IncludeContactDetails.IsPresent
    ExcludeResourceTypes=($AppliedExclusions -join ';')
    IncludeResourceTypes=($IncludeResourceTypes -join ';')
    IncludeLowValueTypes=$IncludeLowValueTypes.IsPresent
    SubscriptionsScanned=(($Subscriptions|ForEach-Object{$_.Id}) -join ';')
    SubscriptionsSkipped=(($SkippedSubscriptions|ForEach-Object{$_.SubscriptionId}) -join ';')
    ParametersJson=($PSBoundParameters | ConvertTo-Json -Depth 20 -Compress)
}

if(-not $Sheets.Contains('ExcludedResources')){$Sheets['ExcludedResources']=@($ExcludedResources.ToArray())}
$sheetRowCounts=[ordered]@{}
foreach($name in $Sheets.Keys){$sheetRowCounts[$name]=@($Sheets[$name]).Count}
$sheetRowCounts['Errors']=$Errors.Count
$sheetRowCounts['RunInfo']=1
$runInfo | Add-Member -NotePropertyName SheetRowCounts -NotePropertyValue ($sheetRowCounts|ConvertTo-Json -Depth 20 -Compress) -Force
$Sheets['RunInfo']=@($runInfo)
$Sheets['Errors']=@($Errors.ToArray())

$timestamp=$RunStart.ToUniversalTime().ToString('yyyyMMdd-HHmm')
$xlsxName="AzMonitorAssessment_${TenantId}_${timestamp}.xlsx"
$xlsxPath=Join-Path $OutputFolder $xlsxName

try{
    $exportRowsBySheet=[ordered]@{}
    Start-ItemProgress 'Exporting CSV and JSON sheets' $Sheets.Count
    foreach($sheet in $Sheets.Keys){
        Show-NextItemProgress $sheet
        $rows=@(Format-SheetRows -Rows @($Sheets[$sheet]) -Name $sheet)
        $exportRowsBySheet[$sheet]=$rows
        Save-RawJson "Sheet_$sheet" $rows
        $csvPath=Join-Path $OutputFolder "$sheet.csv"
        $rows|Export-Csv -NoTypeInformation -Encoding utf8 -LiteralPath $csvPath
    }
    Complete-ItemProgress
    Export-Sheets -Workbook $xlsxPath -RowsBySheet $exportRowsBySheet
    Write-Host "Workbook: $xlsxPath" -ForegroundColor Green
}catch{
    Add-ErrorRow 'Export' $xlsxPath '' 'Excel export' $_
    $Sheets['Errors']=@($Errors)
    $sheetRowCounts['Errors']=$Errors.Count
    $runInfo.SheetRowCounts=$sheetRowCounts|ConvertTo-Json -Depth 20 -Compress
    foreach($sheet in @('Errors','RunInfo')){
        $rows=@(Format-SheetRows -Rows @($Sheets[$sheet]) -Name $sheet)
        Save-RawJson "Sheet_$sheet" $rows
        $rows|Export-Csv -NoTypeInformation -Encoding utf8 -LiteralPath (Join-Path $OutputFolder "$sheet.csv")
    }
    Write-Warning "Excel export failed, CSV and raw JSON exports were preserved: $_"
}

Write-Progress -Id 2 -Activity 'Items' -Completed
Write-Progress -Id 1 -Activity 'Azure Monitor assessment' -Completed
Write-Host "Raw JSON: $RawFolder" -ForegroundColor Green
Write-Host "CSV folder: $OutputFolder" -ForegroundColor Green
