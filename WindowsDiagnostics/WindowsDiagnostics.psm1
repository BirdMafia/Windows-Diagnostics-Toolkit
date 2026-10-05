Set-StrictMode -Version Latest

function Invoke-WdtCheck {
    param([string]$Name, [scriptblock]$Action)
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $data = & $Action
        [pscustomobject]@{ Name = $Name; Status = 'ok'; DurationMs = [math]::Round($timer.Elapsed.TotalMilliseconds, 2); ErrorCode = $null; Data = $data }
    }
    catch {
        $code = if ($_.Exception -is [UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied') { 'permission_denied' } else { 'collection_failed' }
        # Raw exception messages can contain host names and local paths; omit them.
        [pscustomobject]@{ Name = $Name; Status = 'failed'; DurationMs = [math]::Round($timer.Elapsed.TotalMilliseconds, 2); ErrorCode = $code; Data = $null }
    }
    finally { $timer.Stop() }
}

function Get-WdtSystemData {
    param([switch]$Details)
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version, BuildNumber, LastBootUpTime -OperationTimeoutSec 10 -ErrorAction Stop
    if ($null -eq $os -or $null -eq $os.LastBootUpTime) { throw 'Operating system information unavailable' }
    $boot = ([datetime]$os.LastBootUpTime).ToUniversalTime()
    [pscustomobject]@{
        OsName = $os.Caption; Version = $os.Version; Build = $os.BuildNumber
        LastBootUtc = $boot.ToString('o'); UptimeHours = [math]::Round(([datetime]::UtcNow - $boot).TotalHours, 2)
        ComputerName = if ($Details) { $env:COMPUTERNAME } else { '[omitted]' }
    }
}

function Get-WdtCpuData {
    $processors = @(Get-CimInstance -ClassName Win32_Processor -Property Name, LoadPercentage, NumberOfCores, NumberOfLogicalProcessors -OperationTimeoutSec 10 -ErrorAction Stop)
    if ($processors.Count -eq 0) { throw 'No CPU data returned' }
    $items = @($processors | ForEach-Object {
        if ($null -eq $_.LoadPercentage -or $_.LoadPercentage -lt 0 -or $_.LoadPercentage -gt 100) { throw 'CPU load unavailable' }
        [pscustomobject]@{ Name = $_.Name; LoadPercent = [int]$_.LoadPercentage; Cores = $_.NumberOfCores; LogicalProcessors = $_.NumberOfLogicalProcessors }
    })
    [pscustomobject]@{ Processors = $items; MaxLoadPercent = ($items | Measure-Object -Property LoadPercent -Maximum).Maximum }
}

function Get-WdtMemoryData {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVisibleMemorySize, FreePhysicalMemory -OperationTimeoutSec 10 -ErrorAction Stop
    if ($null -eq $os -or $null -eq $os.TotalVisibleMemorySize -or $null -eq $os.FreePhysicalMemory -or $os.TotalVisibleMemorySize -le 0 -or $os.FreePhysicalMemory -lt 0 -or $os.FreePhysicalMemory -gt $os.TotalVisibleMemorySize) { throw 'Invalid physical memory counters' }
    # CIM counters are KiB, not bytes.
    [pscustomobject]@{
        TotalGiB = [math]::Round([double]$os.TotalVisibleMemorySize / 1MB, 2)
        FreeGiB = [math]::Round([double]$os.FreePhysicalMemory / 1MB, 2)
        UsedPercent = [math]::Round(100 * (1 - [double]$os.FreePhysicalMemory / $os.TotalVisibleMemorySize), 2)
    }
}

function Get-WdtDiskData {
    $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' -Property DeviceID, Size, FreeSpace -OperationTimeoutSec 10 -ErrorAction Stop)
    if ($disks.Count -eq 0) { throw 'No fixed disk data returned' }
    $items = @($disks | ForEach-Object {
        if ($null -eq $_.Size -or $null -eq $_.FreeSpace -or $_.Size -le 0 -or $_.FreeSpace -lt 0 -or $_.FreeSpace -gt $_.Size) { throw 'Invalid disk capacity counters' }
        [pscustomobject]@{ Drive = $_.DeviceID; SizeGiB = [math]::Round([double]$_.Size / 1GB, 2); FreeGiB = [math]::Round([double]$_.FreeSpace / 1GB, 2); FreePercent = [math]::Round(100 * [double]$_.FreeSpace / $_.Size, 2) }
    })
    [pscustomobject]@{ Disks = $items }
}

function Get-WdtServiceData {
    $services = @(Get-CimInstance -ClassName Win32_Service -Property Name, DisplayName, State, StartMode -OperationTimeoutSec 10 -ErrorAction Stop | Sort-Object Name)
    if ($services.Count -eq 0) { throw 'No service data returned' }
    [pscustomobject]@{
        Count = $services.Count
        Services = @($services | ForEach-Object { [pscustomobject]@{ Name = $_.Name; DisplayName = $_.DisplayName; State = $_.State; StartMode = $_.StartMode } })
    }
}

function Get-WdtEventData {
    param([int]$Hours, [int]$Limit, [switch]$Details)
    $start = (Get-Date).AddHours(-$Hours)
    $items = [System.Collections.Generic.List[object]]::new()
    $truncated = $false
    foreach ($log in @('System', 'Application')) {
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Level = @(1, 2); StartTime = $start } -MaxEvents ($Limit + 1) -ErrorAction Stop)
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() }
            else { throw }
        }
        if ($events.Count -gt $Limit) { $truncated = $true }
        foreach ($event in @($events | Select-Object -First $Limit)) {
            $items.Add([pscustomobject]@{
                Log = $log; Id = $event.Id; Level = $event.LevelDisplayName; Provider = $event.ProviderName
                TimeUtc = $event.TimeCreated.ToUniversalTime().ToString('o')
                Message = if ($Details) { $text = [string]$event.Message; $text.Substring(0, [math]::Min(2000, $text.Length)) } else { '[omitted]' }
            })
        }
    }
    [pscustomobject]@{ WindowHours = $Hours; LimitPerLog = $Limit; Truncated = $truncated; Count = $items.Count; Events = @($items.ToArray()) }
}

function Get-WdtNetworkData {
    param([switch]$Details)
    $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -Property Description, DHCPEnabled, IPAddress, DefaultIPGateway, DNSServerSearchOrder, MACAddress -OperationTimeoutSec 10 -ErrorAction Stop)
    $index = 0
    $items = @($adapters | ForEach-Object {
        $index++
        $addresses = @($_.IPAddress | Where-Object { $null -ne $_ })
        [pscustomobject]@{
            Adapter = if ($Details) { $_.Description } else { "adapter-$index" }
            DhcpEnabled = $_.DHCPEnabled
            AddressCount = $addresses.Count
            Addresses = if ($Details) { $addresses } else { @() }
            Gateways = if ($Details) { @($_.DefaultIPGateway) } else { @() }
            DnsServers = if ($Details) { @($_.DNSServerSearchOrder) } else { @() }
            MacAddress = if ($Details) { $_.MACAddress } else { '[omitted]' }
        }
    })
    [pscustomobject]@{ AdapterCount = $items.Count; Adapters = $items }
}

function Test-WdtTarget {
    param([string]$Target)
    $address = $null
    if ([System.Net.IPAddress]::TryParse($Target, [ref]$address)) { return $true }
    if ($Target.Length -gt 253 -or $Target -notmatch '^[A-Za-z0-9.-]+$') { return $false }
    foreach ($label in $Target.TrimEnd('.').Split('.')) {
        if ($label.Length -lt 1 -or $label.Length -gt 63 -or $label -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$') { return $false }
    }
    return $true
}

function Get-WdtConnectivityData {
    param([string[]]$Targets, [switch]$Details)
    $index = 0
    $items = @($Targets | ForEach-Object {
        $index++
        $reachable = Test-Connection -TargetName $_ -Count 1 -TimeoutSeconds 2 -Quiet -ErrorAction Stop
        [pscustomobject]@{ Target = if ($Details) { $_ } else { "target-$index" }; Reachable = [bool]$reachable; Method = 'ICMP' }
    })
    [pscustomobject]@{ Checks = $items }
}

function Get-WdtAssessment {
    param([object[]]$Sections)
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($section in $Sections) {
        if ($section.Status -eq 'failed') {
            $findings.Add([pscustomobject]@{ Severity = 'unknown'; Check = $section.Name; Code = $section.ErrorCode; Message = 'Collection failed; this check cannot be assessed.' })
            continue
        }
        if ($section.Status -eq 'skipped') { continue }
        switch ($section.Name) {
            'cpu' { if ($section.Data.MaxLoadPercent -ge 85) { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'cpu'; Code = 'high_cpu_snapshot'; Message = 'CPU load was at least 85% in this snapshot. Recheck before concluding sustained load.' }) } }
            'memory' { if ($section.Data.UsedPercent -ge 90) { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'memory'; Code = 'low_available_memory'; Message = 'At least 90% of visible physical memory was used in this snapshot.' }) } }
            'disks' { foreach ($disk in $section.Data.Disks) { if ($disk.FreePercent -le 15) { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'disks'; Code = 'low_disk_space'; Message = "Drive $($disk.Drive) has at most 15% free capacity." }) } } }
            'services' { foreach ($service in $section.Data.Services) { if ($service.StartMode -eq 'Auto' -and $service.State -eq 'Stopped') { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'services'; Code = 'stopped_automatic_service'; Message = "Automatic service $($service.Name) is stopped. Trigger-start or intentionally stopped services can be normal." }) } } }
            'events' { if ($section.Data.Count -gt 0) { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'events'; Code = 'recent_error_events'; Message = 'Recent error/critical events were sampled. They do not establish a current root cause.' }) } }
            'network' { if ($section.Data.AdapterCount -eq 0) { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'network'; Code = 'no_ip_enabled_adapters'; Message = 'No IP-enabled network adapter was returned.' }) } }
            'connectivity' { foreach ($check in $section.Data.Checks) { if (-not $check.Reachable) { $findings.Add([pscustomobject]@{ Severity = 'warning'; Check = 'connectivity'; Code = 'icmp_unreachable'; Message = "$($check.Target) did not answer ICMP; filtering may be the cause." }) } } }
        }
    }
    $failed = @($Sections | Where-Object Status -eq 'failed').Count
    $warnings = @($findings.ToArray() | Where-Object Severity -eq 'warning').Count
    $overall = if ($failed -gt 0) { 'incomplete' } elseif ($warnings -gt 0) { 'warning' } else { 'no_findings' }
    [pscustomobject]@{ OverallStatus = $overall; FailedChecks = $failed; WarningCount = $warnings; Findings = @($findings.ToArray()) }
}

function Get-WdtDiagnosticReport {
    [CmdletBinding()]
    param(
        [switch]$Demo, [switch]$Details,
        [ValidateRange(1, 168)][int]$EventHours = 24,
        [ValidateRange(1, 100)][int]$EventLimit = 20,
        [ValidateCount(0, 5)][string[]]$ConnectivityTarget = @()
    )
    foreach ($target in $ConnectivityTarget) { if (-not (Test-WdtTarget $target)) { throw "Invalid connectivity target format" } }
    if ($Demo -and ($Details -or $ConnectivityTarget.Count -gt 0)) { throw 'Demo uses only synthetic settings; do not combine it with Details or ConnectivityTarget' }
    if ($Demo) {
        $fixture = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fixtures/demo.json') | ConvertFrom-Json
        $sections = @($fixture.Sections)
    }
    else {
        if (-not $IsWindows) { throw 'Live collection requires Windows. Use -Demo on other platforms.' }
        $sections = @(
            Invoke-WdtCheck 'system' { Get-WdtSystemData -Details:$Details }
            Invoke-WdtCheck 'cpu' { Get-WdtCpuData }
            Invoke-WdtCheck 'memory' { Get-WdtMemoryData }
            Invoke-WdtCheck 'disks' { Get-WdtDiskData }
            Invoke-WdtCheck 'services' { Get-WdtServiceData }
            Invoke-WdtCheck 'events' { Get-WdtEventData -Hours $EventHours -Limit $EventLimit -Details:$Details }
            Invoke-WdtCheck 'network' { Get-WdtNetworkData -Details:$Details }
        )
        if ($ConnectivityTarget.Count -gt 0) { $sections += Invoke-WdtCheck 'connectivity' { Get-WdtConnectivityData -Targets $ConnectivityTarget -Details:$Details } }
        else { $sections += [pscustomobject]@{ Name = 'connectivity'; Status = 'skipped'; DurationMs = 0; ErrorCode = $null; Data = $null } }
    }
    [pscustomobject]@{
        SchemaVersion = '1.0'; GeneratedUtc = [datetime]::UtcNow.ToString('o'); Mode = if ($Demo) { 'demo' } else { 'live' }
        Privacy = if ($Details) { 'detailed' } else { 'minimal' }
        Assessment = Get-WdtAssessment -Sections $sections
        Sections = $sections
    }
}

function ConvertTo-WdtHtml {
    param([object]$Report)
    function Encode([object]$Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''"><title>Windows diagnostics report</title><style>body{font:16px system-ui,sans-serif;background:#f4f6fa;color:#182335;max-width:1080px;margin:32px auto;padding:0 20px}h1{font-size:30px}section{background:white;border:1px solid #dce3ec;border-radius:10px;padding:20px;margin:18px 0}table{border-collapse:collapse;width:100%}th,td{text-align:left;border-bottom:1px solid #dde3eb;padding:10px;vertical-align:top}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fb;padding:14px}small{color:#536279}</style></head><body><h1>Windows Diagnostics Toolkit</h1>')
    $parts.Add("<p>Mode: <strong>$(Encode $Report.Mode)</strong> · Privacy: $(Encode $Report.Privacy) · UTC: $(Encode $Report.GeneratedUtc)</p>")
    $parts.Add("<section><h2>Assessment: $(Encode $Report.Assessment.OverallStatus)</h2><p>Warnings: $(Encode $Report.Assessment.WarningCount) · Failed checks: $(Encode $Report.Assessment.FailedChecks)</p><small>A snapshot and sampled logs, not a comprehensive health or security audit. No remediation was performed.</small></section>")
    $parts.Add('<section><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Check</th><th>Evidence</th></tr></thead><tbody>')
    foreach ($finding in $Report.Assessment.Findings) { $parts.Add("<tr><td>$(Encode $finding.Severity)</td><td>$(Encode $finding.Check)</td><td>$(Encode $finding.Message)</td></tr>") }
    $parts.Add('</tbody></table></section><section><h2>Collection status</h2><table><thead><tr><th>Check</th><th>Status</th><th>Duration ms</th><th>Error code</th></tr></thead><tbody>')
    foreach ($section in $Report.Sections) { $parts.Add("<tr><td>$(Encode $section.Name)</td><td>$(Encode $section.Status)</td><td>$(Encode $section.DurationMs)</td><td>$(Encode $section.ErrorCode)</td></tr>") }
    $parts.Add('</tbody></table></section>')
    foreach ($section in $Report.Sections) { $parts.Add("<section><h2>$(Encode $section.Name)</h2><pre>$(Encode ($section.Data | ConvertTo-Json -Depth 12))</pre></section>") }
    $parts.Add('</body></html>')
    return $parts -join "`n"
}

function Write-WdtAtomicText {
    param([string]$Path, [string]$Text)
    $temporary = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [System.IO.File]::WriteAllText($temporary, $Text, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($temporary, $Path, $true)
    }
    finally { if ([System.IO.File]::Exists($temporary)) { [System.IO.File]::Delete($temporary) } }
}

function Export-WdtReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Report, [Parameter(Mandatory)][string]$OutputDirectory)
    $directory = [System.IO.Path]::GetFullPath($OutputDirectory)
    [System.IO.Directory]::CreateDirectory($directory) | Out-Null
    $jsonPath = Join-Path $directory 'diagnostics.json'
    $htmlPath = Join-Path $directory 'diagnostics.html'
    Write-WdtAtomicText $jsonPath ($Report | ConvertTo-Json -Depth 16)
    Write-WdtAtomicText $htmlPath (ConvertTo-WdtHtml $Report)
    [pscustomobject]@{ JsonPath = $jsonPath; HtmlPath = $htmlPath; OverallStatus = $Report.Assessment.OverallStatus }
}

Export-ModuleMember -Function Get-WdtDiagnosticReport, Export-WdtReport
