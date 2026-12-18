BeforeDiscovery {
    Import-Module "$PSScriptRoot/../WindowsDiagnostics/WindowsDiagnostics.psd1" -Force
}

Describe 'Public report workflow' {
    It 'uses synthetic data without querying the machine' {
        Mock Get-CimInstance { throw 'Unexpected host query' } -ModuleName WindowsDiagnostics
        Mock Get-WinEvent { throw 'Unexpected log query' } -ModuleName WindowsDiagnostics
        Mock Test-Connection { throw 'Unexpected network request' } -ModuleName WindowsDiagnostics
        $report = Get-WdtDiagnosticReport -Demo
        $report.Mode | Should -Be demo
        $report.Assessment.OverallStatus | Should -Be incomplete
        $report.Assessment.FailedChecks | Should -Be 1
        $report.Assessment.WarningCount | Should -Be 2
        Should -Invoke Get-CimInstance -ModuleName WindowsDiagnostics -Times 0
        Should -Invoke Get-WinEvent -ModuleName WindowsDiagnostics -Times 0
        Should -Invoke Test-Connection -ModuleName WindowsDiagnostics -Times 0
    }

    It 'rejects invalid or conflicting settings before collecting' {
        { Get-WdtDiagnosticReport -ConnectivityTarget 'host;malicious' } | Should -Throw '*Invalid connectivity*'
        { Get-WdtDiagnosticReport -Demo -Details } | Should -Throw '*synthetic*'
        { Get-WdtDiagnosticReport -Demo -ConnectivityTarget localhost } | Should -Throw '*synthetic*'
        { Get-WdtDiagnosticReport -EventHours 0 } | Should -Throw
        { Get-WdtDiagnosticReport -EventLimit 101 } | Should -Throw
    }

    It 'exports valid JSON and escapes hostile finding text in HTML' {
        $report = Get-WdtDiagnosticReport -Demo
        $report.Assessment.Findings[0].Message = '<script>alert("x")</script>'
        $report.Sections[4].Data.Services[0].DisplayName = '<img src=x onerror=alert(1)>'
        $files = Export-WdtReport $report "$TestDrive/report"
        $saved = Get-Content $files.JsonPath -Raw | ConvertFrom-Json
        $saved.Sections.Count | Should -Be 8
        $saved.Sections[1].Data.Processors.GetType().IsArray | Should -BeTrue
        $html = Get-Content $files.HtmlPath -Raw
        $html | Should -Not -Match '<script>'
        $html | Should -Match '&lt;script&gt;'
        $html | Should -Match '&lt;img'
        $html | Should -Not -Match '<img'
        $html | Should -Match 'Content-Security-Policy'
        $html | Should -Not -Match '<script|<link|<iframe'
        Export-WdtReport $report "$TestDrive/report" | Out-Null
        @(Get-ChildItem "$TestDrive/report" -Filter '*.tmp').Count | Should -Be 0
    }

    It 'returns exit code 2 and writes reports for the incomplete demo' {
        & (Get-Process -Id $PID).Path -NoProfile -File "$PSScriptRoot/../Invoke-Diagnostics.ps1" -Demo -OutputDirectory "$TestDrive/cli" | Out-Null
        $LASTEXITCODE | Should -Be 2
        Test-Path "$TestDrive/cli/diagnostics.html" | Should -BeTrue
    }
    It 'returns exit code 1 for invalid target input without writing a report' {
        & (Get-Process -Id $PID).Path -NoProfile -File "$PSScriptRoot/../Invoke-Diagnostics.ps1" -ConnectivityTarget 'https://example.com' -OutputDirectory "$TestDrive/invalid" 2>$null | Out-Null
        $LASTEXITCODE | Should -Be 1
        Test-Path "$TestDrive/invalid/diagnostics.json" | Should -BeFalse
    }
}

Describe 'Collector semantics' {
    InModuleScope WindowsDiagnostics {
        It 'converts memory counters from KiB to GiB' {
            Mock Get-CimInstance { [pscustomobject]@{ TotalVisibleMemorySize = 16 * 1MB; FreePhysicalMemory = 4 * 1MB } }
            $data = Get-WdtMemoryData
            $data.TotalGiB | Should -Be 16
            $data.FreeGiB | Should -Be 4
            $data.UsedPercent | Should -Be 75
        }
        It 'rejects missing memory counters instead of reporting zero usage' {
            Mock Get-CimInstance { [pscustomobject]@{ TotalVisibleMemorySize = 16 * 1MB; FreePhysicalMemory = $null } }
            { Get-WdtMemoryData } | Should -Throw '*memory counters*'
        }
        It 'rejects disk counters greater than disk capacity' {
            Mock Get-CimInstance { [pscustomobject]@{ DeviceID = 'C:'; Size = 1GB; FreeSpace = 2GB } }
            { Get-WdtDiskData } | Should -Throw '*disk capacity*'
        }
        It 'omits network identifiers by default and includes them on request' {
            Mock Get-CimInstance { [pscustomobject]@{ Description = 'Private adapter'; DHCPEnabled = $true; IPAddress = @('192.0.2.10'); DefaultIPGateway = @('192.0.2.1'); DNSServerSearchOrder = @('192.0.2.2'); MACAddress = '00:11:22:33:44:55' } }
            $minimal = Get-WdtNetworkData
            $minimal.Adapters[0].Adapter | Should -Be 'adapter-1'
            @($minimal.Adapters[0].Addresses).Count | Should -Be 0
            $minimal.Adapters[0].MacAddress | Should -Be '[omitted]'
            $detailed = Get-WdtNetworkData -Details
            @($detailed.Adapters[0].Addresses)[0] | Should -Be '192.0.2.10'
            $detailed.Adapters[0].Adapter | Should -Be 'Private adapter'
        }
        It 'recognizes an empty event log separately from a collection failure' {
            Mock Get-WinEvent { throw [System.Management.Automation.ErrorRecord]::new([Exception]::new('No events'), 'NoMatchingEventsFound', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null) }
            (Get-WdtEventData -Hours 24 -Limit 20).Count | Should -Be 0
        }
        It 'preserves permission failures without leaking raw error messages' {
            Mock Get-WinEvent { throw [UnauthorizedAccessException]::new('Private host/path') }
            $section = Invoke-WdtCheck events { Get-WdtEventData -Hours 24 -Limit 20 }
            $section.Status | Should -Be failed
            $section.ErrorCode | Should -Be permission_denied
            $section.Data | Should -BeNullOrEmpty
            ($section | ConvertTo-Json) | Should -Not -Match 'Private host/path'
        }
        It 'limits each event log and records truncation' {
            Mock Get-WinEvent {
                1..3 | ForEach-Object { [pscustomobject]@{ Id = $_; LevelDisplayName = 'Error'; ProviderName = 'Synthetic'; TimeCreated = Get-Date; Message = 'private details' } }
            }
            $data = Get-WdtEventData -Hours 24 -Limit 2
            $data.Count | Should -Be 4
            $data.Truncated | Should -BeTrue
            $data.Events[0].Message | Should -Be '[omitted]'
        }
        It 'accepts DNS names and IPv6 but rejects URLs and malformed labels' {
            Test-WdtTarget 'example.com' | Should -BeTrue
            Test-WdtTarget '::1' | Should -BeTrue
            Test-WdtTarget 'https://example.com' | Should -BeFalse
            Test-WdtTarget '-bad.example' | Should -BeFalse
            Test-WdtTarget 'a..b' | Should -BeFalse
        }
        It 'keeps an unavailable check distinct from a warning' {
            $assessment = Get-WdtAssessment @([pscustomobject]@{ Name = 'cpu'; Status = 'failed'; ErrorCode = 'collection_failed'; Data = $null })
            $assessment.OverallStatus | Should -Be incomplete
            $assessment.WarningCount | Should -Be 0
            $assessment.Findings[0].Severity | Should -Be unknown
        }
        It 'uses inclusive threshold boundaries and ignores stopped manual services' {
            $sections = @(
                [pscustomobject]@{ Name = 'cpu'; Status = 'ok'; Data = @{ MaxLoadPercent = 85 } }
                [pscustomobject]@{ Name = 'memory'; Status = 'ok'; Data = @{ UsedPercent = 90 } }
                [pscustomobject]@{ Name = 'disks'; Status = 'ok'; Data = @{ Disks = @(@{ Drive = 'C:'; FreePercent = 15 }) } }
                [pscustomobject]@{ Name = 'services'; Status = 'ok'; Data = @{ Services = @(@{ Name = 'Manual'; StartMode = 'Manual'; State = 'Stopped' }) } }
            )
            $assessment = Get-WdtAssessment $sections
            $assessment.OverallStatus | Should -Be warning
            $assessment.WarningCount | Should -Be 3
            $sections[0].Data.MaxLoadPercent = 84
            $sections[1].Data.UsedPercent = 89
            $sections[2].Data.Disks[0].FreePercent = 16
            (Get-WdtAssessment $sections).OverallStatus | Should -Be no_findings
        }
        It 'skips connectivity unless targets are supplied' {
            Mock Get-WdtSystemData { @{} }
            Mock Get-WdtCpuData { @{ MaxLoadPercent = 10 } }
            Mock Get-WdtMemoryData { @{ UsedPercent = 50 } }
            Mock Get-WdtDiskData { @{ Disks = @() } }
            Mock Get-WdtServiceData { @{ Services = @() } }
            Mock Get-WdtEventData { @{ Count = 0 } }
            Mock Get-WdtNetworkData { @{ AdapterCount = 1 } }
            Mock Test-Connection { $true }
            $report = Get-WdtDiagnosticReport
            $report.Sections[-1].Status | Should -Be skipped
            Should -Invoke Test-Connection -Times 0
            $report = Get-WdtDiagnosticReport -ConnectivityTarget localhost
            $report.Sections[-1].Data.Checks[0].Target | Should -Be 'target-1'
            Should -Invoke Test-Connection -Times 1
        }
    }
}
