#requires -Version 7.2
[CmdletBinding()]
param(
    [switch]$Demo, [switch]$Details,
    [ValidateRange(1, 168)][int]$EventHours = 24,
    [ValidateRange(1, 100)][int]$EventLimit = 20,
    [ValidateCount(0, 5)][string[]]$ConnectivityTarget = @(),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '.local/reports')
)
$ErrorActionPreference = 'Stop'
try {
    Import-Module (Join-Path $PSScriptRoot 'WindowsDiagnostics/WindowsDiagnostics.psd1') -Force
    $report = Get-WdtDiagnosticReport -Demo:$Demo -Details:$Details -EventHours $EventHours -EventLimit $EventLimit -ConnectivityTarget $ConnectivityTarget
    $paths = Export-WdtReport -Report $report -OutputDirectory $OutputDirectory
    $paths | ConvertTo-Json
    # A warning is a finding, not an execution failure. Incomplete checks exit 2.
    if ($report.Assessment.OverallStatus -eq 'incomplete') { exit 2 }
    exit 0
}
catch {
    Write-Error "Diagnostics could not run: $($_.Exception.Message)" -ErrorAction Continue
    exit 1
}
