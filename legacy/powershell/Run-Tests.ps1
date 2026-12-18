#requires -Version 7.2
[CmdletBinding()]
param([string]$PesterPath)
$ErrorActionPreference = 'Stop'
if ($PesterPath) { Import-Module $PesterPath -Force }
else { Import-Module Pester -MinimumVersion 5.7.1 -MaximumVersion 5.7.1 -Force }
$config = New-PesterConfiguration
$config.Run.Path = "$PSScriptRoot/tests"
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
$config.TestRegistry.Enabled = $false
$result = Invoke-Pester -Configuration $config
if ($result.FailedCount -gt 0 -or $result.PassedCount -eq 0) { exit 1 }
exit 0
