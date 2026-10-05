@{
    RootModule = 'WindowsDiagnostics.psm1'
    ModuleVersion = '0.1.0'
    GUID = '8c3c3c56-95b7-4f8f-8a3b-48d88614499d'
    Author = 'BirdMafia'
    Description = 'Read-only Windows diagnostic collection, explicit partial results, and local reports.'
    PowerShellVersion = '7.2'
    FunctionsToExport = @('Get-WdtDiagnosticReport', 'Export-WdtReport')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{ PSData = @{ Tags = @('Windows', 'Diagnostics', 'Automation', 'PowerShell') } }
}
