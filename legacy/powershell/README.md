# Windows Diagnostics Toolkit (legacy)

> This is the original Windows-only PowerShell version. It has been replaced by the cross-platform [PC Health](../../README.md) app and CLI, and is kept here for reference. Commands below assume you are in `legacy/powershell`.


A PowerShell automation tool that turns local Windows diagnostics into a structured JSON report and a standalone HTML report. Unavailable collectors stay visible as **unknown**, so a permission failure cannot silently become a clean result.

This portfolio project demonstrates Windows systems automation, defensive error handling, machine-readable output, and automated verification. It complements [Alert Triage Automation](https://github.com/BirdMafia/Alert-Triage-Automation) with endpoint diagnostics. It is an independent learning project, with no affiliation to Microsoft or CrowdStrike.

## Try the synthetic demo

Use **PowerShell 7.2 or newer** (`pwsh`), rather than Windows PowerShell 5.1. Live collection requires Windows; the demo itself does not query the host.

```powershell
git clone https://github.com/BirdMafia/Windows-Diagnostics-Toolkit.git
cd Windows-Diagnostics-Toolkit
pwsh -NoProfile -File ./Invoke-Diagnostics.ps1 -Demo
```

Open `.local/reports/diagnostics.html`. The demo intentionally exits **2**: it contains low disk space, a stopped automatic service, and an unavailable event-log collector. Expected assessment: `incomplete`, two warnings, one failed check. It performs no CIM queries, reads no event logs, and makes no connectivity requests.

Committed examples: [JSON](examples/demo/diagnostics.json) · [HTML source](examples/demo/diagnostics.html). Download the HTML to view it locally; it needs no server or internet connection.

## Collect local Windows diagnostics

```powershell
pwsh -NoProfile -File ./Invoke-Diagnostics.ps1
pwsh -NoProfile -File ./Invoke-Diagnostics.ps1 -EventHours 6 -EventLimit 10
pwsh -NoProfile -File ./Invoke-Diagnostics.ps1 -ConnectivityTarget localhost
```

The default output directory is `.local/reports`, ignored by Git. Each run replaces `diagnostics.json` and `diagnostics.html`. Use `-OutputDirectory` to choose another location. Do not dot-source the CLI script: its exit codes are intended for a separate process.

| Check | Collected data | Finding rule |
| --- | --- | --- |
| System | OS version/build, boot time, uptime | Collection availability |
| CPU | Processor/core counts and load snapshot | Maximum processor load ≥85% |
| Memory | Visible physical memory, free memory, usage | Used memory ≥90% |
| Fixed disks | Capacity and free space | Free capacity ≤15% |
| Services | Name, display name, state, start mode | Automatic service is stopped |
| Events | Recent critical/error events in System and Application | Any sampled events |
| Network | IP-enabled adapter count, DHCP state, address count | No IP-enabled adapters |
| Connectivity | One ICMP probe per explicitly supplied target | Target does not answer |

Connectivity is skipped by default. Accepts at most five IP addresses or DNS names; URLs are rejected. Each probe uses a two-second ping timeout, though DNS resolution can take longer. No service changes or recovery actions are performed.

Event collection defaults to a 24-hour window and 20 events per log. `-EventHours` accepts 1–168; `-EventLimit` accepts 1–100 per log. A `Truncated` flag indicates that additional matching events exist. If either log cannot be read, the event section is marked failed rather than reporting a misleading total.

## Privacy and result semantics

Minimal mode omits computer name, adapter descriptions, IP addresses, gateways, DNS servers, MAC addresses, event messages, and connectivity target identifiers. **It is not anonymization**: OS/hardware details, service names, event providers, IDs and timestamps remain in the report. Review reports before sharing them.

`-Details` opts into identifiers and event messages (up to 2,000 characters per event). Reports remain local in both modes. Only synthetic examples are included in this repository. HTML escapes collected text and contains no scripts or remote assets. Each output file is replaced atomically; the JSON/HTML pair is not a single transaction.

| Overall status | Meaning | CLI exit code |
| --- | --- | --- |
| `no_findings` | All requested collectors completed; configured rules found nothing | 0 |
| `warning` | Collection completed with one or more findings | 0 |
| `incomplete` | At least one collector failed; other results remain available | 2 |
| Fatal error | Invalid input, unsupported platform, or output failure | 1 |

Warnings are troubleshooting prompts. Stopped automatic services can be normal with trigger-start behavior; ICMP may be filtered; historical errors do not prove a current problem. CPU and memory readings are snapshots. This is not an endpoint security audit or a health certification. Some environments restrict CIM or event-log access; failed sections explicitly report `permission_denied` or `collection_failed` without exposing raw exception messages.

## Module API

```powershell
Import-Module ./WindowsDiagnostics/WindowsDiagnostics.psd1
$report = Get-WdtDiagnosticReport -Demo
$report.Assessment
Export-WdtReport -Report $report -OutputDirectory ./.local/custom
```

Schema `1.0` has `GeneratedUtc`, `Mode`, `Privacy`, `Assessment`, and eight `Sections`. Each section has `Name`, `Status` (`ok`, `failed`, `skipped`), `DurationMs`, `ErrorCode`, and `Data`. Assessments include stable finding codes for downstream automation. The module returns objects; only the CLI translates collection completeness into process exit codes.

```mermaid
flowchart LR
    CLI[CLI or module caller] --> Mode{Demo or live}
    Mode --> Fixture[Synthetic fixture]
    Mode --> Collectors[Read-only local collectors]
    Fixture --> Assessment[Rules and explicit unknowns]
    Collectors --> Assessment
    Assessment --> JSON[JSON for automation]
    Assessment --> HTML[Standalone HTML for review]
```

## Tests and CI

Run the test suite on Windows with PowerShell 7.2+ and Pester **5.7.1**:

```powershell
Save-Module Pester -RequiredVersion 5.7.1 -Path ./.tools -Repository PSGallery
pwsh -NoProfile -File ./Run-Tests.ps1 -PesterPath ./.tools/Pester/5.7.1/Pester.psd1
```

The tests cover demo isolation, boundary rules, unit conversion, missing/invalid counters, permissions versus empty logs, event truncation, privacy defaults, target validation, HTML escaping, report replacement, and CLI exit behavior. Windows CI runs the suite and a live collection smoke check. Live CI reports are not uploaded as artifacts.

Local validation was performed on Windows with PowerShell 7.6.5: all seven default live collectors completed; connectivity was skipped. Compatibility metadata declares 7.2+, but the minimum version has not been independently tested.

## Design references

- [Microsoft: Get-CimInstance](https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance)
- [Microsoft: Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [Microsoft: Test-Connection](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/test-connection)
- [Microsoft: Win32_OperatingSystem memory counters](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem)
- [Pester: mocking](https://pester.dev/docs/usage/mocking)

Built with AI assistance as a portfolio learning project. Future work could add configurable rules, repeated samples, and report comparison. Automated remediation is outside this project's scope.
