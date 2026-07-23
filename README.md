# AD CS Health Check Script

PowerShell script that audits Active Directory Certificate Services (AD CS) health across one or more issuing CAs and generates a single, searchable, color-coded HTML report — CA service status, certificate/CRL expiry, OCSP responder health, AIA/CDP configuration, and more.

![PowerShell](https://img.shields.io/badge/PowerShell-3.0%2B-5391FE?logo=powershell&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20Server-0078D6?logo=windows)
![License](https://img.shields.io/badge/license-MIT-green)

> Version 1.3 — multi-server reports, OCSP monitoring, and remote checks that no longer require WinRM.
> Full write-up: [AD CS Health Check Script v1.3: Multi-Server, OCSP & WinRM-Free Remote Checks](https://blog.core365.cloud/ad-cs-health-check-script-v1-3-winrm-free-ocsp/)

---

## Table of Contents

- [What it checks](#what-it-checks)
- [What's new in v1.3](#whats-new-in-v13)
- [Requirements](#requirements)
- [Remote requirements (no WinRM needed)](#remote-requirements-no-winrm-needed)
- [Usage](#usage)
- [Parameters](#parameters)
- [Sample report](#sample-report)
- [Troubleshooting](#troubleshooting)
- [Changelog](#changelog)
- [License](#license)

---

## What it checks

Across each issuing CA you specify, the script evaluates:

| # | Category | What it looks at |
|---|---|---|
| 1 | CA Service | CertSvc status and startup type |
| 2 | CA Configuration | Active CA, validity period, CRL period, delta CRL period |
| 3 | CA Certificate Health | CA certificate expiry |
| 4 | CRL Health | Base and delta CRL expiry, publication status |
| 5 | AIA / CDP Configuration | Configured publication URLs |
| 5b | **OCSP (new in v1.3)** | OCSP URLs discovered from AIA, endpoint reachability, Online Responder service |
| 6–12 | Event logs, database size, request queue, templates, and additional hardening checks | See script header for the full list |

Findings are classified **Healthy / Warning / Critical / Info**, each with a plain-language recommendation.

## What's new in v1.3

- **Multi-server support** — `-CAServers` accepts a list of issuing CAs and produces one combined report with a collapsible section per server and a server filter dropdown. `-CAServer` (singular) still works for backward compatibility.
- **No more WinRM dependency** — registry reads now use the Remote Registry service (`OpenRemoteBaseKey` over RPC) instead of `Invoke-Command`. Every other check was already RPC/DCOM/SMB-based.
- **OCSP monitoring** — discovers OCSP URLs from the CA's AIA configuration, tests endpoint reachability, and checks the Online Responder service (`OCSPSvc`). Optional `-DeepOCSPVerify` runs a live chain verification via `certutil -verify -urlfetch`.
- **CRL publish test is now opt-in** (`-TestCRLPublish`) — v1.2's default run executed `certutil -CRL`, which actually publishes a CRL. The default run is now genuinely read-only.

See [Changelog](#changelog) for the full history.

## Requirements

- PowerShell 3.0+ (5.1+ recommended)
- `certutil.exe` available (installed with the AD CS role or RSAT AD CS Tools)
- Run from a management server/jumpbox with connectivity to the issuing CAs, or directly on each CA for full local visibility

## Remote requirements (no WinRM needed)

| Check area | Transport | Port(s) |
|---|---|---|
| CA config via certutil | RPC | 135 + dynamic |
| Service / event / WMI queries | RPC/DCOM | 135 + dynamic |
| Registry reads (Active CA, DB paths) | Remote Registry service | RPC |
| CRL files | SMB (`c$` admin share) | 445 |
| OCSP endpoint reachability | HTTP/HTTPS | 80 / 443 |

If a path is blocked between the jumpbox and a given CA, that CA's affected checks degrade to a **Warning** rather than failing the whole run. If sites are fully segmented, run the script locally in each site instead.

## Usage

Default run (local server):

```powershell
.\ADCSHC_v1.3.ps1
```

Multiple issuing CAs, custom export path:

```powershell
.\ADCSHC_v1.3.ps1 -CAServers "ICA01.corp.local","ICA02.corp.local" -ExportPath "C:\Reports"
```

Multiple CAs with a dedicated Online Responder and deep OCSP verification:

```powershell
.\ADCSHC_v1.3.ps1 -CAServers "ICA01","ICA02" -OCSPServers "OCSP01","OCSP02" -DeepOCSPVerify
```

## Parameters

| Parameter | Type | Default | Notes |
|---|---|---|---|
| `-CAServers` | string[] | local computer | One or more issuing CA names |
| `-CAServer` | string | — | Back-compat single-server parameter (v1.2) |
| `-OCSPServers` | string[] | empty | Dedicated Online Responder servers; if empty, CA servers are checked directly |
| `-ExportPath` | string | Desktop | Output folder for the HTML report |
| `-CertExpiryWarningDays` | int | 30 | Warning threshold for certificate expiry |
| `-CRLExpiryWarningHours` | int | 24 | Warning threshold for CRL expiry |
| `-EventLogHours` | int | 72 | Lookback window for event log checks |
| `-TestCRLPublish` | switch | off | **Actively publishes a CRL** as a test — opt-in only |
| `-DeepOCSPVerify` | switch | off | Live chain verification via `certutil -verify -urlfetch` |
| `-NoOpen` | switch | off | Suppress auto-opening the report after generation |

## Sample report

The report is a single self-contained HTML file: header cards for total findings, a search box, status filter buttons, a server dropdown (multi-server runs), and one collapsible section per CA with a findings table (Category / Check / Status / Details / Recommendation).

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "Could not read Active CA from registry" | Remote Registry service stopped or RPC blocked | Start Remote Registry service on the CA; confirm TCP 135 + dynamic RPC |
| "CertEnroll folder not accessible" | SMB 445 / `c$` share blocked | Open TCP 445, or run locally on the CA |
| All OCSP rows show Critical | No route to responder over HTTP/HTTPS | Open TCP 80/443 from the jumpbox; check IIS/OCSP vdir bindings |
| "No OCSP URL found in the CA's AIA configuration" | No AIA entry carries the OCSP flag (32) | Add the Online Responder URL to the AIA extension with the OCSP option enabled |

## Changelog

### v1.3
- Added multi-server support (`-CAServers`)
- Replaced WinRM-dependent registry reads with Remote Registry service over RPC
- Added OCSP monitoring section + optional deep chain verification
- Made CRL publish test opt-in (`-TestCRLPublish`); default run is now read-only

### v1.2
- Initial public release — 12-category health check, single-server, HTML report with search/filter

## License

MIT — see [LICENSE](LICENSE).
