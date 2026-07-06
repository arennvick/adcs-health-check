# ADCS Health Insight 🛡️

<div align="center">

![Version](https://img.shields.io/badge/version-1.2-blue.svg?style=for-the-badge)
![PowerShell](https://img.shields.io/badge/PowerShell-3.0%2B-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20Server-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)
![Maintained](https://img.shields.io/badge/Maintained-Yes-brightgreen.svg?style=for-the-badge)
![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-ff69b4.svg?style=for-the-badge)

### **A comprehensive PowerShell health check tool for Active Directory Certificate Services**

*Automated. Read-only. Beautifully visualized. Zero dependencies.*

[⚡ Quick Start](#-quick-start) • [📸 Screenshots](#-screenshots) • [🎯 Features](#-features) • [📖 Documentation](#-documentation) • [🤝 Contributing](#-contributing)

---

**Built with ❤️ by [core365.cloud](https://core365.cloud)**

</div>

---

## 🌟 Overview

**ADCS Health Insight** is a single-file PowerShell script that performs a **deep, structured health assessment** of any Active Directory Certificate Services (AD CS) Certificate Authority server and generates a **stunning, interactive HTML report** that opens in any browser.

Whether you are a **PKI administrator**, **security engineer**, or **IT auditor**, this tool gives you enterprise-grade CA visibility in under a minute — with zero external dependencies, zero paid modules, and zero configuration.

> 🔒 **Safe** • 📊 **Comprehensive** • ⚡ **Fast** • 🎨 **Beautiful**

---

## 🎬 Demo

<div align="center">

> 📸 **[Insert Hero GIF Here]**
> **File name:** `demo-hero.gif`
> **Description:** Animated GIF showing the script running in PowerShell (fast-forward through the 12 progress lines), then the HTML report auto-opening in the browser, followed by the user clicking through filters and expanding sections. Keep to 8-12 seconds. Loop.

</div>

---

## ✨ Why This Tool Exists

Every enterprise depends on **Active Directory Certificate Services**. Yet most PKI environments are silently broken:

- ⏰ CRLs expire without warning, breaking authentication estate-wide
- 🔐 SHA1 signatures and 1024-bit keys still lurk in production
- ⚠️ Dangerous flags like `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6) enable **domain-wide impersonation**
- 📉 CA databases grow uncontrolled until disk fills
- 🕵️ Auditing is disabled → no forensic trail
- 😱 Nobody notices until Monday morning

**ADCS Health Insight solves this** — one click, comprehensive check, actionable report.

---

## 🎯 Features

### 🔍 What It Checks

<table>
<tr>
<td width="50%" valign="top">

**⚙️ Operational Health**
- ✅ CertSvc service status & startup type
- ✅ CA configuration & validity periods
- ✅ CA certificate expiry, key size, algorithm
- ✅ Base CRL & Delta CRL health
- ✅ AIA & CDP configuration
- ✅ Published templates inventory
- ✅ Request queue (failed, pending)
- ✅ Database size & disk space

</td>
<td width="50%" valign="top">

**🛡️ Security & Compliance**
- 🔒 CA audit filter status
- 🔒 **ESC6 detection** (SubjectAltName2 flag)
- 🔒 **ESC11 detection** (encrypted RPC)
- 🔒 Role separation status
- 🔒 SHA1 signature detection
- 🔒 Weak key size detection
- 🔒 CA event log analysis (72h)
- 🔒 Server uptime & resource health

</td>
</tr>
</table>

### 🎨 Report Features

| Feature | Description |
|---------|-------------|
| 📊 **Dashboard Summary Cards** | Instant overview of overall CA health |
| 🔎 **Live Search** | Full-text search across all findings |
| 🎚️ **Status Filters** | One-click filter by Critical / Warning / Healthy / Info |
| 📂 **Collapsible Sections** | Expand/collapse detailed tables |
| 📱 **Mobile Responsive** | Works on phones, tablets, laptops |
| 🖨️ **Print-Ready** | Clean output for audit documentation |
| 🎨 **Modern Design** | Color-coded badges, clean typography |
| 📦 **Self-Contained** | Single HTML file, no CDN dependencies |

### 🚀 Technical Highlights

- ✅ **Zero dependencies** — Pure PowerShell + built-in Windows tools
- ✅ **Read-only** — Never modifies your CA
- ✅ **PowerShell 3.0+ compatible** — Runs on Server 2012 R2 and later
- ✅ **Configurable thresholds** — Customize warning windows
- ✅ **Runs remotely** — Query CAs across your environment
- ✅ **Task Scheduler ready** — Automate weekly health reports
- ✅ **ASCII-safe output** — No emoji rendering issues on legacy OS

---

## 📸 Screenshots

### 📊 Interactive Dashboard

<div align="center">

> 📸 **[Insert Image 1 Here]**
> **File name:** `screenshot-dashboard.png`
> **Description:** Full-width screenshot of the top of the HTML report showing the navy header with "ADCS Health Check Report", all five summary cards (Overall Health, Healthy, Warnings, Critical, Informational), and the filter bar below. Use a report showing a mix of statuses to make it visually interesting.

*The dashboard gives you an instant view of your CA\'s overall health at a glance.*

</div>

---

### 🔍 Detailed Findings Table

<div align="center">

> 📸 **[Insert Image 2 Here]**
> **File name:** `screenshot-findings-table.png`
> **Description:** Screenshot of the main findings table with visible rows showing different categories (CA Certificate, CRL Health, Security, etc.) and multiple status badges (red Critical, yellow Warning, green Healthy, blue Info). Include the column headers.

*Every finding includes category, check name, color-coded status, diagnostic details, and a clear recommendation.*

</div>

---

### 🎚️ Live Filtering & Search

<div align="center">

> 📸 **[Insert Image 3 Here]**
> **File name:** `screenshot-filter-critical.png`
> **Description:** Screenshot showing the filter bar with the "Critical" button in active (red-highlighted) state, and the findings table below showing only critical rows. Should visually demonstrate the filtering interaction.

*One-click filters let you quickly focus on what matters. Combine with the search box for precise views.*

</div>

---

### 📋 Published Templates Section

<div align="center">

> 📸 **[Insert Image 4 Here]**
> **File name:** `screenshot-templates.png`
> **Description:** Screenshot of the "Published Certificate Templates" collapsible section expanded, showing a list of typical templates (Web Server, User, Machine, Domain Controller Authentication, etc.). Use generic template names — no organization-specific prefixes.

*A dedicated section lists every certificate template published on your CA — perfect for template audits.*

</div>

---

### 📱 Mobile View

<div align="center">

> 📸 **[Insert Image 5 Here]**
> **File name:** `screenshot-mobile.png`
> **Description:** Screenshot of the HTML report viewed on a mobile phone. Summary cards stacked vertically, filter bar in column layout, findings table horizontally scrollable. Shows the responsive design in action.

*Fully responsive — review your CA health from any device, anywhere.*

</div>

---

### 💻 PowerShell Execution

<div align="center">

> 📸 **[Insert Image 6 Here]**
> **File name:** `screenshot-powershell.png`
> **Description:** Screenshot of the PowerShell console showing the script running. Displays the banner ("AD CS Health Check v1.2 - by core365.cloud"), target server line, output path line, all 12 "[X/12] Checking..." progress lines, and the final success box.

*Clean, colorful console output shows every phase as it runs.*

</div>

---

## ⚡ Quick Start

### 🔧 Prerequisites

- **PowerShell** 3.0 or later (5.1+ recommended)
- **Windows Server** 2012 R2 / 2016 / 2019 / 2022 / 2025
- **certutil.exe** (available with AD CS role or RSAT AD CS tools)
- **Local Administrator** rights on the CA server

### 📥 Installation

```powershell
# 1. Clone the repository
git clone https://github.com/core365cloud/adcs-health-insight.git

# 2. Navigate to the folder
cd adcs-health-insight

# 3. Unblock the script (if downloaded via browser)
Unblock-File -Path .\ADCSHealthInsight.ps1
```

Or simply [**download the latest release**](https://github.com/core365cloud/adcs-health-insight/releases/latest) and save it to `C:\Scripts\`.

### 🚀 Run It

```powershell
# Basic — runs against the local CA and opens the report
.\ADCSHealthInsight.ps1
```

That\'s it. 🎉

The report will be saved to your Desktop and opened in your default browser.

---

## 📖 Documentation

### 🎛️ Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-CAServer` | String | Local computer | Target CA server (FQDN or hostname) |
| `-ExportPath` | String | Desktop | Folder to save the HTML report |
| `-CertExpiryWarningDays` | Int | `30` | Days before certificate expiry to trigger a Warning |
| `-CRLExpiryWarningHours` | Int | `24` | Hours before CRL expiry to trigger a Warning |
| `-EventLogHours` | Int | `72` | Event log lookback window in hours |
| `-NoOpen` | Switch | Off | Do not auto-open the report after generation |

### 💡 Usage Examples

<details>
<summary><b>🎯 Run against a remote CA</b></summary>

```powershell
.\ADCSHealthInsight.ps1 -CAServer "CA01.internal.local"
```
</details>

<details>
<summary><b>💾 Save the report to a specific folder</b></summary>

```powershell
.\ADCSHealthInsight.ps1 -ExportPath "C:\PKIReports"
```
</details>

<details>
<summary><b>⏰ Extend certificate expiry warning to 90 days</b></summary>

```powershell
.\ADCSHealthInsight.ps1 -CertExpiryWarningDays 90
```
</details>

<details>
<summary><b>📅 Analyze 7 days of event logs</b></summary>

```powershell
.\ADCSHealthInsight.ps1 -EventLogHours 168
```
</details>

<details>
<summary><b>🔥 Combine all parameters</b></summary>

```powershell
.\ADCSHealthInsight.ps1 `
    -CAServer "CA01.internal.local" `
    -ExportPath "\\FileServer\Reports\PKI" `
    -CertExpiryWarningDays 60 `
    -EventLogHours 168 `
    -NoOpen
```
</details>

<details>
<summary><b>⚙️ Schedule weekly via Task Scheduler</b></summary>

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File "C:\Scripts\ADCSHealthInsight.ps1" `
    -ExportPath "\\FileServer\PKIReports" `
    -NoOpen
```
</details>

---

## 🏗️ What Gets Checked — All 12 Categories

<table>
<tr>
<td width="33%" valign="top">

### 1️⃣ **CA Service**
- Service status
- Startup type

### 2️⃣ **CA Configuration**
- Active CA name
- CA type
- Validity periods
- CRL periods

### 3️⃣ **CA Certificate**
- Expiry check
- Key size
- Signature algorithm
- Thumbprint & subject

### 4️⃣ **CRL Health**
- Base CRL expiry
- Delta CRL expiry
- Publish test

</td>
<td width="33%" valign="top">

### 5️⃣ **AIA & CDP**
- Authority Info Access URLs
- CRL Distribution Points

### 6️⃣ **Templates**
- Published templates count
- Template sprawl warning

### 7️⃣ **Expiring Certificates**
- Configurable window
- CA database query

### 8️⃣ **Request Queue**
- Failed requests count
- Pending requests count

</td>
<td width="33%" valign="top">

### 9️⃣ **CA Database**
- Path & size
- Log directory
- Disk free space

### 🔟 **Server Health**
- OS version
- Uptime
- Memory & CPU
- RPC connectivity

### 1️⃣1️⃣ **Security**
- Audit filter (compliance)
- **ESC6 detection**
- **ESC11 detection**
- Role separation

### 1️⃣2️⃣ **Event Logs**
- CA errors (last 72h)
- Warning events
- Top 5 errors summary

</td>
</tr>
</table>

---

## 🎨 Understanding Status Badges

| Badge | Status | Meaning | Action |
|:---:|:---|:---|:---|
| 🔴 | **Critical** | Immediate action required | Fix now — production impact likely |
| 🟡 | **Warning** | Attention needed | Plan action within days/weeks |
| 🟢 | **Healthy** | Check passed | No action needed |
| 🔵 | **Info** | Reference data | Contextual information only |

---

## 📂 Repository Structure

```
adcs-health-insight/
│
├── 📄 ADCSHealthInsight.ps1       # Main script (single file)
├── 📁 samples/                     # Sample HTML reports
│   ├── sample-critical.html
│   ├── sample-warning.html
│   └── sample-healthy.html
├── 📁 screenshots/                 # Documentation images
├── 📁 docs/                        # Extended documentation
│   ├── ARCHITECTURE.md
│   ├── TROUBLESHOOTING.md
│   └── SECURITY-CHECKS.md
├── 📄 README.md                    # You are here
├── 📄 CHANGELOG.md                 # Version history
├── 📄 LICENSE                      # MIT License
└── 📄 CONTRIBUTING.md              # Contribution guidelines
```

---

## 🐛 Troubleshooting

<details>
<summary><b>❌ "certutil.exe not found"</b></summary>

Install the **AD CS role** on the CA server, or install **RSAT AD CS tools** on your workstation:

```powershell
# On Windows Server
Install-WindowsFeature -Name RSAT-ADCS-Mgmt

# On Windows 10/11
Add-WindowsCapability -Online -Name Rsat.CertificateServices.Tools~~~~0.0.1.0
```
</details>

<details>
<summary><b>❌ "You cannot call a method on a null-valued expression"</b></summary>

Ensure PowerShell 3.0 or later is installed:

```powershell
$PSVersionTable.PSVersion
```

If the version is below 3.0, upgrade PowerShell or use a newer OS.
</details>

<details>
<summary><b>❌ Question marks (?) in the report</b></summary>

**Fixed in v1.2+.** Earlier versions used Unicode emoji that did not render on older Windows Server builds. Always use the latest release.
</details>

<details>
<summary><b>❌ Cannot query a remote CA</b></summary>

Ensure:
- WinRM is enabled: `Enable-PSRemoting -Force`
- Firewall allows TCP 135 and 5985 (or 5986 for HTTPS)
- Your account has admin rights on the target CA
- Dynamic RPC ports (49152-65535) are open

Test with:
```powershell
Test-NetConnection <CA-FQDN> -Port 5985
```
</details>

<details>
<summary><b>❌ Empty findings table</b></summary>

Confirm:
- You are running as Administrator on the CA
- `certutil.exe` is in your PATH
- The registry key `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration` is readable
</details>

---

## 🗺️ Roadmap

- [x] **v1.0** — Initial release with 40+ checks
- [x] **v1.1** — PowerShell 3.0 compatibility, remote CA support
- [x] **v1.2** — ASCII-safe report output, fixed rendering issues
- [ ] **v1.3** — Interactive "Learn More" buttons linking to integrated Knowledge Base
- [ ] **v1.4** — Email delivery via Microsoft Graph API
- [ ] **v1.5** — Full ESC1-ESC11 template security analysis
- [ ] **v1.6** — OCSP Responder health checks
- [ ] **v1.7** — JSON/CSV export for SIEM ingestion
- [ ] **v1.8** — Trend analysis across historical reports
- [ ] **v1.9** — Multi-CA hierarchy consolidated reporting

**Have a feature request?** [Open an issue](https://github.com/core365cloud/adcs-health-insight/issues) 💡

---

## 🎓 Real-World Use Cases

<table>
<tr>
<td width="50%" valign="top">

### 📅 **Weekly PKI Health Reviews**
Schedule the script every Monday. Review the report during ops standup. Convert Critical/Warning items into tickets.

### 🔍 **Pre-Audit Preparation**
Before ISO 27001, SOC 2, or PCI DSS audits. Catch gaps before the auditor does.

### 🔧 **Post-Change Verification**
After CA migrations, patching, template changes. Compare against baseline.

</td>
<td width="50%" valign="top">

### 📋 **Handover Documentation**
When PKI ownership transfers. Instant, structured CA snapshot.

### 🚨 **Incident Response**
Users reporting cert errors? Run this first. Root cause in seconds.

### 📊 **Executive Reporting**
Screenshot the dashboard cards for monthly steering committee updates.

</td>
</tr>
</table>

---

## 🛡️ Compliance & Security

This tool directly supports:

- ✅ **ISO 27001** — Cryptographic control monitoring (A.10.1)
- ✅ **SOC 2 Type II** — Access management & monitoring (CC6, CC7)
- ✅ **PCI DSS** — Strong crypto & audit trails (Req. 3, 4, 10)
- ✅ **NIST SP 800-57** — Key management best practices
- ✅ **HIPAA** — Access controls & audit trails
- ✅ **CIS Controls** — Continuous vulnerability & audit log management

---

## 🤝 Contributing

Contributions are **very welcome!** Whether it\'s:

- 🐛 Bug reports
- 💡 Feature ideas
- 📝 Documentation improvements
- ✨ Pull requests with new checks

Please read [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### How to Contribute

1. **Fork** the repository
2. Create a **feature branch** (`git checkout -b feature/amazing-check`)
3. **Commit** your changes (`git commit -m \'Add amazing check\'`)
4. **Push** to your branch (`git push origin feature/amazing-check`)
5. Open a **Pull Request**

---

## 📜 License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.

Free to use, modify, and distribute in personal and commercial projects.

---

## ⭐ Support This Project

If this tool has helped you:

- ⭐ **Star this repository** — it helps others discover it
- 🐦 **Share on social media** — help spread the word
- 📝 **Write about it** on your blog
- 🐛 **Report bugs** you find
- 💡 **Suggest features** you would love to see
- ☕ [**Buy me a coffee**](https://core365.cloud) — support ongoing development

---

## 📬 Contact & Links

<div align="center">

[![Website](https://img.shields.io/badge/Website-core365.cloud-3498db?style=for-the-badge&logo=google-chrome&logoColor=white)](https://core365.cloud)
[![Blog](https://img.shields.io/badge/Blog-blog.core365.cloud-27ae60?style=for-the-badge&logo=wordpress&logoColor=white)](https://blog.core365.cloud)
[![GitHub](https://img.shields.io/badge/GitHub-core365cloud-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/core365cloud)
[![Issues](https://img.shields.io/badge/Issues-Report-e74c3c?style=for-the-badge&logo=github&logoColor=white)](https://github.com/core365cloud/adcs-health-insight/issues)

</div>

---

## 🙏 Acknowledgments

- Built for the **Windows Server admin community**
- Inspired by real-world PKI incidents that could have been prevented
- Thanks to everyone who reports bugs and suggests features

---

<div align="center">

### 🚀 **Made with ❤️ by [core365.cloud](https://core365.cloud)**

**If this saved your PKI, star the repo ⭐**

---

*"PKI outages don\'t announce themselves. They wait until Monday morning."*

</div>

---

## 📸 Screenshot Reference Summary

For your convenience, here is a summary of all screenshots to add to the repository under `/screenshots/`:

| # | File Name | Purpose | Where in README |
|---|-----------|---------|-----------------|
| 1 | `demo-hero.gif` | Animated demo | Top of README (Demo section) |
| 2 | `screenshot-dashboard.png` | Full dashboard view | Screenshots > Interactive Dashboard |
| 3 | `screenshot-findings-table.png` | Findings table with badges | Screenshots > Detailed Findings Table |
| 4 | `screenshot-filter-critical.png` | Active filter state | Screenshots > Live Filtering |
| 5 | `screenshot-templates.png` | Templates section | Screenshots > Published Templates |
| 6 | `screenshot-mobile.png` | Mobile responsive view | Screenshots > Mobile View |
| 7 | `screenshot-powershell.png` | PowerShell console output | Screenshots > PowerShell Execution |

**Recommended image dimensions:**
- Screenshots: **1200×800px** (retina-friendly)
- Mobile screenshot: **375×812px** or **414×896px**
- Hero GIF: **1200×675px**, under 5MB, 8-12 seconds

---

## 🎨 Featured Repository Image (Social Preview)

For the **GitHub social preview** (the image shown when your repo is shared on Twitter, LinkedIn, etc.):

**File name:** `social-preview.png`
**Dimensions:** 1280×640px
**Contents suggestions:**
- Left side: Bold text "ADCS Health Insight" + tagline "Automated PKI Health Reports"
- Right side: Screenshot of the report dashboard
- Bottom: "by core365.cloud" branding
- Color scheme: Navy background with accent colors

**How to set it:** Go to your GitHub repo → **Settings** → **Social preview** → Upload image.

---

## 📌 Additional GitHub Repo Configuration

### About Section (top-right of your repo)

**Description:**
```
🛡️ Free PowerShell health check for Active Directory Certificate Services. 40+ checks. Beautiful HTML reports. Zero dependencies. Built by core365.cloud.
```

**Website:** `https://core365.cloud`

**Topics (tags):**
```
powershell, active-directory, adcs, pki, certificate-authority, health-check,
windows-server, security, audit, crl, esc6, html-report, monitoring,
automation, sysadmin
```

---

<div align="center">

**Happy monitoring! 🎯**

</div>
