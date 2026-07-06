<#
.SYNOPSIS
  AD CS Health Check - Detailed HTML Report (ASCII-safe, no emoji)

.DESCRIPTION
  Performs a health check of Active Directory Certificate Services (AD CS) and generates
  an interactive HTML report (search, filters, collapsible sections).

  This version avoids emojis/Unicode symbols to prevent "?" characters in older OS/browser/font stacks.

.NOTES
  Script Name : ADCSHC_v1.2.ps1
  Version     : 1.2
  Author      : core365.cloud
  Requires    : PowerShell 3.0+ (recommended 5.1+), certutil.exe
  Best Run    : On the CA server (for full certificate store + DB size visibility)
  Output      : HTML report

.EXAMPLE
  .\ADCSHC_v1.2.ps1

.EXAMPLE
  .\ADCSHC_v1.2.ps1 -CAServer "CA01.contoso.com" -ExportPath "C:\Reports" -EventLogHours 168
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$CAServer = $env:COMPUTERNAME,

    [Parameter(Mandatory = $false)]
    [string]$ExportPath = "$env:USERPROFILE\Desktop",

    [Parameter(Mandatory = $false)]
    [int]$CertExpiryWarningDays = 30,

    [Parameter(Mandatory = $false)]
    [int]$CRLExpiryWarningHours = 24,

    [Parameter(Mandatory = $false)]
    [int]$EventLogHours = 72,

    [Parameter(Mandatory = $false)]
    [switch]$NoOpen
)

# -------------------------------
# Globals / Initialization
# -------------------------------
$scriptVersion = "1.2"
$timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$reportDate = Get-Date -Format "dddd, dd MMMM yyyy HH:mm:ss"
$reportFile = Join-Path $ExportPath ("ADCS_HealthCheck_{0}.html" -f $timestamp)

Write-Host ""
Write-Host "+--------------------------------------------------+" -ForegroundColor Cyan
Write-Host ("|   AD CS Health Check v{0,-4}                      |" -f $scriptVersion) -ForegroundColor Cyan
Write-Host "|   by core365.cloud                               |" -ForegroundColor Cyan
Write-Host "+--------------------------------------------------+" -ForegroundColor Cyan
Write-Host ""
Write-Host ("[*] Target CA Server : {0}" -f $CAServer) -ForegroundColor Yellow
Write-Host ("[*] Report Output    : {0}" -f $reportFile) -ForegroundColor Yellow
Write-Host ""

# Validate certutil availability
if (-not (Get-Command certutil.exe -ErrorAction SilentlyContinue)) {
    Write-Host "[!] certutil.exe not found. Install AD CS role or RSAT AD CS tools." -ForegroundColor Red
    return
}

# Findings + counters (PS 3 compatible)
$script:Findings = @()
$script:healthyCount  = 0
$script:warningCount  = 0
$script:criticalCount = 0
$script:infoCount     = 0

function Add-Finding {
    param(
        [string]$Category,
        [string]$Check,
        [ValidateSet("Healthy","Warning","Critical","Info")]
        [string]$Status,
        [string]$Details,
        [string]$Recommendation = ""
    )

    switch ($Status) {
        "Healthy"  { $script:healthyCount++ }
        "Warning"  { $script:warningCount++ }
        "Critical" { $script:criticalCount++ }
        "Info"     { $script:infoCount++ }
    }

    $script:Findings += [PSCustomObject]@{
        Category       = $Category
        Check          = $Check
        Status         = $Status
        Details        = $Details
        Recommendation = $Recommendation
    }
}

function Get-StatusBadgeHtml {
    param([string]$Status)

    switch ($Status) {
        "Healthy"  { return '<span class="badge badge-healthy">Healthy</span>' }
        "Warning"  { return '<span class="badge badge-warning">Warning</span>' }
        "Critical" { return '<span class="badge badge-critical">Critical</span>' }
        "Info"     { return '<span class="badge badge-info">Info</span>' }
        default    { return '<span class="badge badge-info">Unknown</span>' }
    }
}

function Try-ParseDate {
    param([string]$Text)
    try { return [datetime]::Parse($Text) } catch { return $null }
}

function Get-RemoteRegValue {
    param(
        [string]$ComputerName,
        [string]$Path,
        [string]$Name
    )

    $isLocal = ($ComputerName -ieq $env:COMPUTERNAME) -or ($ComputerName -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN")

    if ($isLocal) {
        try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
    }

    # Remote: best-effort via WinRM
    try {
        return Invoke-Command -ComputerName $ComputerName -ScriptBlock {
            param($p,$n)
            try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null }
        } -ArgumentList $Path,$Name -ErrorAction Stop
    }
    catch {
        return $null
    }
}

function Invoke-Certutil {
    param(
        [string]$Arguments,
        [string]$ConfigString
    )
    # Use -config if provided
    if ($ConfigString) {
        $cmd = "certutil -config `"$ConfigString`" $Arguments"
    } else {
        $cmd = "certutil $Arguments"
    }
    # Run via cmd.exe to keep parsing stable across PS versions
    $out = cmd.exe /c $cmd 2>&1
    return ($out | Out-String)
}

# -------------------------------
# Discover Active CA + Config
# -------------------------------
$regBase = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
$activeCA = Get-RemoteRegValue -ComputerName $CAServer -Path $regBase -Name "Active"

$caConfigString = $null
if ($activeCA) {
    $caConfigString = "{0}\{1}" -f $CAServer, $activeCA
    Add-Finding "CA Configuration" "Active CA (Registry)" "Info" $activeCA ""
    Add-Finding "CA Configuration" "CA Config String" "Info" $caConfigString ""
} else {
    Add-Finding "CA Configuration" "Active CA (Registry)" "Warning" "Could not read Active CA from registry." "Run script on the CA server or ensure WinRM is enabled for remote registry query."
}

# -------------------------------
# 1. CA Service Status
# -------------------------------
Write-Host "[1/12] Checking CA Service Status..." -ForegroundColor Cyan
try {
    $certSvc = Get-Service -Name "CertSvc" -ComputerName $CAServer -ErrorAction Stop
    if ($certSvc.Status -eq "Running") {
        Add-Finding "CA Service" "CertSvc Service Status" "Healthy" "The Certificate Services (CertSvc) service is running." "No action required."
    } elseif ($certSvc.Status -eq "Stopped") {
        Add-Finding "CA Service" "CertSvc Service Status" "Critical" "The CertSvc service is STOPPED." "Start the CertSvc service immediately: Start-Service CertSvc"
    } else {
        Add-Finding "CA Service" "CertSvc Service Status" "Warning" ("The CertSvc service status is: {0}" -f $certSvc.Status) "Investigate service state and restart if needed."
    }

    $svcWmi = Get-WmiObject -Class Win32_Service -Filter "Name='CertSvc'" -ComputerName $CAServer -ErrorAction Stop
    if ($svcWmi.StartMode -eq "Auto") {
        Add-Finding "CA Service" "CertSvc Startup Type" "Healthy" "Startup type is set to Automatic." "No action required."
    } else {
        Add-Finding "CA Service" "CertSvc Startup Type" "Warning" ("Startup type is '{0}' instead of 'Auto'." -f $svcWmi.StartMode) "Set startup type to Automatic to ensure CA starts on boot."
    }
}
catch {
    Add-Finding "CA Service" "CertSvc Service Status" "Critical" ("Unable to query CertSvc service on {0}. Error: {1}" -f $CAServer, $_.Exception.Message) "Verify server name/connectivity and AD CS role installation."
}

# -------------------------------
# 2. CA Configuration (Registry)
# -------------------------------
Write-Host "[2/12] Retrieving CA Configuration..." -ForegroundColor Cyan
try {
    if ($activeCA) {
        $caRegPath = "{0}\{1}" -f $regBase, $activeCA

        $validityPeriod = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "ValidityPeriod"
        $validityUnits  = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "ValidityPeriodUnits"
        $crlPeriod      = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "CRLPeriod"
        $crlUnits       = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "CRLPeriodUnits"
        $deltaPeriod    = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "CRLDeltaPeriod"
        $deltaUnits     = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "CRLDeltaPeriodUnits"
        $caTypeNum      = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "CAType"

        $caTypeNames = @{0="Enterprise Root CA";1="Enterprise Subordinate CA";3="Standalone Root CA";4="Standalone Subordinate CA"}
        $caTypeDisplay = if ($caTypeNames.ContainsKey([int]$caTypeNum)) { $caTypeNames[[int]$caTypeNum] } else { "Type {0}" -f $caTypeNum }

        Add-Finding "CA Configuration" "CA Type" "Info" $caTypeDisplay ""
        if ($validityUnits -and $validityPeriod) { Add-Finding "CA Configuration" "Certificate Validity Period" "Info" ("{0} {1}" -f $validityUnits, $validityPeriod) "" }
        if ($crlUnits -and $crlPeriod)           { Add-Finding "CA Configuration" "CRL Period" "Info" ("{0} {1}" -f $crlUnits, $crlPeriod) "" }
        if ($deltaUnits -and $deltaPeriod)       { Add-Finding "CA Configuration" "Delta CRL Period" "Info" ("{0} {1}" -f $deltaUnits, $deltaPeriod) "" }
    }
}
catch {
    Add-Finding "CA Configuration" "CA Configuration Retrieval" "Warning" ("Could not retrieve CA configuration. Error: {0}" -f $_.Exception.Message) "Run script directly on the CA server for best results."
}

# -------------------------------
# 3. CA Certificate Health
# -------------------------------
Write-Host "[3/12] Checking CA Certificate Health..." -ForegroundColor Cyan
try {
    $isLocal = ($CAServer -ieq $env:COMPUTERNAME) -or ($CAServer -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    $caCert = $null

    if ($isLocal -and $activeCA) {
        # Try to locate CA cert in LocalMachine\My
        $caCert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
                  Where-Object { $_.Subject -like "*CN=$activeCA*" -or $_.Subject -like "*$activeCA*" } |
                  Sort-Object NotAfter -Descending |
                  Select-Object -First 1
    }

    if ($caCert) {
        $daysRemaining = ($caCert.NotAfter - (Get-Date)).Days
        $keySize = $caCert.PublicKey.Key.KeySize
        $sigAlgo = $caCert.SignatureAlgorithm.FriendlyName

        if ($daysRemaining -le 0) {
            Add-Finding "CA Certificate" "CA Certificate Expiry" "Critical" ("CA certificate has EXPIRED on {0}." -f $caCert.NotAfter.ToString('dd MMM yyyy')) "Renew the CA certificate immediately."
        } elseif ($daysRemaining -le 90) {
            Add-Finding "CA Certificate" "CA Certificate Expiry" "Warning" ("CA certificate expires in {0} days ({1})." -f $daysRemaining, $caCert.NotAfter.ToString('dd MMM yyyy')) "Plan CA certificate renewal within the next 90 days."
        } else {
            Add-Finding "CA Certificate" "CA Certificate Expiry" "Healthy" ("CA certificate is valid. Expires in {0} days ({1})." -f $daysRemaining, $caCert.NotAfter.ToString('dd MMM yyyy')) "No action required."
        }

        $keyStatus = if ($keySize -ge 2048) { "Healthy" } else { "Warning" }
        Add-Finding "CA Certificate" "Key Size" $keyStatus ("Key size: {0} bits" -f $keySize) (if ($keySize -lt 2048) { "Consider upgrading to at least 2048-bit or 4096-bit key." } else { "No action required." })

        $sigStatus = if ($sigAlgo -match "sha(256|384|512)" ) { "Healthy" } elseif ($sigAlgo -match "sha1") { "Warning" } else { "Info" }
        Add-Finding "CA Certificate" "Signature Algorithm" $sigStatus ("Signature algorithm: {0}" -f $sigAlgo) (if ($sigAlgo -match "sha1") { "SHA1 is deprecated. Plan migration to SHA256 or stronger." } else { "No action required." })

        Add-Finding "CA Certificate" "Thumbprint" "Info" $caCert.Thumbprint ""
        Add-Finding "CA Certificate" "Subject" "Info" $caCert.Subject ""
        Add-Finding "CA Certificate" "Valid From" "Info" ($caCert.NotBefore.ToString('dd MMM yyyy HH:mm')) ""
    }
    else {
        # Fallback: parse certutil output
        $dump = Invoke-Certutil -Arguments "-ca.cert" -ConfigString $caConfigString
        $m = [regex]::Match($dump, 'NotAfter:\s+(.+)$', [System.Text.RegularExpressions.RegexOptions]::Multiline)
        if ($m.Success) {
            $notAfterText = $m.Groups[1].Value.Trim()
            $notAfterDate = Try-ParseDate $notAfterText
            if ($notAfterDate) {
                $daysRemaining = ($notAfterDate - (Get-Date)).Days
                if ($daysRemaining -le 0) {
                    Add-Finding "CA Certificate" "CA Certificate Expiry" "Critical" ("CA certificate has EXPIRED on {0}." -f $notAfterText) "Renew the CA certificate immediately."
                } elseif ($daysRemaining -le 90) {
                    Add-Finding "CA Certificate" "CA Certificate Expiry" "Warning" ("CA certificate expires in {0} days ({1})." -f $daysRemaining, $notAfterText) "Plan CA certificate renewal within the next 90 days."
                } else {
                    Add-Finding "CA Certificate" "CA Certificate Expiry" "Healthy" ("CA certificate is valid. Expires in {0} days ({1})." -f $daysRemaining, $notAfterText) "No action required."
                }
            } else {
                Add-Finding "CA Certificate" "CA Certificate Expiry" "Warning" "Could not parse CA certificate expiry date from certutil output." "Manually verify with: certutil -ca.cert"
            }
        } else {
            Add-Finding "CA Certificate" "CA Certificate Health" "Warning" "Could not retrieve CA certificate information from store or certutil." "Run certutil -ca.cert manually to verify."
        }
    }
}
catch {
    Add-Finding "CA Certificate" "CA Certificate Health" "Warning" ("Error retrieving CA certificate info: {0}" -f $_.Exception.Message) "Run certutil -ca.cert manually to verify."
}

# -------------------------------
# 4. CRL Health
# -------------------------------
Write-Host "[4/12] Checking CRL Health..." -ForegroundColor Cyan
try {
    $isLocal = ($CAServer -ieq $env:COMPUTERNAME) -or ($CAServer -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    $certEnrollPath = if ($isLocal) { "$env:SystemRoot\System32\CertSrv\CertEnroll" } else { "\\$CAServer\c$\Windows\System32\CertSrv\CertEnroll" }

    if (Test-Path $certEnrollPath) {
        $crlFiles = Get-ChildItem -Path $certEnrollPath -Filter "*.crl" -ErrorAction SilentlyContinue
        if ($crlFiles -and $crlFiles.Count -gt 0) {

            foreach ($crl in $crlFiles) {
                $crlDump = Invoke-Certutil -Arguments ("-dump `"{0}`"" -f $crl.FullName) -ConfigString $null
                $nextMatch = [regex]::Match($crlDump, 'NextUpdate:\s+(.+)$', [System.Text.RegularExpressions.RegexOptions]::Multiline)

                $crlType = if ($crl.Name -like "*+*") { "Delta CRL" } else { "Base CRL" }

                if ($nextMatch.Success) {
                    $nextDate = Try-ParseDate ($nextMatch.Groups[1].Value.Trim())
                    if ($nextDate) {
                        $hoursRemaining = ($nextDate - (Get-Date)).TotalHours

                        if ($hoursRemaining -le 0) {
                            Add-Finding "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Critical" ("{0} has EXPIRED. Next Update was: {1}" -f $crlType, $nextDate.ToString('dd MMM yyyy HH:mm')) "Publish a new CRL immediately: certutil -CRL"
                        } elseif ($hoursRemaining -le $CRLExpiryWarningHours) {
                            Add-Finding "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Warning" ("{0} expires in {1} hours. Next Update: {2}" -f $crlType, [math]::Round($hoursRemaining,1), $nextDate.ToString('dd MMM yyyy HH:mm')) "Monitor closely. Consider publishing a new CRL."
                        } else {
                            Add-Finding "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Healthy" ("{0} is valid. Expires in {1} hours ({2})" -f $crlType, [math]::Round($hoursRemaining,1), $nextDate.ToString('dd MMM yyyy HH:mm')) "No action required."
                        }
                    } else {
                        Add-Finding "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Warning" "Could not parse CRL NextUpdate date." ("Verify manually: certutil -dump `"{0}`"" -f $crl.FullName)
                    }
                } else {
                    Add-Finding "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Info" "NextUpdate field not found in CRL dump output." ("Verify manually: certutil -dump `"{0}`"" -f $crl.FullName)
                }
            }

        } else {
            Add-Finding "CRL Health" "CRL Files" "Warning" ("No CRL files found in {0}" -f $certEnrollPath) "Verify CRL publication settings and publish: certutil -CRL"
        }
    } else {
        Add-Finding "CRL Health" "CertEnroll Folder" "Warning" ("CertEnroll folder not accessible: {0}" -f $certEnrollPath) "Run on CA server or ensure admin shares/permissions exist."
    }

    # CRL publish test (local CA context)
    $crlPublish = Invoke-Certutil -Arguments "-CRL" -ConfigString $caConfigString
    if ($crlPublish -match "command completed successfully") {
        Add-Finding "CRL Health" "CRL Publish Test" "Healthy" "CRL publish command executed successfully." "No action required."
    } else {
        Add-Finding "CRL Health" "CRL Publish Test" "Warning" "CRL publish command returned unexpected output." "Review CRL publication settings in certsrv.msc."
    }
}
catch {
    Add-Finding "CRL Health" "CRL Health Check" "Warning" ("Error checking CRL health: {0}" -f $_.Exception.Message) "Manually verify CRL status with certutil -CRL."
}

# -------------------------------
# 5. AIA and CDP Configuration
# -------------------------------
Write-Host "[5/12] Checking AIA and CDP Configuration..." -ForegroundColor Cyan
try {
    $aiaRaw = Invoke-Certutil -Arguments "-getreg CA\CACertPublicationURLs" -ConfigString $caConfigString
    $aiaEntries = [regex]::Matches($aiaRaw, '(?m)^\s+\d+:(.+)$')
    if ($aiaEntries.Count -gt 0) {
        $aiaList = ($aiaEntries | ForEach-Object { $_.Groups[1].Value.Trim() }) -join "<br>"
        Add-Finding "AIA and CDP" "AIA URLs" "Info" ("AIA URLs configured:<br>{0}" -f $aiaList) "Verify all AIA URLs are reachable by clients."
    } else {
        Add-Finding "AIA and CDP" "AIA URLs" "Warning" "Could not parse AIA configuration." "Review CA properties - Extensions tab."
    }

    $cdpRaw = Invoke-Certutil -Arguments "-getreg CA\CRLPublicationURLs" -ConfigString $caConfigString
    $cdpEntries = [regex]::Matches($cdpRaw, '(?m)^\s+\d+:(.+)$')
    if ($cdpEntries.Count -gt 0) {
        $cdpList = ($cdpEntries | ForEach-Object { $_.Groups[1].Value.Trim() }) -join "<br>"
        Add-Finding "AIA and CDP" "CDP URLs" "Info" ("CDP URLs configured:<br>{0}" -f $cdpList) "Verify CRLs are published and reachable by clients."
    } else {
        Add-Finding "AIA and CDP" "CDP URLs" "Warning" "Could not parse CDP configuration." "Review CA properties - Extensions tab."
    }
}
catch {
    Add-Finding "AIA and CDP" "AIA/CDP Check" "Warning" ("Error retrieving AIA/CDP configuration: {0}" -f $_.Exception.Message) "Check CA properties - Extensions tab."
}

# -------------------------------
# 6. Certificate Templates (Published)
# -------------------------------
Write-Host "[6/12] Analyzing Published Certificate Templates..." -ForegroundColor Cyan
$templateList = @()
try {
    $templatesRaw = Invoke-Certutil -Arguments "-CATemplates" -ConfigString $caConfigString
    $lines = $templatesRaw -split "`n" | Where-Object { $_.Trim() -and $_ -match ":" -and $_ -notmatch "CertUtil" -and $_ -notmatch "command completed" }

    foreach ($line in $lines) {
        if ($line -match "^(.+?):(.+)$") {
            $templateList += [PSCustomObject]@{
                TemplateName = $matches[1].Trim()
                DisplayName  = $matches[2].Trim()
            }
        }
    }

    if ($templateList.Count -gt 0) {
        Add-Finding "Certificate Templates" "Published Templates Count" "Info" ("{0} certificate templates are published on this CA." -f $templateList.Count) "Review templates periodically and remove unused ones."
        if ($templateList.Count -gt 50) {
            Add-Finding "Certificate Templates" "Template Sprawl" "Warning" ("High number of published templates ({0}). Increased attack surface." -f $templateList.Count) "Audit and remove unnecessary templates."
        }
    } else {
        Add-Finding "Certificate Templates" "Published Templates" "Warning" "No templates found or unable to enumerate templates." "Verify with: certutil -CATemplates"
    }
}
catch {
    Add-Finding "Certificate Templates" "Template Enumeration" "Warning" ("Error enumerating templates: {0}" -f $_.Exception.Message) "Verify with: certutil -CATemplates"
}

# -------------------------------
# 7. Expiring Certificates (count only)
# -------------------------------
Write-Host "[7/12] Checking Expiring Certificates..." -ForegroundColor Cyan
try {
    $now = (Get-Date).ToString((Get-Culture).DateTimeFormat.ShortDatePattern)
    $future = (Get-Date).AddDays($CertExpiryWarningDays).ToString((Get-Culture).DateTimeFormat.ShortDatePattern)

    $expRaw = Invoke-Certutil -Arguments ("-view -restrict `"NotAfter>={0},NotAfter<={1},Disposition=20`" -out `"RequestID,CommonName,NotAfter,CertificateTemplate`"" -f $now, $future) -ConfigString $caConfigString

    $expCount = [regex]::Matches($expRaw, "Request ID:", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Count

    if ($expCount -gt 0) {
        Add-Finding "Expiring Certificates" ("Certificates Expiring in {0} Days" -f $CertExpiryWarningDays) "Warning" ("{0} certificate(s) expiring within {1} days." -f $expCount, $CertExpiryWarningDays) "Review and renew expiring certificates. Notify owners."
    } else {
        Add-Finding "Expiring Certificates" ("Certificates Expiring in {0} Days" -f $CertExpiryWarningDays) "Healthy" ("No certificates expiring within the next {0} days." -f $CertExpiryWarningDays) "No action required."
    }
}
catch {
    Add-Finding "Expiring Certificates" "Expiring Certificate Check" "Warning" ("Could not query CA database: {0}" -f $_.Exception.Message) "Manually check with certutil -view."
}

# -------------------------------
# 8. Failed and Pending Requests (counts)
# -------------------------------
Write-Host "[8/12] Checking Failed and Pending Requests..." -ForegroundColor Cyan
try {
    $failed30 = Invoke-Certutil -Arguments "-view -restrict `"Disposition=30`" -out `"RequestID`"" -ConfigString $caConfigString
    $failed31 = Invoke-Certutil -Arguments "-view -restrict `"Disposition=31`" -out `"RequestID`"" -ConfigString $caConfigString
    $failedCount = [regex]::Matches($failed30, "Request ID:", "IgnoreCase").Count + [regex]::Matches($failed31, "Request ID:", "IgnoreCase").Count

    if ($failedCount -gt 100) {
        Add-Finding "Request Queue" "Failed Requests" "Warning" ("{0} failed certificate requests found." -f $failedCount) "Review for patterns. Large failures may indicate misconfiguration or abuse."
    } elseif ($failedCount -gt 0) {
        Add-Finding "Request Queue" "Failed Requests" "Info" ("{0} failed certificate requests found." -f $failedCount) "Review periodically."
    } else {
        Add-Finding "Request Queue" "Failed Requests" "Healthy" "No failed certificate requests found." "No action required."
    }

    $pending = Invoke-Certutil -Arguments "-view -restrict `"Disposition=9`" -out `"RequestID`"" -ConfigString $caConfigString
    $pendingCount = [regex]::Matches($pending, "Request ID:", "IgnoreCase").Count

    if ($pendingCount -gt 0) {
        Add-Finding "Request Queue" "Pending Requests" "Warning" ("{0} pending certificate request(s) awaiting approval." -f $pendingCount) "Review and approve/deny pending requests in certsrv.msc."
    } else {
        Add-Finding "Request Queue" "Pending Requests" "Healthy" "No pending certificate requests." "No action required."
    }
}
catch {
    Add-Finding "Request Queue" "Request Queue Check" "Warning" ("Could not query request queue: {0}" -f $_.Exception.Message) "Manually check Pending/Failed Requests in certsrv.msc."
}

# -------------------------------
# 9. CA Database (best effort)
# -------------------------------
Write-Host "[9/12] Checking CA Database..." -ForegroundColor Cyan
try {
    if ($activeCA) {
        $caRegPath = "{0}\{1}" -f $regBase, $activeCA
        $dbPath = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "DBDirectory"
        $logPath = Get-RemoteRegValue -ComputerName $CAServer -Path $caRegPath -Name "DBLogDirectory"

        if ($dbPath) { Add-Finding "CA Database" "Database Path" "Info" $dbPath "" }
        if ($logPath) { Add-Finding "CA Database" "Log Path" "Info" $logPath "" }

        $isLocal = ($CAServer -ieq $env:COMPUTERNAME) -or ($CAServer -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN")

        if ($isLocal -and $dbPath -and (Test-Path $dbPath)) {
            $dbFiles = Get-ChildItem -Path $dbPath -Recurse -ErrorAction SilentlyContinue
            $dbSizeMB = [math]::Round((($dbFiles | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
            $dbStatus = if ($dbSizeMB -gt 5000) { "Warning" } else { "Info" }
            Add-Finding "CA Database" "Database Size" $dbStatus ("Database size: {0} MB" -f $dbSizeMB) (if ($dbSizeMB -gt 5000) { "Consider DB maintenance/cleanup policy." } else { "No action required." })
        } else {
            Add-Finding "CA Database" "Database Size" "Info" "Database size check skipped (run on CA server for size details)." "Run script locally on the CA server."
        }
    }
}
catch {
    Add-Finding "CA Database" "CA Database Check" "Warning" ("Error checking CA database: {0}" -f $_.Exception.Message) "Manually verify database location and disk usage."
}

# -------------------------------
# 10. Server Health (OS, uptime, CPU, memory, ping)
# -------------------------------
Write-Host "[10/12] Checking CA Server Health..." -ForegroundColor Cyan
try {
    $os = Get-WmiObject -Class Win32_OperatingSystem -ComputerName $CAServer -ErrorAction Stop
    $uptime = (Get-Date) - $os.ConvertToDateTime($os.LastBootUpTime)
    $uptimeStr = "{0}d {1}h {2}m" -f $uptime.Days, $uptime.Hours, $uptime.Minutes

    Add-Finding "Server Health" "Operating System" "Info" ("{0} - Build {1}" -f $os.Caption, $os.BuildNumber) ""
    $uptStatus = if ($uptime.Days -gt 90) { "Warning" } else { "Healthy" }
    Add-Finding "Server Health" "Server Uptime" $uptStatus ("Uptime: {0}" -f $uptimeStr) (if ($uptime.Days -gt 90) { "Plan a maintenance reboot (uptime > 90 days)." } else { "No action required." })

    $totalMemGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
    $freeMemGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    $memUsedPct = [math]::Round((1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100, 1)
    $memStatus  = if ($memUsedPct -gt 90) { "Critical" } elseif ($memUsedPct -gt 80) { "Warning" } else { "Healthy" }
    Add-Finding "Server Health" "Memory Usage" $memStatus ("Memory: {0}% used ({1} GB free of {2} GB)" -f $memUsedPct, $freeMemGB, $totalMemGB) (if ($memUsedPct -gt 80) { "Investigate high memory usage." } else { "No action required." })

    $cpuLoad = (Get-WmiObject -Class Win32_Processor -ComputerName $CAServer -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average).Average
    if ($cpuLoad -ne $null) {
        $cpuStatus = if ($cpuLoad -gt 90) { "Critical" } elseif ($cpuLoad -gt 70) { "Warning" } else { "Healthy" }
        Add-Finding "Server Health" "CPU Usage" $cpuStatus ("Current CPU load: {0}%" -f $cpuLoad) (if ($cpuLoad -gt 70) { "Investigate high CPU usage." } else { "No action required." })
    }

    $pingOut = Invoke-Certutil -Arguments "-ping" -ConfigString $caConfigString
    if ($pingOut -match "interface is alive") {
        Add-Finding "Server Health" "CA RPC Connectivity (ICertRequest)" "Healthy" "CA RPC interface is alive and responding." "No action required."
    } else {
        Add-Finding "Server Health" "CA RPC Connectivity (ICertRequest)" "Warning" "CA ping did not confirm ICertRequest interface. Output may require correct config string or permissions." ("Try: certutil -config `"{0}`" -ping" -f $caConfigString)
    }
}
catch {
    Add-Finding "Server Health" "Server Health Check" "Warning" ("Error checking server health: {0}" -f $_.Exception.Message) "Verify connectivity and permissions to query WMI."
}

# -------------------------------
# 11. Security Checks (AuditFilter, ESC6, Interface flags, Role separation)
# -------------------------------
Write-Host "[11/12] Running Security Checks..." -ForegroundColor Cyan
try {
    $auditRaw = Invoke-Certutil -Arguments "-getreg CA\AuditFilter" -ConfigString $caConfigString
    $auditMatch = [regex]::Match($auditRaw, 'AuditFilter\s+REG_DWORD\s+=\s+(\S+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

    if ($auditMatch.Success) {
        $auditValue = $auditMatch.Groups[1].Value.Trim()
        if ($auditValue -eq "0" -or $auditValue -eq "0x0") {
            Add-Finding "Security" "CA Audit Settings" "Critical" "CA auditing is DISABLED (AuditFilter = 0)." "Enable auditing: certutil -setreg CA\AuditFilter 127 then restart CertSvc."
        } elseif ($auditValue -match "0x7f|127") {
            Add-Finding "Security" "CA Audit Settings" "Healthy" ("Full CA auditing is enabled (AuditFilter = {0})." -f $auditValue) "No action required."
        } else {
            Add-Finding "Security" "CA Audit Settings" "Warning" ("Partial auditing enabled (AuditFilter = {0})." -f $auditValue) "Consider full auditing: certutil -setreg CA\AuditFilter 127"
        }
    } else {
        Add-Finding "Security" "CA Audit Settings" "Info" "Could not parse AuditFilter value from certutil output." "Verify manually: certutil -getreg CA\AuditFilter"
    }

    $editFlagsRaw = Invoke-Certutil -Arguments "-getreg policy\EditFlags" -ConfigString $caConfigString
    if ($editFlagsRaw -match "EDITF_ATTRIBUTESUBJECTALTNAME2") {
        Add-Finding "Security" "SAN Request Attribute (ESC6)" "Critical" "EDITF_ATTRIBUTESUBJECTALTNAME2 is ENABLED. This is a known escalation risk (ESC6)." "Disable: certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 then restart CertSvc."
    } else {
        Add-Finding "Security" "SAN Request Attribute (ESC6)" "Healthy" "EDITF_ATTRIBUTESUBJECTALTNAME2 is not enabled." "No action required."
    }

    $ifRaw = Invoke-Certutil -Arguments "-getreg CA\InterfaceFlags" -ConfigString $caConfigString
    if ($ifRaw -match "IF_ENFORCEENCRYPTICERTREQUEST") {
        Add-Finding "Security" "Encrypted RPC Enforcement" "Healthy" "IF_ENFORCEENCRYPTICERTREQUEST is enabled." "No action required."
    } else {
        Add-Finding "Security" "Encrypted RPC Enforcement" "Info" "IF_ENFORCEENCRYPTICERTREQUEST not detected." "Consider enabling encrypted requests based on baseline/hardening standard."
    }

    $roleRaw = Invoke-Certutil -Arguments "-getreg CA\RoleSeparationEnabled" -ConfigString $caConfigString
    if ($roleRaw -match "\b1\b") {
        Add-Finding "Security" "Role Separation" "Healthy" "Role separation is enabled." "No action required."
    } else {
        Add-Finding "Security" "Role Separation" "Info" "Role separation is not enabled (or not detected)." "Consider enabling role separation in hardened environments."
    }
}
catch {
    Add-Finding "Security" "Security Check" "Warning" ("Error performing security checks: {0}" -f $_.Exception.Message) "Run certutil -getreg checks manually."
}

# -------------------------------
# 12. Event Log Analysis (CA provider)
# -------------------------------
Write-Host "[12/12] Analyzing Event Logs..." -ForegroundColor Cyan
try {
    $startTime = (Get-Date).AddHours(-$EventLogHours)

    $csEvents = Get-WinEvent -ComputerName $CAServer -FilterHashtable @{
        LogName      = "Application"
        ProviderName = "Microsoft-Windows-CertificationAuthority"
        Level        = @(1,2,3)   # Critical, Error, Warning
        StartTime    = $startTime
    } -MaxEvents 50 -ErrorAction SilentlyContinue

    $errCount = 0
    $warnCount = 0

    if ($csEvents) {
        $errCount = ($csEvents | Where-Object { $_.Level -le 2 }).Count
        $warnCount = ($csEvents | Where-Object { $_.Level -eq 3 }).Count
    }

    if ($errCount -gt 0) {
        $top = ($csEvents | Where-Object { $_.Level -le 2 } | Select-Object -First 5 | ForEach-Object {
            $msg = $_.Message
            if ($msg) {
                $msg = $msg.Substring(0, [math]::Min(160, $msg.Length)) + "..."
            } else {
                $msg = "(no message)"
            }
            ("Event {0}: {1}" -f $_.Id, $msg)
        }) -join "<br><br>"

        Add-Finding "Event Logs" ("CA Error Events (Last {0} hrs)" -f $EventLogHours) "Critical" ("{0} error/critical event(s) found.<br><br>{1}" -f $errCount, $top) "Investigate in Event Viewer - Application log."
    } else {
        Add-Finding "Event Logs" ("CA Error Events (Last {0} hrs)" -f $EventLogHours) "Healthy" ("No error/critical CA events in the last {0} hours." -f $EventLogHours) "No action required."
    }

    if ($warnCount -gt 0) {
        Add-Finding "Event Logs" ("CA Warning Events (Last {0} hrs)" -f $EventLogHours) "Warning" ("{0} warning event(s) found." -f $warnCount) "Review warning events and confirm impact."
    } else {
        Add-Finding "Event Logs" ("CA Warning Events (Last {0} hrs)" -f $EventLogHours) "Healthy" "No CA warning events found in the selected time window." "No action required."
    }
}
catch {
    Add-Finding "Event Logs" "Event Log Analysis" "Warning" ("Error querying event logs: {0}" -f $_.Exception.Message) "Ensure permissions to read event logs on the CA server."
}

# -------------------------------
# Build HTML Report (ASCII-safe)
# -------------------------------
Write-Host ""
Write-Host "[*] Generating HTML Report..." -ForegroundColor Green

$overallHealth = if ($script:criticalCount -gt 0) { "Critical" } elseif ($script:warningCount -gt 0) { "Warning" } else { "Healthy" }
$overallColor  = if ($overallHealth -eq "Critical") { "#e74c3c" } elseif ($overallHealth -eq "Warning") { "#f39c12" } else { "#27ae60" }
$overallLabel  = if ($overallHealth -eq "Critical") { "CRIT" } elseif ($overallHealth -eq "Warning") { "WARN" } else { "OK" }

# Findings rows
$findingsRows = ""
$categories = $script:Findings | Select-Object -ExpandProperty Category -Unique
foreach ($cat in $categories) {
    foreach ($f in ($script:Findings | Where-Object { $_.Category -eq $cat })) {
        $badge = Get-StatusBadgeHtml $f.Status
        $rec = if ($f.Recommendation) { $f.Recommendation } else { "-" }
        $details = if ($f.Details) { $f.Details } else { "-" }

        $findingsRows += @"
<tr class="finding-row" data-status="$($f.Status)" data-category="$($f.Category)">
  <td>$($f.Category)</td>
  <td>$($f.Check)</td>
  <td>$badge</td>
  <td>$details</td>
  <td>$rec</td>
</tr>
"@
    }
}

# Templates rows
$templateTableRows = ""
foreach ($t in $templateList) {
    $templateTableRows += ("<tr><td>{0}</td><td>{1}</td></tr>" -f $t.TemplateName, $t.DisplayName)
}

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AD CS Health Check Report</title>
<style>
:root{
--primary:#2c3e50;--primary-light:#34495e;--accent:#3498db;
--healthy:#27ae60;--warning:#f39c12;--critical:#e74c3c;--info:#3498db;
--bg:#f8f9fa;--card-bg:#ffffff;--text:#2c3e50;--text-light:#7f8c8d;
--border:#e0e4e8;--shadow:0 2px 12px rgba(0,0,0,0.08);
}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',Tahoma,Geneva,Verdana,sans-serif;background:var(--bg);color:var(--text);line-height:1.6}
.header{background:linear-gradient(135deg,var(--primary) 0%,var(--primary-light) 100%);color:white;padding:30px 40px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:15px}
.header h1{font-size:26px;font-weight:600;display:flex;align-items:center;gap:12px}
.header h1 .icon{font-size:18px;font-weight:700;background:rgba(255,255,255,0.15);padding:4px 10px;border-radius:10px}
.header-meta{text-align:right;font-size:13px;opacity:.9}
.header-meta div{margin:3px 0}
.container{max-width:1400px;margin:0 auto;padding:25px 30px}
.summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:18px;margin-bottom:25px}
.summary-card{background:var(--card-bg);border-radius:12px;padding:22px 20px;text-align:center;box-shadow:var(--shadow);border-top:4px solid var(--border);transition:transform .2s}
.summary-card:hover{transform:translateY(-3px)}
.summary-card.overall{border-top-color:$overallColor}
.summary-card.healthy{border-top-color:var(--healthy)}
.summary-card.warning{border-top-color:var(--warning)}
.summary-card.critical{border-top-color:var(--critical)}
.summary-card.info{border-top-color:var(--info)}
.summary-card .count{font-size:36px;font-weight:700;margin:5px 0}
.summary-card.overall .count{color:$overallColor}
.summary-card.healthy .count{color:var(--healthy)}
.summary-card.warning .count{color:var(--warning)}
.summary-card.critical .count{color:var(--critical)}
.summary-card.info .count{color:var(--info)}
.summary-card .label{font-size:13px;color:var(--text-light);text-transform:uppercase;letter-spacing:.5px}
.filter-bar{background:var(--card-bg);border-radius:12px;padding:18px 22px;margin-bottom:25px;box-shadow:var(--shadow);display:flex;align-items:center;gap:15px;flex-wrap:wrap}
.filter-bar label{font-weight:600;font-size:14px;color:var(--primary)}
.search-wrapper{position:relative;flex:1;min-width:220px}
.search-wrapper input{width:100%;padding:10px 38px 10px 14px;border:2px solid var(--border);border-radius:8px;font-size:14px;transition:border-color .2s;outline:none}
.search-wrapper input:focus{border-color:var(--accent)}
.search-clear{position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;font-size:18px;color:var(--text-light);cursor:pointer;display:none}
.filter-btn{padding:9px 18px;border:2px solid var(--border);border-radius:8px;background:var(--card-bg);cursor:pointer;font-size:13px;font-weight:600;transition:all .2s}
.filter-btn:hover{border-color:var(--accent);color:var(--accent)}
.filter-btn.active{background:var(--accent);color:white;border-color:var(--accent)}
.filter-btn.active-healthy{background:var(--healthy);color:white;border-color:var(--healthy)}
.filter-btn.active-warning{background:var(--warning);color:white;border-color:var(--warning)}
.filter-btn.active-critical{background:var(--critical);color:white;border-color:var(--critical)}
.filter-btn.active-info{background:var(--info);color:white;border-color:var(--info)}
.section{background:var(--card-bg);border-radius:12px;margin-bottom:22px;box-shadow:var(--shadow);overflow:hidden}
.section-header{padding:16px 22px;background:#f1f3f5;cursor:pointer;display:flex;justify-content:space-between;align-items:center;user-select:none;transition:background .2s}
.section-header:hover{background:#e9ecef}
.section-header h2{font-size:17px;font-weight:600;color:var(--primary)}
.section-header .toggle{font-size:16px;color:var(--text-light)}
.section-body.hidden{display:none}
.table-wrapper{overflow-x:auto;max-height:600px;overflow-y:auto}
table{width:100%;border-collapse:collapse}
th{background:#f8f9fa;padding:12px 16px;text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--text-light);font-weight:700;border-bottom:2px solid var(--border);position:sticky;top:0;z-index:1}
td{padding:11px 16px;border-bottom:1px solid #f0f2f4;font-size:13.5px;vertical-align:top}
tr:hover td{background:#f8f9fa}
.badge{display:inline-block;padding:4px 12px;border-radius:20px;font-size:12px;font-weight:600;white-space:nowrap}
.badge-healthy{background:#d4edda;color:#155724}
.badge-warning{background:#fff3cd;color:#856404}
.badge-critical{background:#f8d7da;color:#721c24}
.badge-info{background:#d1ecf1;color:#0c5460}
.no-results{text-align:center;padding:40px;color:var(--text-light);font-size:15px;display:none}
.footer{text-align:center;padding:25px;color:var(--text-light);font-size:13px;border-top:1px solid var(--border);margin-top:20px}
.footer a{color:var(--accent);text-decoration:none;font-weight:600}
.footer a:hover{text-decoration:underline}
@media(max-width:768px){
.header{padding:20px;flex-direction:column;text-align:center}
.header-meta{text-align:center}
.container{padding:15px}
.filter-bar{flex-direction:column;align-items:stretch}
.summary-grid{grid-template-columns:repeat(2,1fr)}
td,th{padding:8px 10px;font-size:12px}
}
@media print{
.filter-bar{display:none}
.section-body.hidden{display:block!important}
.header{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}
</style>
</head>
<body>

<div class="header">
  <h1><span class="icon">ADCS</span> AD CS Health Check Report</h1>
  <div class="header-meta">
    <div><strong>CA Server:</strong> $CAServer</div>
    <div><strong>Report Date:</strong> $reportDate</div>
    <div><strong>Script Version:</strong> v$scriptVersion</div>
  </div>
</div>

<div class="container">

  <div class="summary-grid">
    <div class="summary-card overall">
      <div class="label">Overall Health</div>
      <div class="count">$overallLabel</div>
      <div class="label" style="font-size:16px;font-weight:700;color:$overallColor;">$overallHealth</div>
    </div>
    <div class="summary-card healthy">
      <div class="label">Healthy</div>
      <div class="count">$($script:healthyCount)</div>
      <div class="label">Checks Passed</div>
    </div>
    <div class="summary-card warning">
      <div class="label">Warnings</div>
      <div class="count">$($script:warningCount)</div>
      <div class="label">Need Attention</div>
    </div>
    <div class="summary-card critical">
      <div class="label">Critical</div>
      <div class="count">$($script:criticalCount)</div>
      <div class="label">Immediate Action</div>
    </div>
    <div class="summary-card info">
      <div class="label">Informational</div>
      <div class="count">$($script:infoCount)</div>
      <div class="label">For Reference</div>
    </div>
  </div>

  <div class="filter-bar">
    <label>Filter:</label>
    <div class="search-wrapper">
      <input type="text" id="searchInput" placeholder="Search findings..." onkeyup="filterTable()">
      <button class="search-clear" id="searchClear" onclick="clearSearch()">x</button>
    </div>
    <button class="filter-btn active" onclick="filterByStatus('All', this)">All</button>
    <button class="filter-btn" onclick="filterByStatus('Critical', this)">Critical</button>
    <button class="filter-btn" onclick="filterByStatus('Warning', this)">Warning</button>
    <button class="filter-btn" onclick="filterByStatus('Healthy', this)">Healthy</button>
    <button class="filter-btn" onclick="filterByStatus('Info', this)">Info</button>
  </div>

  <div class="section">
    <div class="section-header" onclick="toggleSection(this)">
      <h2>All Health Check Findings ($($script:Findings.Count) checks)</h2>
      <span class="toggle">v</span>
    </div>
    <div class="section-body">
      <div class="table-wrapper">
        <table id="findingsTable">
          <thead>
            <tr>
              <th style="width:140px;">Category</th>
              <th style="width:220px;">Check</th>
              <th style="width:110px;">Status</th>
              <th>Details</th>
              <th style="width:260px;">Recommendation</th>
            </tr>
          </thead>
          <tbody>
            $findingsRows
          </tbody>
        </table>
      </div>
      <div class="no-results" id="noResults">No matching findings found.</div>
    </div>
  </div>

  $(if ($templateList.Count -gt 0) {
@"
  <div class="section">
    <div class="section-header" onclick="toggleSection(this)">
      <h2>Published Certificate Templates ($($templateList.Count))</h2>
      <span class="toggle">v</span>
    </div>
    <div class="section-body hidden">
      <div class="table-wrapper">
        <table>
          <thead><tr><th>Template Name</th><th>Display Name</th></tr></thead>
          <tbody>$templateTableRows</tbody>
        </table>
      </div>
    </div>
  </div>
"@
})

</div>

<div class="footer">
  <p>AD CS Health Check Report v$scriptVersion - Generated on $reportDate</p>
  <p>Script by <a href="https://core365.cloud" target="_blank">core365.cloud</a></p>
</div>

<script>
let activeStatusFilter = 'All';

function filterTable() {
  const input = document.getElementById('searchInput').value.toLowerCase();
  const clearBtn = document.getElementById('searchClear');
  clearBtn.style.display = input.length > 0 ? 'block' : 'none';

  const rows = document.querySelectorAll('.finding-row');
  let visible = 0;

  rows.forEach(row => {
    const text = row.textContent.toLowerCase();
    const status = row.getAttribute('data-status');
    const matchSearch = text.includes(input);
    const matchStatus = (activeStatusFilter === 'All' || status === activeStatusFilter);

    if (matchSearch && matchStatus) {
      row.style.display = '';
      visible++;
    } else {
      row.style.display = 'none';
    }
  });

  document.getElementById('noResults').style.display = (visible === 0 ? 'block' : 'none');
}

function clearSearch() {
  document.getElementById('searchInput').value = '';
  document.getElementById('searchClear').style.display = 'none';
  filterTable();
}

function filterByStatus(status, btn) {
  activeStatusFilter = status;
  document.querySelectorAll('.filter-btn').forEach(b => b.className = 'filter-btn');

  if (status === 'All') btn.classList.add('active');
  else if (status === 'Healthy') btn.classList.add('active-healthy');
  else if (status === 'Warning') btn.classList.add('active-warning');
  else if (status === 'Critical') btn.classList.add('active-critical');
  else if (status === 'Info') btn.classList.add('active-info');

  filterTable();
}

function toggleSection(header) {
  const body = header.nextElementSibling;
  if (body.classList.contains('hidden')) body.classList.remove('hidden');
  else body.classList.add('hidden');
}
</script>

</body>
</html>
"@

# Write UTF-8 without BOM for better compatibility
[System.IO.File]::WriteAllText($reportFile, $html, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ""
Write-Host "+--------------------------------------------------+" -ForegroundColor Green
Write-Host "|   Report generated successfully!                 |" -ForegroundColor Green
Write-Host "+--------------------------------------------------+" -ForegroundColor Green
Write-Host ""
Write-Host ("   Report : {0}" -f $reportFile) -ForegroundColor White
Write-Host ("   Checks : {0} total" -f $script:Findings.Count) -ForegroundColor White
Write-Host ("   Healthy: {0} | Warnings: {1} | Critical: {2} | Info: {3}" -f $script:healthyCount,$script:warningCount,$script:criticalCount,$script:infoCount) -ForegroundColor White
Write-Host ""

if (-not $NoOpen) {
    Start-Process $reportFile
}