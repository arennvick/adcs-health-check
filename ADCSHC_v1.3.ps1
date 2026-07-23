<#
.SYNOPSIS
    AD CS Health Check - Detailed HTML Report (ASCII-safe, no emoji)

.DESCRIPTION
    Performs a health check of Active Directory Certificate Services (AD CS)
    across one or more issuing CAs and generates a single interactive HTML
    report (search, status filter, per-server collapsible sections).

    v1.3 changes vs v1.2:
      - Multi-server: -CAServers accepts several issuing CAs; one combined report.
      - Remote friendly: registry reads now use the Remote Registry service
        (RPC) via OpenRemoteBaseKey instead of Invoke-Command, so it no longer
        depends on WinRM. See "Remote requirements" note below.
      - OCSP: new section - discovers OCSP URLs from the CA AIA config, tests
        endpoint reachability, checks the Online Responder service (OCSPSvc),
        and (optionally) runs a live chain verification with -DeepOCSPVerify.
      - CRL publish is now OPT-IN (-TestCRLPublish). v1.2 ran "certutil -CRL"
        which actually publishes a CRL - not a read-only action. Default run
        is now strictly read-only.

    Remote requirements (WinRM is NOT used):
      - certutil over RPC (config string)      -> TCP 135 + dynamic RPC
      - Get-Service / Get-WmiObject / events    -> RPC/DCOM
      - Remote registry (Active CA, DB paths)   -> Remote Registry service + RPC
      - CRL files                               -> SMB (TCP 445) admin share c$
    If those ports/services are blocked between the jumpbox and a CA, that CA's
    affected checks degrade gracefully to a Warning rather than failing the run.

.NOTES
    Script Name : ADCSHC_v1.3.ps1
    Version     : 1.3
    Author      : core365.cloud
    Requires    : PowerShell 3.0+ (recommended 5.1+), certutil.exe
    Best Run    : From a management/jumpbox with RPC+SMB to the issuing CAs,
                  or directly on each CA for full local visibility.
    Output      : HTML report

.EXAMPLE
    .\ADCSHC_v1.3.ps1

.EXAMPLE
    .\ADCSHC_v1.3.ps1 -CAServers "ICA01.corp.local","ICA02.corp.local" -ExportPath "C:\Reports"

.EXAMPLE
    .\ADCSHC_v1.3.ps1 -CAServers "ICA01","ICA02" -OCSPServers "OCSP01","OCSP02" -DeepOCSPVerify
#>

[CmdletBinding()]
param(
    # Primary parameter: one or more issuing CA servers.
    [Parameter(Mandatory = $false)]
    [string[]]$CAServers = @($env:COMPUTERNAME),

    # Back-compat with v1.2 single-server usage.
    [Parameter(Mandatory = $false)]
    [string]$CAServer,

    # Optional: dedicated Online Responder servers to check the OCSPSvc service on.
    # If empty, the CA servers themselves are checked (co-located responders).
    [Parameter(Mandatory = $false)]
    [string[]]$OCSPServers = @(),

    [Parameter(Mandatory = $false)]
    [string]$ExportPath = "$env:USERPROFILE\Desktop",

    [Parameter(Mandatory = $false)]
    [int]$CertExpiryWarningDays = 30,

    [Parameter(Mandatory = $false)]
    [int]$CRLExpiryWarningHours = 24,

    [Parameter(Mandatory = $false)]
    [int]$EventLogHours = 72,

    # Opt-in only: actually publish a CRL as a test (writes/publishes, not read-only).
    [Parameter(Mandatory = $false)]
    [switch]$TestCRLPublish,

    # Opt-in: run certutil -verify -urlfetch against the CA cert for a live
    # AIA/CDP/OCSP retrieval test. Slower and network-dependent.
    [Parameter(Mandatory = $false)]
    [switch]$DeepOCSPVerify,

    [Parameter(Mandatory = $false)]
    [switch]$NoOpen
)

# -------------------------------
# Globals / Initialization
# -------------------------------
$scriptVersion = "1.3"
$timestamp     = Get-Date -Format "yyyyMMdd_HHmmss"
$reportDate    = Get-Date -Format "dddd, dd MMMM yyyy HH:mm:ss"
$reportFile    = Join-Path $ExportPath ("ADCS_HealthCheck_{0}.html" -f $timestamp)

# Merge back-compat single server into the list, de-duplicate.
if ($CAServer) { $CAServers = @($CAServer) + $CAServers }
$CAServers = $CAServers | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique
if (-not $CAServers -or $CAServers.Count -eq 0) { $CAServers = @($env:COMPUTERNAME) }

Write-Host ""
Write-Host "+--------------------------------------------------+" -ForegroundColor Cyan
Write-Host ("| AD CS Health Check v{0,-4}                         |" -f $scriptVersion) -ForegroundColor Cyan
Write-Host "| by core365.cloud                                 |" -ForegroundColor Cyan
Write-Host "+--------------------------------------------------+" -ForegroundColor Cyan
Write-Host ""
Write-Host ("[*] CA Servers    : {0}" -f ($CAServers -join ", ")) -ForegroundColor Yellow
Write-Host ("[*] Report Output : {0}" -f $reportFile) -ForegroundColor Yellow
Write-Host ""

# Validate certutil availability
if (-not (Get-Command certutil.exe -ErrorAction SilentlyContinue)) {
    Write-Host "[!] certutil.exe not found. Install AD CS role or RSAT AD CS tools." -ForegroundColor Red
    return
}

# Findings + counters
$script:Findings      = @()
$script:healthyCount  = 0
$script:warningCount  = 0
$script:criticalCount = 0
$script:infoCount     = 0

# Registry base subkey (no HKLM: prefix - used with OpenRemoteBaseKey)
$regBaseSub = "SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"

# -------------------------------
# Helpers
# -------------------------------
function Add-Finding {
    param(
        [string]$Server,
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
        Server         = $Server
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
        "Healthy"  { return '<span class="badge healthy">Healthy</span>' }
        "Warning"  { return '<span class="badge warning">Warning</span>' }
        "Critical" { return '<span class="badge critical">Critical</span>' }
        "Info"     { return '<span class="badge info">Info</span>' }
        default    { return '<span class="badge info">Unknown</span>' }
    }
}

function Encode-Html {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    $t = $Text -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
    return ($t -replace "`r?`n","<br>")
}

function Test-IsLocal {
    param([string]$ComputerName)
    return ($ComputerName -ieq $env:COMPUTERNAME) -or ($ComputerName -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
}

function Get-RemoteRegValue {
    <#
      WinRM-independent registry read using the Remote Registry service (RPC).
      SubKey must NOT include the HKLM: provider prefix.
    #>
    param(
        [string]$ComputerName,
        [string]$SubKey,
        [string]$Name
    )
    try {
        if (Test-IsLocal $ComputerName) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                        [Microsoft.Win32.RegistryHive]::LocalMachine,
                        [Microsoft.Win32.RegistryView]::Default)
        } else {
            $base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey(
                        [Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
        }
        if ($null -eq $base) { return $null }
        $key = $base.OpenSubKey($SubKey)
        if ($null -eq $key) { $base.Close(); return $null }
        $val = $key.GetValue($Name)
        $key.Close(); $base.Close()
        return $val
    } catch {
        return $null
    }
}

function Try-ParseDate {
    param([string]$Text)
    try { return [datetime]::Parse($Text) } catch { return $null }
}

function Invoke-Certutil {
    param(
        [string]$Arguments,
        [string]$ConfigString
    )
    if ($ConfigString) {
        $cmd = "certutil -config `"$ConfigString`" $Arguments"
    } else {
        $cmd = "certutil $Arguments"
    }
    $out = cmd.exe /c $cmd 2>&1
    return ($out | Out-String)
}

# =====================================================================
# Per-server CA health checks (checks 1..12 + OCSP)
# =====================================================================
function Invoke-CAServerChecks {
    param([string]$Srv)

    Write-Host ""
    Write-Host ("===== {0} =====" -f $Srv) -ForegroundColor Magenta

    $isLocal = Test-IsLocal $Srv

    # ---- Discover Active CA + config string ----
    $activeCA = Get-RemoteRegValue -ComputerName $Srv -SubKey $regBaseSub -Name "Active"
    $caConfigString = $null
    if ($activeCA) {
        $caConfigString = "{0}\{1}" -f $Srv, $activeCA
        Add-Finding $Srv "CA Configuration" "Active CA (Registry)" "Info" $activeCA ""
        Add-Finding $Srv "CA Configuration" "CA Config String"     "Info" $caConfigString ""
    } else {
        Add-Finding $Srv "CA Configuration" "Active CA (Registry)" "Warning" "Could not read Active CA from registry." "Ensure the Remote Registry service is running and RPC (TCP 135 + dynamic) is reachable, or run on the CA server."
    }

    # -------------------------------
    # 1. CA Service Status
    # -------------------------------
    Write-Host "  [1/12] CA Service Status..." -ForegroundColor Cyan
    try {
        $certSvc = Get-Service -Name "CertSvc" -ComputerName $Srv -ErrorAction Stop
        if ($certSvc.Status -eq "Running") {
            Add-Finding $Srv "CA Service" "CertSvc Service Status" "Healthy" "The Certificate Services (CertSvc) service is running." "No action required."
        } elseif ($certSvc.Status -eq "Stopped") {
            Add-Finding $Srv "CA Service" "CertSvc Service Status" "Critical" "The CertSvc service is STOPPED." "Start the CertSvc service immediately: Start-Service CertSvc"
        } else {
            Add-Finding $Srv "CA Service" "CertSvc Service Status" "Warning" ("The CertSvc service status is: {0}" -f $certSvc.Status) "Investigate service state and restart if needed."
        }

        $svcWmi = Get-WmiObject -Class Win32_Service -Filter "Name='CertSvc'" -ComputerName $Srv -ErrorAction Stop
        if ($svcWmi.StartMode -eq "Auto") {
            Add-Finding $Srv "CA Service" "CertSvc Startup Type" "Healthy" "Startup type is set to Automatic." "No action required."
        } else {
            Add-Finding $Srv "CA Service" "CertSvc Startup Type" "Warning" ("Startup type is '{0}' instead of 'Auto'." -f $svcWmi.StartMode) "Set startup type to Automatic to ensure CA starts on boot."
        }
    } catch {
        Add-Finding $Srv "CA Service" "CertSvc Service Status" "Critical" ("Unable to query CertSvc service on {0}. Error: {1}" -f $Srv, $_.Exception.Message) "Verify server name/connectivity, RPC/DCOM access, and AD CS role installation."
    }

    # -------------------------------
    # 2. CA Configuration (Registry)
    # -------------------------------
    Write-Host "  [2/12] CA Configuration..." -ForegroundColor Cyan
    try {
        if ($activeCA) {
            $caRegSub       = "{0}\{1}" -f $regBaseSub, $activeCA
            $validityPeriod = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "ValidityPeriod"
            $validityUnits  = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "ValidityPeriodUnits"
            $crlPeriod      = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "CRLPeriod"
            $crlUnits       = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "CRLPeriodUnits"
            $deltaPeriod    = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "CRLDeltaPeriod"
            $deltaUnits     = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "CRLDeltaPeriodUnits"
            $caTypeNum      = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "CAType"

            $caTypeNames = @{0="Enterprise Root CA";1="Enterprise Subordinate CA";3="Standalone Root CA";4="Standalone Subordinate CA"}
            $caTypeDisplay = if ($null -ne $caTypeNum -and $caTypeNames.ContainsKey([int]$caTypeNum)) { $caTypeNames[[int]$caTypeNum] } else { "Type {0}" -f $caTypeNum }
            Add-Finding $Srv "CA Configuration" "CA Type" "Info" $caTypeDisplay ""

            if ($validityUnits -and $validityPeriod) { Add-Finding $Srv "CA Configuration" "Certificate Validity Period" "Info" ("{0} {1}" -f $validityUnits, $validityPeriod) "" }
            if ($crlUnits -and $crlPeriod)          { Add-Finding $Srv "CA Configuration" "CRL Period"        "Info" ("{0} {1}" -f $crlUnits, $crlPeriod) "" }
            if ($deltaUnits -and $deltaPeriod)      { Add-Finding $Srv "CA Configuration" "Delta CRL Period"  "Info" ("{0} {1}" -f $deltaUnits, $deltaPeriod) "" }
        }
    } catch {
        Add-Finding $Srv "CA Configuration" "CA Configuration Retrieval" "Warning" ("Could not retrieve CA configuration. Error: {0}" -f $_.Exception.Message) "Run on the CA server or ensure Remote Registry access."
    }

    # -------------------------------
    # 3. CA Certificate Health
    # -------------------------------
    Write-Host "  [3/12] CA Certificate Health..." -ForegroundColor Cyan
    try {
        $caCert = $null
        if ($isLocal -and $activeCA) {
            $caCert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
                      Where-Object { $_.Subject -like "*CN=$activeCA*" -or $_.Subject -like "*$activeCA*" } |
                      Sort-Object NotAfter -Descending | Select-Object -First 1
        }

        if ($caCert) {
            $daysRemaining = ($caCert.NotAfter - (Get-Date)).Days
            $keySize = $caCert.PublicKey.Key.KeySize
            $sigAlgo = $caCert.SignatureAlgorithm.FriendlyName

            if ($daysRemaining -le 0) {
                Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Critical" ("CA certificate has EXPIRED on {0}." -f $caCert.NotAfter.ToString('dd MMM yyyy')) "Renew the CA certificate immediately."
            } elseif ($daysRemaining -le 90) {
                Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Warning" ("CA certificate expires in {0} days ({1})." -f $daysRemaining, $caCert.NotAfter.ToString('dd MMM yyyy')) "Plan CA certificate renewal within the next 90 days."
            } else {
                Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Healthy" ("CA certificate is valid. Expires in {0} days ({1})." -f $daysRemaining, $caCert.NotAfter.ToString('dd MMM yyyy')) "No action required."
            }

            $keyStatus = if ($keySize -ge 2048) { "Healthy" } else { "Warning" }
            $keyRec    = if ($keySize -lt 2048) { "Consider upgrading to at least 2048-bit or 4096-bit key." } else { "No action required." }
            Add-Finding $Srv "CA Certificate" "Key Size" $keyStatus ("Key size: {0} bits" -f $keySize) $keyRec

            $sigStatus = if ($sigAlgo -match "sha(256|384|512)") { "Healthy" } elseif ($sigAlgo -match "sha1") { "Warning" } else { "Info" }
            $sigRec    = if ($sigAlgo -match "sha1") { "SHA1 is deprecated. Plan migration to SHA256 or stronger." } else { "No action required." }
            Add-Finding $Srv "CA Certificate" "Signature Algorithm" $sigStatus ("Signature algorithm: {0}" -f $sigAlgo) $sigRec

            Add-Finding $Srv "CA Certificate" "Thumbprint" "Info" $caCert.Thumbprint ""
            Add-Finding $Srv "CA Certificate" "Subject"    "Info" $caCert.Subject ""
            Add-Finding $Srv "CA Certificate" "Valid From" "Info" ($caCert.NotBefore.ToString('dd MMM yyyy HH:mm')) ""
        } else {
            # Remote or store miss: parse certutil output (works over RPC via config string).
            $dump = Invoke-Certutil -Arguments "-ca.cert -" -ConfigString $caConfigString
            $m = [regex]::Match($dump, 'NotAfter:\s+(.+)$', [System.Text.RegularExpressions.RegexOptions]::Multiline)
            if ($m.Success) {
                $notAfterText = $m.Groups[1].Value.Trim()
                $notAfterDate = Try-ParseDate $notAfterText
                if ($notAfterDate) {
                    $daysRemaining = ($notAfterDate - (Get-Date)).Days
                    if ($daysRemaining -le 0) {
                        Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Critical" ("CA certificate has EXPIRED on {0}." -f $notAfterText) "Renew the CA certificate immediately."
                    } elseif ($daysRemaining -le 90) {
                        Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Warning" ("CA certificate expires in {0} days ({1})." -f $daysRemaining, $notAfterText) "Plan CA certificate renewal within the next 90 days."
                    } else {
                        Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Healthy" ("CA certificate is valid. Expires in {0} days ({1})." -f $daysRemaining, $notAfterText) "No action required."
                    }
                } else {
                    Add-Finding $Srv "CA Certificate" "CA Certificate Expiry" "Warning" "Could not parse CA certificate expiry date from certutil output." "Manually verify: certutil -config `"$caConfigString`" -ca.cert"
                }
            } else {
                Add-Finding $Srv "CA Certificate" "CA Certificate Health" "Warning" "Could not retrieve CA certificate information from store or certutil." "Run certutil -ca.cert on the CA to verify."
            }
        }
    } catch {
        Add-Finding $Srv "CA Certificate" "CA Certificate Health" "Warning" ("Error retrieving CA certificate info: {0}" -f $_.Exception.Message) "Run certutil -ca.cert on the CA to verify."
    }

    # -------------------------------
    # 4. CRL Health
    # -------------------------------
    Write-Host "  [4/12] CRL Health..." -ForegroundColor Cyan
    try {
        $certEnrollPath = if ($isLocal) { "$env:SystemRoot\System32\CertSrv\CertEnroll" } else { "\\$Srv\c$\Windows\System32\CertSrv\CertEnroll" }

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
                                Add-Finding $Srv "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Critical" ("{0} has EXPIRED. Next Update was: {1}" -f $crlType, $nextDate.ToString('dd MMM yyyy HH:mm')) "Publish a new CRL immediately: certutil -CRL"
                            } elseif ($hoursRemaining -le $CRLExpiryWarningHours) {
                                Add-Finding $Srv "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Warning" ("{0} expires in {1} hours. Next Update: {2}" -f $crlType, [math]::Round($hoursRemaining,1), $nextDate.ToString('dd MMM yyyy HH:mm')) "Monitor closely. Consider publishing a new CRL."
                            } else {
                                Add-Finding $Srv "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Healthy" ("{0} is valid. Expires in {1} hours ({2})" -f $crlType, [math]::Round($hoursRemaining,1), $nextDate.ToString('dd MMM yyyy HH:mm')) "No action required."
                            }
                        } else {
                            Add-Finding $Srv "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Warning" "Could not parse CRL NextUpdate date." ("Verify manually: certutil -dump `"{0}`"" -f $crl.FullName)
                        }
                    } else {
                        Add-Finding $Srv "CRL Health" ("{0} - {1}" -f $crlType, $crl.Name) "Info" "NextUpdate field not found in CRL dump output." ("Verify manually: certutil -dump `"{0}`"" -f $crl.FullName)
                    }
                }
            } else {
                Add-Finding $Srv "CRL Health" "CRL Files" "Warning" ("No CRL files found in {0}" -f $certEnrollPath) "Verify CRL publication settings and publish: certutil -CRL"
            }
        } else {
            Add-Finding $Srv "CRL Health" "CertEnroll Folder" "Warning" ("CertEnroll folder not accessible: {0}" -f $certEnrollPath) "Run on the CA server, or ensure the c$ admin share and SMB (TCP 445) are reachable."
        }

        # CRL publish test is OPT-IN because it actually publishes a CRL (not read-only).
        if ($TestCRLPublish) {
            $crlPublish = Invoke-Certutil -Arguments "-CRL" -ConfigString $caConfigString
            if ($crlPublish -match "command completed successfully") {
                Add-Finding $Srv "CRL Health" "CRL Publish Test" "Healthy" "CRL publish command executed successfully." "No action required."
            } else {
                Add-Finding $Srv "CRL Health" "CRL Publish Test" "Warning" "CRL publish command returned unexpected output." "Review CRL publication settings in certsrv.msc."
            }
        } else {
            Add-Finding $Srv "CRL Health" "CRL Publish Test" "Info" "Skipped (read-only run). Use -TestCRLPublish to actively publish a CRL as a test." "This action publishes a new CRL; only run it when that is intended."
        }
    } catch {
        Add-Finding $Srv "CRL Health" "CRL Health Check" "Warning" ("Error checking CRL health: {0}" -f $_.Exception.Message) "Manually verify CRL status with certutil -dump."
    }

    # -------------------------------
    # 5. AIA and CDP Configuration
    # -------------------------------
    Write-Host "  [5/12] AIA and CDP Configuration..." -ForegroundColor Cyan
    $aiaRaw = $null
    try {
        $aiaRaw = Invoke-Certutil -Arguments "-getreg CA\CACertPublicationURLs" -ConfigString $caConfigString
        $aiaEntries = [regex]::Matches($aiaRaw, '(?m)^\s+\d+:(.+)$')
        if ($aiaEntries.Count -gt 0) {
            $aiaList = ($aiaEntries | ForEach-Object { $_.Groups[1].Value.Trim() }) -join "`n"
            Add-Finding $Srv "AIA and CDP" "AIA URLs" "Info" ("AIA URLs configured:`n{0}" -f $aiaList) "Verify all AIA URLs are reachable by clients."
        } else {
            Add-Finding $Srv "AIA and CDP" "AIA URLs" "Warning" "Could not parse AIA configuration." "Review CA properties - Extensions tab."
        }

        $cdpRaw = Invoke-Certutil -Arguments "-getreg CA\CRLPublicationURLs" -ConfigString $caConfigString
        $cdpEntries = [regex]::Matches($cdpRaw, '(?m)^\s+\d+:(.+)$')
        if ($cdpEntries.Count -gt 0) {
            $cdpList = ($cdpEntries | ForEach-Object { $_.Groups[1].Value.Trim() }) -join "`n"
            Add-Finding $Srv "AIA and CDP" "CDP URLs" "Info" ("CDP URLs configured:`n{0}" -f $cdpList) "Verify CRLs are published and reachable by clients."
        } else {
            Add-Finding $Srv "AIA and CDP" "CDP URLs" "Warning" "Could not parse CDP configuration." "Review CA properties - Extensions tab."
        }
    } catch {
        Add-Finding $Srv "AIA and CDP" "AIA/CDP Check" "Warning" ("Error retrieving AIA/CDP configuration: {0}" -f $_.Exception.Message) "Check CA properties - Extensions tab."
    }

    # -------------------------------
    # 5b. OCSP  (NEW in v1.3)
    # -------------------------------
    Write-Host "  [5b] OCSP Checks..." -ForegroundColor Cyan
    try {
        # Discover OCSP URLs from the CA's AIA config. In CACertPublicationURLs the
        # flag mask before each URL includes 32 (AddToCertificateOcsp) for OCSP URLs.
        $ocspUrls = @()
        if ($aiaRaw) {
            foreach ($mm in [regex]::Matches($aiaRaw, '(?m)^\s*\d+:\s*(\d+):(\S.*?)\s*$')) {
                $flags = 0
                [int]::TryParse($mm.Groups[1].Value, [ref]$flags) | Out-Null
                $url = $mm.Groups[2].Value.Trim()
                if (($flags -band 32) -and ($url -match '^https?://')) { $ocspUrls += $url }
            }
        }
        # De-dup and expand any %-tokens to just the base host/path for reachability testing.
        $ocspUrls = $ocspUrls | Select-Object -Unique

        if ($ocspUrls.Count -gt 0) {
            Add-Finding $Srv "OCSP" "OCSP URLs (AIA)" "Info" ("OCSP URL(s) configured in AIA:`n{0}" -f ($ocspUrls -join "`n")) "These are advertised to clients for revocation checking."

            foreach ($u in $ocspUrls) {
                # Strip replacement tokens so the base responder URL can be probed.
                $probe = ($u -replace '%[0-9A-Za-z]+','').TrimEnd('/')
                if ([string]::IsNullOrWhiteSpace($probe)) { $probe = $u }
                try {
                    $resp = Invoke-WebRequest -Uri $probe -Method Get -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
                    Add-Finding $Srv "OCSP" ("OCSP Endpoint Reachability - {0}" -f $probe) "Healthy" ("Responder answered (HTTP {0})." -f [int]$resp.StatusCode) "No action required."
                } catch [System.Net.WebException] {
                    $we = $_.Exception
                    if ($we.Response) {
                        $code = try { [int]$we.Response.StatusCode } catch { 0 }
                        # Any HTTP status (even 400/405) means the endpoint is listening.
                        Add-Finding $Srv "OCSP" ("OCSP Endpoint Reachability - {0}" -f $probe) "Healthy" ("Responder is listening (HTTP {0} to a plain GET, which is expected)." -f $code) "No action required."
                    } else {
                        Add-Finding $Srv "OCSP" ("OCSP Endpoint Reachability - {0}" -f $probe) "Critical" ("Responder did not answer: {0}" -f $we.Message) "Check the Online Responder service, IIS/OCSP vdir, DNS, and firewall (TCP 80/443)."
                    }
                } catch {
                    Add-Finding $Srv "OCSP" ("OCSP Endpoint Reachability - {0}" -f $probe) "Warning" ("Reachability test error: {0}" -f $_.Exception.Message) "Verify the OCSP endpoint manually in a browser."
                }
            }
        } else {
            Add-Finding $Srv "OCSP" "OCSP URLs (AIA)" "Warning" "No OCSP URL found in the CA's AIA configuration (no AIA entry carries the OCSP flag 32)." "If an Online Responder is in use, add its URL to the AIA extension with the OCSP option enabled, then reissue/renew as needed."
        }

        # Optional live chain verification (fetches AIA/CDP/OCSP over the network).
        if ($DeepOCSPVerify) {
            $tmpCer = Join-Path $env:TEMP ("adcs_cacert_{0}_{1}.cer" -f ($Srv -replace '[^\w]','_'), $timestamp)
            $null = Invoke-Certutil -Arguments ("-ca.cert `"{0}`"" -f $tmpCer) -ConfigString $caConfigString
            if (Test-Path $tmpCer) {
                $verify = Invoke-Certutil -Arguments ("-verify -urlfetch `"{0}`"" -f $tmpCer) -ConfigString $null
                $ocspLine = [regex]::Match($verify, '(?im)^.*OCSP.*$')
                if ($verify -match "(?i)verified" -and $verify -notmatch "(?i)error|failed|unable") {
                    Add-Finding $Srv "OCSP" "OCSP/Chain Live Verification" "Healthy" ("certutil -verify -urlfetch completed without errors. {0}" -f $(if ($ocspLine.Success) { $ocspLine.Value.Trim() } else { "" })) "No action required."
                } else {
                    $snip = ($verify.Substring(0, [math]::Min(400, $verify.Length)))
                    Add-Finding $Srv "OCSP" "OCSP/Chain Live Verification" "Warning" ("certutil -verify -urlfetch reported issues:`n{0}..." -f $snip) "Review the full output: certutil -verify -urlfetch <cert>."
                }
                Remove-Item $tmpCer -ErrorAction SilentlyContinue
            } else {
                Add-Finding $Srv "OCSP" "OCSP/Chain Live Verification" "Info" "Could not export the CA certificate for live verification." "Run manually on the CA: certutil -verify -urlfetch <cert>."
            }
        }
    } catch {
        Add-Finding $Srv "OCSP" "OCSP Check" "Warning" ("Error during OCSP checks: {0}" -f $_.Exception.Message) "Verify OCSP configuration and responder availability manually."
    }

    # -------------------------------
    # 6. Certificate Templates (Published)
    # -------------------------------
    Write-Host "  [6/12] Published Certificate Templates..." -ForegroundColor Cyan
    $templateList = @()
    try {
        $templatesRaw = Invoke-Certutil -Arguments "-CATemplates" -ConfigString $caConfigString
        $lines = $templatesRaw -split "`n" | Where-Object { $_.Trim() -and $_ -match ":" -and $_ -notmatch "CertUtil" -and $_ -notmatch "command completed" }
        foreach ($line in $lines) {
            if ($line -match "^(.+?):(.+)$") {
                $templateList += [PSCustomObject]@{ TemplateName = $matches[1].Trim(); DisplayName = $matches[2].Trim() }
            }
        }
        if ($templateList.Count -gt 0) {
            Add-Finding $Srv "Certificate Templates" "Published Templates Count" "Info" ("{0} certificate templates are published on this CA." -f $templateList.Count) "Review templates periodically and remove unused ones."
            if ($templateList.Count -gt 50) {
                Add-Finding $Srv "Certificate Templates" "Template Sprawl" "Warning" ("High number of published templates ({0}). Increased attack surface." -f $templateList.Count) "Audit and remove unnecessary templates."
            }
        } else {
            Add-Finding $Srv "Certificate Templates" "Published Templates" "Warning" "No templates found or unable to enumerate templates." "Verify with: certutil -CATemplates"
        }
    } catch {
        Add-Finding $Srv "Certificate Templates" "Template Enumeration" "Warning" ("Error enumerating templates: {0}" -f $_.Exception.Message) "Verify with: certutil -CATemplates"
    }

    # -------------------------------
    # 7. Expiring Certificates (count only)
    # -------------------------------
    Write-Host "  [7/12] Expiring Certificates..." -ForegroundColor Cyan
    try {
        $now    = (Get-Date).ToString((Get-Culture).DateTimeFormat.ShortDatePattern)
        $future = (Get-Date).AddDays($CertExpiryWarningDays).ToString((Get-Culture).DateTimeFormat.ShortDatePattern)
        $expRaw  = Invoke-Certutil -Arguments ("-view -restrict `"NotAfter>={0},NotAfter<={1},Disposition=20`" -out `"RequestID,CommonName,NotAfter,CertificateTemplate`"" -f $now, $future) -ConfigString $caConfigString
        $expCount = [regex]::Matches($expRaw, "Request ID:", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
        if ($expCount -gt 0) {
            Add-Finding $Srv "Expiring Certificates" ("Certificates Expiring in {0} Days" -f $CertExpiryWarningDays) "Warning" ("{0} certificate(s) expiring within {1} days." -f $expCount, $CertExpiryWarningDays) "Review and renew expiring certificates. Notify owners."
        } else {
            Add-Finding $Srv "Expiring Certificates" ("Certificates Expiring in {0} Days" -f $CertExpiryWarningDays) "Healthy" ("No certificates expiring within the next {0} days." -f $CertExpiryWarningDays) "No action required."
        }
    } catch {
        Add-Finding $Srv "Expiring Certificates" "Expiring Certificate Check" "Warning" ("Could not query CA database: {0}" -f $_.Exception.Message) "Manually check with certutil -view."
    }

    # -------------------------------
    # 8. Failed and Pending Requests (counts)
    # -------------------------------
    Write-Host "  [8/12] Failed and Pending Requests..." -ForegroundColor Cyan
    try {
        $failed30 = Invoke-Certutil -Arguments "-view -restrict `"Disposition=30`" -out `"RequestID`"" -ConfigString $caConfigString
        $failed31 = Invoke-Certutil -Arguments "-view -restrict `"Disposition=31`" -out `"RequestID`"" -ConfigString $caConfigString
        $failedCount = [regex]::Matches($failed30, "Request ID:", "IgnoreCase").Count + [regex]::Matches($failed31, "Request ID:", "IgnoreCase").Count
        if ($failedCount -gt 100) {
            Add-Finding $Srv "Request Queue" "Failed Requests" "Warning" ("{0} failed certificate requests found." -f $failedCount) "Review for patterns. Large failures may indicate misconfiguration or abuse."
        } elseif ($failedCount -gt 0) {
            Add-Finding $Srv "Request Queue" "Failed Requests" "Info" ("{0} failed certificate requests found." -f $failedCount) "Review periodically."
        } else {
            Add-Finding $Srv "Request Queue" "Failed Requests" "Healthy" "No failed certificate requests found." "No action required."
        }

        $pending = Invoke-Certutil -Arguments "-view -restrict `"Disposition=9`" -out `"RequestID`"" -ConfigString $caConfigString
        $pendingCount = [regex]::Matches($pending, "Request ID:", "IgnoreCase").Count
        if ($pendingCount -gt 0) {
            Add-Finding $Srv "Request Queue" "Pending Requests" "Warning" ("{0} pending certificate request(s) awaiting approval." -f $pendingCount) "Review and approve/deny pending requests in certsrv.msc."
        } else {
            Add-Finding $Srv "Request Queue" "Pending Requests" "Healthy" "No pending certificate requests." "No action required."
        }
    } catch {
        Add-Finding $Srv "Request Queue" "Request Queue Check" "Warning" ("Could not query request queue: {0}" -f $_.Exception.Message) "Manually check Pending/Failed Requests in certsrv.msc."
    }

    # -------------------------------
    # 9. CA Database (best effort)
    # -------------------------------
    Write-Host "  [9/12] CA Database..." -ForegroundColor Cyan
    try {
        if ($activeCA) {
            $caRegSub = "{0}\{1}" -f $regBaseSub, $activeCA
            $dbPath  = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "DBDirectory"
            $logPath = Get-RemoteRegValue -ComputerName $Srv -SubKey $caRegSub -Name "DBLogDirectory"
            if ($dbPath)  { Add-Finding $Srv "CA Database" "Database Path" "Info" $dbPath "" }
            if ($logPath) { Add-Finding $Srv "CA Database" "Log Path"      "Info" $logPath "" }

            if ($isLocal -and $dbPath -and (Test-Path $dbPath)) {
                $dbFiles = Get-ChildItem -Path $dbPath -Recurse -ErrorAction SilentlyContinue
                $dbSizeMB = [math]::Round((($dbFiles | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
                $dbStatus = if ($dbSizeMB -gt 5000) { "Warning" } else { "Info" }
                $dbRec    = if ($dbSizeMB -gt 5000) { "Consider DB maintenance/cleanup policy." } else { "No action required." }
                Add-Finding $Srv "CA Database" "Database Size" $dbStatus ("Database size: {0} MB" -f $dbSizeMB) $dbRec
            } else {
                Add-Finding $Srv "CA Database" "Database Size" "Info" "Database size check skipped (run on the CA server for size details)." "Run the script locally on the CA server."
            }
        }
    } catch {
        Add-Finding $Srv "CA Database" "CA Database Check" "Warning" ("Error checking CA database: {0}" -f $_.Exception.Message) "Manually verify database location and disk usage."
    }

    # -------------------------------
    # 10. Server Health
    # -------------------------------
    Write-Host "  [10/12] Server Health..." -ForegroundColor Cyan
    try {
        $os = Get-WmiObject -Class Win32_OperatingSystem -ComputerName $Srv -ErrorAction Stop
        $uptime = (Get-Date) - $os.ConvertToDateTime($os.LastBootUpTime)
        $uptimeStr = "{0}d {1}h {2}m" -f $uptime.Days, $uptime.Hours, $uptime.Minutes

        Add-Finding $Srv "Server Health" "Operating System" "Info" ("{0} - Build {1}" -f $os.Caption, $os.BuildNumber) ""

        $uptStatus = if ($uptime.Days -gt 90) { "Warning" } else { "Healthy" }
        $uptRec    = if ($uptime.Days -gt 90) { "Plan a maintenance reboot (uptime > 90 days)." } else { "No action required." }
        Add-Finding $Srv "Server Health" "Server Uptime" $uptStatus ("Uptime: {0}" -f $uptimeStr) $uptRec

        $totalMemGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
        $freeMemGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
        $memUsedPct = [math]::Round((1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100, 1)
        $memStatus  = if ($memUsedPct -gt 90) { "Critical" } elseif ($memUsedPct -gt 80) { "Warning" } else { "Healthy" }
        $memRec     = if ($memUsedPct -gt 80) { "Investigate high memory usage." } else { "No action required." }
        Add-Finding $Srv "Server Health" "Memory Usage" $memStatus ("Memory: {0}% used ({1} GB free of {2} GB)" -f $memUsedPct, $freeMemGB, $totalMemGB) $memRec

        $cpuLoad = (Get-WmiObject -Class Win32_Processor -ComputerName $Srv -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average).Average
        if ($null -ne $cpuLoad) {
            $cpuStatus = if ($cpuLoad -gt 90) { "Critical" } elseif ($cpuLoad -gt 70) { "Warning" } else { "Healthy" }
            $cpuRec    = if ($cpuLoad -gt 70) { "Investigate high CPU usage." } else { "No action required." }
            Add-Finding $Srv "Server Health" "CPU Usage" $cpuStatus ("Current CPU load: {0}%" -f $cpuLoad) $cpuRec
        }

        $pingOut = Invoke-Certutil -Arguments "-ping" -ConfigString $caConfigString
        if ($pingOut -match "interface is alive") {
            Add-Finding $Srv "Server Health" "CA RPC Connectivity (ICertRequest)" "Healthy" "CA RPC interface is alive and responding." "No action required."
        } else {
            Add-Finding $Srv "Server Health" "CA RPC Connectivity (ICertRequest)" "Warning" "CA ping did not confirm the ICertRequest interface." ("Try: certutil -config `"{0}`" -ping" -f $caConfigString)
        }
    } catch {
        Add-Finding $Srv "Server Health" "Server Health Check" "Warning" ("Error checking server health: {0}" -f $_.Exception.Message) "Verify RPC/DCOM connectivity and WMI permissions."
    }

    # -------------------------------
    # 11. Security Checks
    # -------------------------------
    Write-Host "  [11/12] Security Checks..." -ForegroundColor Cyan
    try {
        $auditRaw = Invoke-Certutil -Arguments "-getreg CA\AuditFilter" -ConfigString $caConfigString
        $auditMatch = [regex]::Match($auditRaw, 'AuditFilter\s+REG_DWORD\s+=\s+(\S+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($auditMatch.Success) {
            $auditValue = $auditMatch.Groups[1].Value.Trim()
            if ($auditValue -eq "0" -or $auditValue -eq "0x0") {
                Add-Finding $Srv "Security" "CA Audit Settings" "Critical" "CA auditing is DISABLED (AuditFilter = 0)." "Enable auditing: certutil -setreg CA\AuditFilter 127 then restart CertSvc."
            } elseif ($auditValue -match "0x7f|127") {
                Add-Finding $Srv "Security" "CA Audit Settings" "Healthy" ("Full CA auditing is enabled (AuditFilter = {0})." -f $auditValue) "No action required."
            } else {
                Add-Finding $Srv "Security" "CA Audit Settings" "Warning" ("Partial auditing enabled (AuditFilter = {0})." -f $auditValue) "Consider full auditing: certutil -setreg CA\AuditFilter 127"
            }
        } else {
            Add-Finding $Srv "Security" "CA Audit Settings" "Info" "Could not parse AuditFilter value from certutil output." "Verify manually: certutil -getreg CA\AuditFilter"
        }

        $editFlagsRaw = Invoke-Certutil -Arguments "-getreg policy\EditFlags" -ConfigString $caConfigString
        if ($editFlagsRaw -match "EDITF_ATTRIBUTESUBJECTALTNAME2") {
            Add-Finding $Srv "Security" "SAN Request Attribute (ESC6)" "Critical" "EDITF_ATTRIBUTESUBJECTALTNAME2 is ENABLED. This is a known escalation risk (ESC6)." "Disable: certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 then restart CertSvc."
        } else {
            Add-Finding $Srv "Security" "SAN Request Attribute (ESC6)" "Healthy" "EDITF_ATTRIBUTESUBJECTALTNAME2 is not enabled." "No action required."
        }

        $ifRaw = Invoke-Certutil -Arguments "-getreg CA\InterfaceFlags" -ConfigString $caConfigString
        if ($ifRaw -match "IF_ENFORCEENCRYPTICERTREQUEST") {
            Add-Finding $Srv "Security" "Encrypted RPC Enforcement" "Healthy" "IF_ENFORCEENCRYPTICERTREQUEST is enabled." "No action required."
        } else {
            Add-Finding $Srv "Security" "Encrypted RPC Enforcement" "Info" "IF_ENFORCEENCRYPTICERTREQUEST not detected." "Consider enabling encrypted requests per your hardening baseline."
        }

        $roleRaw = Invoke-Certutil -Arguments "-getreg CA\RoleSeparationEnabled" -ConfigString $caConfigString
        if ($roleRaw -match "\b1\b") {
            Add-Finding $Srv "Security" "Role Separation" "Healthy" "Role separation is enabled." "No action required."
        } else {
            Add-Finding $Srv "Security" "Role Separation" "Info" "Role separation is not enabled (or not detected)." "Consider enabling role separation in hardened environments."
        }
    } catch {
        Add-Finding $Srv "Security" "Security Check" "Warning" ("Error performing security checks: {0}" -f $_.Exception.Message) "Run certutil -getreg checks manually."
    }

    # -------------------------------
    # 12. Event Log Analysis
    # -------------------------------
    Write-Host "  [12/12] Event Logs..." -ForegroundColor Cyan
    try {
        $startTime = (Get-Date).AddHours(-$EventLogHours)
        $csEvents = Get-WinEvent -ComputerName $Srv -FilterHashtable @{
            LogName      = "Application"
            ProviderName = "Microsoft-Windows-CertificationAuthority"
            Level        = @(1,2,3)
            StartTime    = $startTime
        } -MaxEvents 50 -ErrorAction SilentlyContinue

        $errCount = 0; $warnCount = 0
        if ($csEvents) {
            $errCount  = ($csEvents | Where-Object { $_.Level -le 2 }).Count
            $warnCount = ($csEvents | Where-Object { $_.Level -eq 3 }).Count
        }

        if ($errCount -gt 0) {
            $top = ($csEvents | Where-Object { $_.Level -le 2 } | Select-Object -First 5 | ForEach-Object {
                $msg = $_.Message
                if ($msg) { $msg = $msg.Substring(0, [math]::Min(160, $msg.Length)) + "..." } else { $msg = "(no message)" }
                ("Event {0}: {1}" -f $_.Id, $msg)
            }) -join "`n`n"
            Add-Finding $Srv "Event Logs" ("CA Error Events (Last {0} hrs)" -f $EventLogHours) "Critical" ("{0} error/critical event(s) found.`n`n{1}" -f $errCount, $top) "Investigate in Event Viewer - Application log."
        } else {
            Add-Finding $Srv "Event Logs" ("CA Error Events (Last {0} hrs)" -f $EventLogHours) "Healthy" ("No error/critical CA events in the last {0} hours." -f $EventLogHours) "No action required."
        }

        if ($warnCount -gt 0) {
            Add-Finding $Srv "Event Logs" ("CA Warning Events (Last {0} hrs)" -f $EventLogHours) "Warning" ("{0} warning event(s) found." -f $warnCount) "Review warning events and confirm impact."
        } else {
            Add-Finding $Srv "Event Logs" ("CA Warning Events (Last {0} hrs)" -f $EventLogHours) "Healthy" "No CA warning events found in the selected time window." "No action required."
        }
    } catch {
        Add-Finding $Srv "Event Logs" "Event Log Analysis" "Warning" ("Error querying event logs: {0}" -f $_.Exception.Message) "Ensure permissions to read event logs on the CA server."
    }
}

# =====================================================================
# Online Responder service check (across dedicated OCSP servers)
# =====================================================================
function Invoke-OCSPServiceChecks {
    param([string[]]$Servers)
    foreach ($os in $Servers) {
        Write-Host ("  [OCSP] Online Responder service on {0}..." -f $os) -ForegroundColor Cyan
        try {
            $svc = Get-Service -Name "OCSPSvc" -ComputerName $os -ErrorAction Stop
            if ($svc.Status -eq "Running") {
                Add-Finding $os "OCSP" "Online Responder Service (OCSPSvc)" "Healthy" "The Online Responder service (OCSPSvc) is running." "No action required."
            } elseif ($svc.Status -eq "Stopped") {
                Add-Finding $os "OCSP" "Online Responder Service (OCSPSvc)" "Critical" "The Online Responder service (OCSPSvc) is STOPPED." "Start it: Start-Service OCSPSvc"
            } else {
                Add-Finding $os "OCSP" "Online Responder Service (OCSPSvc)" "Warning" ("OCSPSvc status is: {0}" -f $svc.Status) "Investigate the responder service state."
            }
        } catch {
            Add-Finding $os "OCSP" "Online Responder Service (OCSPSvc)" "Info" "OCSPSvc not found on this host (Online Responder role likely not installed here)." "If this host should be a responder, install the Online Responder role; otherwise ignore."
        }
    }
}

# =====================================================================
# Run all checks
# =====================================================================
foreach ($srv in $CAServers) {
    Invoke-CAServerChecks -Srv $srv
}

# OCSP service: use dedicated responders if provided, else the CA servers themselves.
$ocspTargets = if ($OCSPServers.Count -gt 0) { $OCSPServers } else { $CAServers }
$ocspTargets = $ocspTargets | Where-Object { $_ } | Select-Object -Unique
Invoke-OCSPServiceChecks -Servers $ocspTargets

# -------------------------------
# Build HTML Report (ASCII-safe)
# -------------------------------
Write-Host ""
Write-Host "[*] Generating HTML Report..." -ForegroundColor Green

$overallHealth = if ($script:criticalCount -gt 0) { "Critical" } elseif ($script:warningCount -gt 0) { "Warning" } else { "Healthy" }
$overallColor  = if ($overallHealth -eq "Critical") { "#e74c3c" } elseif ($overallHealth -eq "Warning") { "#f39c12" } else { "#27ae60" }
$overallLabel  = if ($overallHealth -eq "Critical") { "CRIT" } elseif ($overallHealth -eq "Warning") { "WARN" } else { "OK" }

$serversInReport = $script:Findings | Select-Object -ExpandProperty Server -Unique

# Server filter dropdown options
$serverOptions = ""
foreach ($s in $serversInReport) { $serverOptions += ("<option value=""{0}"">{0}</option>" -f (Encode-Html $s)) }

# Per-server collapsible sections
$serverSections = ""
foreach ($s in $serversInReport) {
    $sf = $script:Findings | Where-Object { $_.Server -eq $s }
    $sH = ($sf | Where-Object { $_.Status -eq "Healthy" }).Count
    $sW = ($sf | Where-Object { $_.Status -eq "Warning" }).Count
    $sC = ($sf | Where-Object { $_.Status -eq "Critical" }).Count
    $sI = ($sf | Where-Object { $_.Status -eq "Info" }).Count

    $rows = ""
    foreach ($f in $sf) {
        $badge = Get-StatusBadgeHtml $f.Status
        $det   = if ($f.Details) { Encode-Html $f.Details } else { "-" }
        $rec   = if ($f.Recommendation) { Encode-Html $f.Recommendation } else { "-" }
        $rows += ("<tr class=""finding-row"" data-status=""{0}"" data-server=""{1}"">" -f $f.Status.ToLower(), (Encode-Html $s))
        $rows += ("<td>{0}</td><td>{1}</td><td>{2}</td><td class=""det"">{3}</td><td class=""rec"">{4}</td>" -f (Encode-Html $f.Category), (Encode-Html $f.Check), $badge, $det, $rec)
        $rows += "</tr>"
    }

    $serverSections += @"
<div class="server-section" data-server="$(Encode-Html $s)">
  <div class="section-header">
    <span><span class="caret">-</span> Server: $(Encode-Html $s)</span>
    <span class="mini">
      <span class="pill healthy">$sH OK</span>
      <span class="pill warning">$sW Warn</span>
      <span class="pill critical">$sC Crit</span>
      <span class="pill info">$sI Info</span>
    </span>
  </div>
  <div class="section-body">
    <table>
      <thead>
        <tr><th>Category</th><th>Check</th><th>Status</th><th>Details</th><th>Recommendation</th></tr>
      </thead>
      <tbody>
        $rows
      </tbody>
    </table>
  </div>
</div>
"@
}

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AD CS Health Check Report</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: Segoe UI, Tahoma, Arial, sans-serif; margin: 0; background: #f4f6f8; color: #2c3e50; }
  .wrap { max-width: 1200px; margin: 0 auto; padding: 24px; }
  .header { background: #2c3e50; color: #fff; border-radius: 10px; padding: 22px 26px; }
  .header h1 { margin: 0 0 6px 0; font-size: 22px; }
  .header .meta { font-size: 13px; opacity: 0.9; line-height: 1.6; }
  .overall { display: inline-block; margin-top: 14px; padding: 8px 16px; border-radius: 8px; font-weight: 700; color: #fff; background: $overallColor; }
  .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 20px 0; }
  .card { background: #fff; border-radius: 10px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); border-top: 4px solid #bdc3c7; }
  .card.h { border-top-color: #27ae60; } .card.w { border-top-color: #f39c12; }
  .card.c { border-top-color: #e74c3c; } .card.i { border-top-color: #3498db; }
  .card .n { font-size: 30px; font-weight: 700; } .card .t { font-size: 12px; color: #7f8c8d; text-transform: uppercase; letter-spacing: .04em; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin: 18px 0; }
  .controls input, .controls select { padding: 9px 12px; border: 1px solid #d0d7de; border-radius: 8px; font-size: 14px; }
  .controls input { flex: 1; min-width: 220px; }
  .filter-btn { padding: 8px 14px; border: 1px solid #d0d7de; background: #fff; border-radius: 8px; cursor: pointer; font-size: 13px; }
  .filter-btn.active { background: #2c3e50; color: #fff; border-color: #2c3e50; }
  .server-section { background: #fff; border-radius: 10px; margin-bottom: 16px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
  .section-header { display: flex; justify-content: space-between; align-items: center; padding: 14px 18px; background: #ecf0f1; cursor: pointer; font-weight: 600; }
  .section-header .caret { display: inline-block; width: 14px; font-weight: 700; }
  .section-body { padding: 0 6px 6px 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #eef1f3; vertical-align: top; }
  th { color: #7f8c8d; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
  td.det, td.rec { max-width: 380px; word-break: break-word; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 12px; font-size: 12px; font-weight: 700; color: #fff; }
  .badge.healthy { background: #27ae60; } .badge.warning { background: #f39c12; }
  .badge.critical { background: #e74c3c; } .badge.info { background: #3498db; }
  .mini { font-size: 12px; font-weight: 500; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 10px; margin-left: 5px; color: #fff; }
  .pill.healthy { background: #27ae60; } .pill.warning { background: #f39c12; }
  .pill.critical { background: #e74c3c; } .pill.info { background: #3498db; }
  .footer { text-align: center; color: #95a5a6; font-size: 12px; padding: 20px 0; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <h1>AD CS Health Check Report</h1>
    <div class="meta">
      CA Servers: $(Encode-Html ($CAServers -join ", "))<br>
      Report Date: $reportDate<br>
      Script Version: v$scriptVersion
    </div>
    <div class="overall">Overall: $overallLabel ($overallHealth)</div>
  </div>

  <div class="cards">
    <div class="card h"><div class="n">$($script:healthyCount)</div><div class="t">Healthy</div></div>
    <div class="card w"><div class="n">$($script:warningCount)</div><div class="t">Warnings</div></div>
    <div class="card c"><div class="n">$($script:criticalCount)</div><div class="t">Critical</div></div>
    <div class="card i"><div class="n">$($script:infoCount)</div><div class="t">Informational</div></div>
  </div>

  <div class="controls">
    <input id="searchBox" type="text" placeholder="Search findings...">
    <button class="filter-btn active" data-filter="all">All</button>
    <button class="filter-btn" data-filter="critical">Critical</button>
    <button class="filter-btn" data-filter="warning">Warning</button>
    <button class="filter-btn" data-filter="healthy">Healthy</button>
    <button class="filter-btn" data-filter="info">Info</button>
    <select id="serverFilter">
      <option value="all">All servers</option>
      $serverOptions
    </select>
  </div>

  $serverSections

  <div class="footer">
    AD CS Health Check Report v$scriptVersion - Generated on $reportDate<br>
    Script by core365.cloud
  </div>
</div>

<script>
(function(){
  var search = document.getElementById('searchBox');
  var statusBtns = Array.prototype.slice.call(document.querySelectorAll('.filter-btn'));
  var serverSel = document.getElementById('serverFilter');
  var rows = Array.prototype.slice.call(document.querySelectorAll('tr.finding-row'));
  var sections = Array.prototype.slice.call(document.querySelectorAll('.server-section'));
  var activeStatus = 'all';

  function apply(){
    var q = (search ? search.value.toLowerCase() : '');
    var srv = (serverSel ? serverSel.value : 'all');
    rows.forEach(function(r){
      var okStatus = (activeStatus === 'all') || (r.getAttribute('data-status') === activeStatus);
      var okServer = (srv === 'all') || (r.getAttribute('data-server') === srv);
      var okText = (q === '') || (r.textContent.toLowerCase().indexOf(q) !== -1);
      r.style.display = (okStatus && okServer && okText) ? '' : 'none';
    });
    sections.forEach(function(s){
      var srvName = s.getAttribute('data-server');
      var serverOk = (srv === 'all') || (srvName === srv);
      var visible = s.querySelectorAll('tr.finding-row:not([style*="none"])').length;
      s.style.display = (serverOk && visible > 0) ? '' : 'none';
    });
  }

  if (search) search.addEventListener('input', apply);
  statusBtns.forEach(function(b){
    b.addEventListener('click', function(){
      statusBtns.forEach(function(x){ x.classList.remove('active'); });
      b.classList.add('active');
      activeStatus = b.getAttribute('data-filter');
      apply();
    });
  });
  if (serverSel) serverSel.addEventListener('change', apply);

  var heads = Array.prototype.slice.call(document.querySelectorAll('.section-header'));
  heads.forEach(function(h){
    h.addEventListener('click', function(){
      var body = h.nextElementSibling;
      if (!body) return;
      var collapsed = body.style.display === 'none';
      body.style.display = collapsed ? '' : 'none';
      var car = h.querySelector('.caret');
      if (car) car.textContent = collapsed ? '-' : '+';
    });
  });
})();
</script>
</body>
</html>
"@

# Write UTF-8 without BOM for better compatibility
[System.IO.File]::WriteAllText($reportFile, $html, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ""
Write-Host "+--------------------------------------------------+" -ForegroundColor Green
Write-Host "| Report generated successfully!                   |" -ForegroundColor Green
Write-Host "+--------------------------------------------------+" -ForegroundColor Green
Write-Host ""
Write-Host ("  Report  : {0}" -f $reportFile) -ForegroundColor White
Write-Host ("  Servers : {0}" -f ($CAServers -join ", ")) -ForegroundColor White
Write-Host ("  Checks  : {0} total" -f $script:Findings.Count) -ForegroundColor White
Write-Host ("  Healthy: {0} | Warnings: {1} | Critical: {2} | Info: {3}" -f $script:healthyCount,$script:warningCount,$script:criticalCount,$script:infoCount) -ForegroundColor White
Write-Host ""

if (-not $NoOpen) { Start-Process $reportFile }
