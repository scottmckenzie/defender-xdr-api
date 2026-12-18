#Requires -Version 7.2
<#
.SYNOPSIS
    Read-only. Summarises which software versions the Defender Vulnerability Management export reports,
    for software you name, without keeping device data.

.DESCRIPTION
    Pages through one of the two JSON exports of the Defender API and counts rows by software name,
    software version, OS version and change status. Useful to see, for example, whether rows for Windows itself
    carry the full OS build in softwareVersion (10.0.26100.4652) or something shorter (10.0.26100).

      Default:  GET /api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime=<now - SinceDays>
                (changes only; much smaller than the full export)
      -Full:    GET /api/machines/SoftwareVulnerabilitiesByMachine
                (every current finding; slow on large tenants)

    With -CountDistinct it counts, per software, rows and distinct device + software version combinations
    instead, to show how many rows each device and version carries (one per CVE). Device ids are held in memory
    only for that count and are never printed.

    Each page is filtered as it arrives and then dropped, so memory stays flat (-CountDistinct keeps one entry per
    combination). Device names, ids and paths are never printed or saved. A progress line per page shows rows, page time and total time; -MaxPages stops early.
    The token is renewed when it is older than 45 minutes. A nextLink seen twice stops the run with an error.

    Needs an identity with the application permission Vulnerability.Read.All (WindowsDefenderATP API),
    admin-consented. Sign-in works as in Get-DefenderRecommendationState.ps1: -Identity (managed identity,
    through Az.Accounts), or an app registration with a certificate or client secret.

.EXAMPLE
    # Windows rows from the changes of the last 12 days, with the machine's managed identity:
    ./Get-DefenderSoftwareVersionSummary.ps1 -Identity

.EXAMPLE
    # The full export, at most 20 pages, for one product:
    ./Get-DefenderSoftwareVersionSummary.ps1 -Identity -Full -MaxPages 20 -SoftwareName 'edge*'

.EXAMPLE
    # Rows vs distinct device + version combinations, for every vendor and software in the full export:
    ./Get-DefenderSoftwareVersionSummary.ps1 -Identity -Full -SoftwareVendor '*' -SoftwareName '*' -CountDistinct
#>
[CmdletBinding(DefaultParameterSetName = 'Certificate')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Identity')] [switch] $Identity,
    # Only for a user-assigned identity: its client id. Leave out for a system-assigned identity.
    [Parameter(ParameterSetName = 'Identity')] [string] $IdentityClientId,

    [Parameter(Mandatory, ParameterSetName = 'Certificate')]
    [Parameter(Mandatory, ParameterSetName = 'Secret')] [guid] $TenantId,
    [Parameter(Mandatory, ParameterSetName = 'Certificate')]
    [Parameter(Mandatory, ParameterSetName = 'Secret')] [guid] $ClientId,

    [Parameter(Mandatory, ParameterSetName = 'Certificate')] [string] $CertificateThumbprint,
    [Parameter(Mandatory, ParameterSetName = 'Secret')]      [securestring] $ClientSecret,

    # Rows to count: vendor and name (wildcards, case-insensitive)
    [string] $SoftwareVendor = 'microsoft',
    [string] $SoftwareName = 'windows*',

    # Changes export window in days (ignored with -Full)
    [ValidateRange(1, 14)] [int] $SinceDays = 12,
    # Use the full export instead of the changes export
    [switch] $Full,
    # Count rows and distinct device + software version combinations per software, instead of the version table
    [switch] $CountDistinct,
    # With -CountDistinct: how many software lines to show, most rows first
    [ValidateRange(1, 100000)] [int] $Top = 40,
    [ValidateRange(1, 200000)] [int] $PageSize = 20000,
    # Stop after this many pages (0 = no limit)
    [ValidateRange(0, [int]::MaxValue)] [int] $MaxPages = 0,

    [string] $ApiBaseUrl = 'https://api.security.microsoft.com',
    [string] $AuthorityHost = 'https://login.microsoftonline.com'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-Base64Url([byte[]] $Bytes) { [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function Get-Token {
    if ($PSCmdlet.ParameterSetName -eq 'Identity') {
        Import-Module Az.Accounts -ErrorAction Stop
        $connect = @{ Identity = $true; WarningAction = 'SilentlyContinue' }
        if ($IdentityClientId) { $connect.AccountId = $IdentityClientId }
        Connect-AzAccount @connect | Out-Null
        # Az.Accounts 5+ (Az 14+) returns the token as a SecureString; older versions as plain text.
        $t = (Get-AzAccessToken -ResourceUrl 'https://api.securitycenter.microsoft.com').Token
        if ($t -is [securestring]) { return [System.Net.NetworkCredential]::new('', $t).Password }
        return [string]$t
    }
    $tokenUri = "$AuthorityHost/$TenantId/oauth2/v2.0/token"
    $body = @{
        client_id  = "$ClientId"
        scope      = 'https://api.securitycenter.microsoft.com/.default'
        grant_type = 'client_credentials'
    }
    if ($PSCmdlet.ParameterSetName -eq 'Secret') {
        $body.client_secret = [System.Net.NetworkCredential]::new('', $ClientSecret).Password
    } else {
        # Certificate: signed JWT client assertion (RFC 7523)
        $cert = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
        if (-not $cert) { $cert = Get-Item "Cert:\LocalMachine\My\$CertificateThumbprint" -ErrorAction SilentlyContinue }
        if (-not $cert) { throw "Certificate $CertificateThumbprint not found in CurrentUser\My or LocalMachine\My." }
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        if (-not $rsa) { throw 'Certificate has no accessible RSA private key.' }
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $header  = @{ alg = 'RS256'; typ = 'JWT'; x5t = (ConvertTo-Base64Url $cert.GetCertHash()) } | ConvertTo-Json -Compress
        $payload = @{ aud = $tokenUri; iss = "$ClientId"; sub = "$ClientId"; jti = [guid]::NewGuid().ToString(); nbf = $now; exp = $now + 600 } | ConvertTo-Json -Compress
        $unsigned = (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes($header))) + '.' + (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes($payload)))
        $sig = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($unsigned), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $body.client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        $body.client_assertion      = "$unsigned.$(ConvertTo-Base64Url $sig)"
    }
    (Invoke-RestMethod -Method POST -Uri $tokenUri -Body $body -ContentType 'application/x-www-form-urlencoded').access_token
}


function Get-RowValue($Row, [string] $Name) {
    $p = $Row.PSObject.Properties[$Name]
    if ($p -and $null -ne $p.Value) { [string]$p.Value } else { '' }
}

$token = Get-Token
$tokenAge = [Diagnostics.Stopwatch]::StartNew()

if ($Full) {
    $uri = "$ApiBaseUrl/api/machines/SoftwareVulnerabilitiesByMachine?pageSize=$PageSize"
    Write-Host "Full export, $SoftwareVendor / $SoftwareName" -ForegroundColor Cyan
} else {
    $since = [DateTime]::UtcNow.AddDays(-$SinceDays).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $uri = "$ApiBaseUrl/api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime=$([uri]::EscapeDataString($since))&pageSize=$PageSize"
    Write-Host "Changes since $since, $SoftwareVendor / $SoftwareName" -ForegroundColor Cyan
}

$counts = @{}
$bySoftware = @{}
$distinct = 0
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$page = 0; $total = 0; $matched = 0
$run = [Diagnostics.Stopwatch]::StartNew()
while ($uri) {
    if (-not $seen.Add($uri)) { throw "Defender returned the same nextLink twice (page $($page + 1)); stopping." }
    if ($tokenAge.Elapsed.TotalMinutes -gt 45) { $token = Get-Token; $tokenAge.Restart() }
    $pageTimer = [Diagnostics.Stopwatch]::StartNew()
    # GET only: this script never sends anything else to Defender.
    $resp = Invoke-RestMethod -Method GET -Uri $uri -Headers @{ Authorization = "Bearer $token"; Accept = 'application/json' } -TimeoutSec 900
    $page++
    $rows = @($resp.value)
    $total += $rows.Count
    foreach ($row in $rows) {
        if ((Get-RowValue $row 'softwareVendor') -notlike $SoftwareVendor -or (Get-RowValue $row 'softwareName') -notlike $SoftwareName) { continue }
        $matched++
        if ($CountDistinct) {
            $sw = '{0}|{1}' -f (Get-RowValue $row 'softwareVendor'), (Get-RowValue $row 'softwareName')
            $entry = $bySoftware[$sw]
            if (-not $entry) {
                $entry = [pscustomobject]@{ Rows = 0; Combos = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
                $bySoftware[$sw] = $entry
            }
            $entry.Rows++
            if ($entry.Combos.Add(('{0}|{1}' -f (Get-RowValue $row 'deviceId'), (Get-RowValue $row 'softwareVersion')))) { $distinct++ }
            continue
        }
        $key = '{0}|{1}|{2}|{3}' -f (Get-RowValue $row 'softwareName'), (Get-RowValue $row 'softwareVersion'),
            (Get-RowValue $row 'osVersion'), (Get-RowValue $row 'status')
        $counts[$key] = 1 + [int]$counts[$key]
    }
    $distinctText = if ($CountDistinct) { ", $distinct distinct device+version" } else { '' }
    Write-Host ("page {0}: {1} rows ({2:n1}s); {3} rows, {4} matching{5}, {6:n0}s in all" -f
        $page, $rows.Count, $pageTimer.Elapsed.TotalSeconds, $total, $matched, $distinctText, $run.Elapsed.TotalSeconds) -ForegroundColor DarkGray
    $next = $resp.PSObject.Properties['@odata.nextLink']
    $uri = if ($next) { [string]$next.Value } else { $null }
    if ($uri -and $MaxPages -gt 0 -and $page -ge $MaxPages) {
        Write-Warning "Stopped after $MaxPages page(s); the export has more. The table covers only what was read."
        $uri = $null
    }
}

if ($CountDistinct) {
    $summary = $bySoftware.GetEnumerator() | ForEach-Object {
        $p = $_.Key.Split('|')
        [pscustomobject]@{
            softwareVendor = $p[0]; softwareName = $p[1]; rows = $_.Value.Rows; deviceVersions = $_.Value.Combos.Count
            rowsEach = [math]::Round($_.Value.Rows / [math]::Max(1, $_.Value.Combos.Count), 1)
        }
    } | Sort-Object rows -Descending
    $summary | Select-Object -First $Top | Format-Table -AutoSize | Out-Host
    Write-Host ("{0} software, {1} matching rows, {2} distinct device + software version combinations ({3:n1} rows each)." -f
        @($summary).Count, $matched, $distinct, ($matched / [math]::Max(1, $distinct))) -ForegroundColor Cyan
    Write-Host @"
== How to read this ==
- deviceVersions: distinct device + software version combinations; rows / deviceVersions is about the number
  of CVEs per device and version. A store keyed by device + software + version holds deviceVersions rows.
"@
    return
}

$counts.GetEnumerator() | ForEach-Object {
    $p = $_.Key.Split('|')
    [pscustomobject]@{ softwareName = $p[0]; softwareVersion = $p[1]; osVersion = $p[2]; status = $p[3]; rows = $_.Value }
} | Sort-Object softwareName, softwareVersion, osVersion, status | Format-Table -AutoSize | Out-Host

Write-Host @"
== How to read this ==
- osVersion and status are empty when the export does not give them (the full export has no status).
- If softwareVersion for Windows changes with each monthly update (10.0.26100.4652, 10.0.26100.4946), the
  export carries the full OS build; if it stays at 10.0.26100 across patch levels, it does not.
"@
