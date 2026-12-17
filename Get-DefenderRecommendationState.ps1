#Requires -Version 7.2
<#
.SYNOPSIS
    Read-only probe. Shows whether the Microsoft Defender Vulnerability Management recommendations API
    exposes exception state.

.DESCRIPTION
    Answers one question: can a tool learn from the API that a recommendation has an exception, and for
    which device groups?

    It makes only GET requests to the Defender API (plus the sign-in token request):
      1. GET /api/recommendations                      -> counts of every distinct 'status' value
      2. GET /api/recommendations?$filter=id eq '{id}'  -> all fields of the recommendation you name,
                                                          state/exception-looking fields highlighted.
                                                          GET /api/recommendations/{id} is also called, only
                                                          to compare: it has been seen to return a different
                                                          recommendation for some ids
      3. GET /api/recommendations/{id}/machineReferences -> exposed devices per device group, to compare
                                                          with the exception's scope in the portal; warns when
                                                          the count differs from exposedMachinesCount

    The raw responses are saved to -OutputDirectory for inspection. Nothing is written to Defender.

    Needs an identity with the application permission SecurityRecommendation.Read.All (WindowsDefenderATP
    API), admin-consented. Prefer -Identity: the managed identity of the machine it runs on (an Azure VM or an
    Arc-enabled server), through Az.Accounts. Otherwise an Entra app registration with a certificate, or a
    client secret.

.EXAMPLE
    # Managed identity of this machine (needs the Az.Accounts module):
    ./Get-DefenderRecommendationState.ps1 -Identity -RecommendationId 'va-_-microsoft-_-windows_11'

.EXAMPLE
    # Find the ID first: in the portal open the recommendation; or search by name:
    ./Get-DefenderRecommendationState.ps1 -TenantId <tenant-guid> -ClientId <app-guid> `
        -CertificateThumbprint <thumbprint> -Search 'openssl'

.EXAMPLE
    ./Get-DefenderRecommendationState.ps1 -TenantId <tenant-guid> -ClientId <app-guid> `
        -ClientSecret (Read-Host -AsSecureString 'Client secret') -RecommendationId 'va-_-openssl-_-openssl'
#>
[CmdletBinding(DefaultParameterSetName = 'Certificate')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Identity')] [switch] $Identity,
    # Only for a user-assigned identity: its client id. Leave out for the system-assigned (Arc) identity.
    [Parameter(ParameterSetName = 'Identity')] [string] $IdentityClientId,

    [Parameter(Mandatory, ParameterSetName = 'Certificate')]
    [Parameter(Mandatory, ParameterSetName = 'Secret')] [guid] $TenantId,
    [Parameter(Mandatory, ParameterSetName = 'Certificate')]
    [Parameter(Mandatory, ParameterSetName = 'Secret')] [guid] $ClientId,

    [Parameter(Mandatory, ParameterSetName = 'Certificate')] [string] $CertificateThumbprint,
    [Parameter(Mandatory, ParameterSetName = 'Secret')]      [securestring] $ClientSecret,

    # The recommendation you know has an exception, e.g. va-_-openssl-_-openssl
    [string] $RecommendationId,
    # Or: list recommendations whose name contains this text, with their status
    [string] $Search,

    [string] $OutputDirectory = (Join-Path $PWD "defender-probe-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"),
    [string] $ApiBaseUrl = 'https://api.security.microsoft.com',
    [string] $AuthorityHost = 'https://login.microsoftonline.com'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RecommendationId -and -not $Search) { throw 'Give -RecommendationId or -Search.' }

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

$token = Get-Token
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function Get-Defender([string] $Path, [string] $SaveAs) {
    # GET only: this probe never sends anything else to Defender.
    $resp = Invoke-RestMethod -Method GET -Uri "$ApiBaseUrl$Path" -Headers @{ Authorization = "Bearer $token"; Accept = 'application/json' }
    if ($SaveAs) { ConvertTo-Json -InputObject $resp -Depth 20 | Set-Content (Join-Path $OutputDirectory $SaveAs) -Encoding utf8 }
    $resp
}

function Get-DefenderAll([string] $Path, [string] $SaveAs) {
    # Page with $top/$skip (max 10,000 per call)
    $all = [System.Collections.Generic.List[object]]::new()
    $skip = 0
    do {
        $sep = if ($Path.Contains('?')) { '&' } else { '?' }
        $page = @((Get-Defender "$Path$sep`$top=10000&`$skip=$skip").value)
        $all.AddRange($page)
        $skip += $page.Count
    } while ($page.Count -eq 10000)
    if ($SaveAs) { ConvertTo-Json -InputObject $all.ToArray() -Depth 20 | Set-Content (Join-Path $OutputDirectory $SaveAs) -Encoding utf8 }
    $all
}

# 1. What status values exist at all?
Write-Host "`n== 1. Distinct recommendation 'status' values across the tenant ==" -ForegroundColor Cyan
$recs = Get-DefenderAll '/api/recommendations' 'recommendations-all.json'
$recs | Group-Object status | Sort-Object Count -Descending |
    Format-Table @{ n = 'status'; e = { $_.Name } }, Count -AutoSize | Out-Host

if ($Search) {
    Write-Host "== Recommendations matching '$Search' ==" -ForegroundColor Cyan
    $recs | Where-Object { $_.recommendationName -like "*$Search*" -or $_.id -like "*$Search*" } |
        Select-Object id, recommendationName, status, exposedMachinesCount, totalMachineCount |
        Format-Table -AutoSize | Out-Host
    if (-not $RecommendationId) { Write-Host "Rerun with -RecommendationId <id> for the one you know has an exception."; return }
}

# 2. Every field of the named recommendation
# GET /api/recommendations/{id} has been seen to return a different recommendation for some ids (asked for
# va-_-microsoft-_-windows_11, got sca-_-scid-2510), while an OData id filter returned the right one. So the
# record comes from the filter, falls back to the section 1 list, and the by-id answer is only fetched to compare
# and saved as evidence.
Write-Host "== 2. All fields of $RecommendationId ==" -ForegroundColor Cyan
$idFilter = [uri]::EscapeDataString("id eq '$($RecommendationId.Replace("'", "''"))'")
$rec = $null
$source = $null
try {
    $filterResp = Get-Defender "/api/recommendations?`$filter=$idFilter" 'recommendation.json'
    $valueProp = $filterResp.PSObject.Properties['value']
    $hits = if ($valueProp) { @(@($valueProp.Value) | Where-Object { $p = $_.PSObject.Properties['id']; $p -and $p.Value -ceq $RecommendationId }) } else { @() }
    if ($hits.Count -eq 1) { $rec = $hits[0]; $source = 'OData id filter' }
}
catch { Write-Warning "The OData id filter call failed: $($_.Exception.Message)" }
if (-not $rec) {
    $fromList = @($recs | Where-Object { $_.id -ceq $RecommendationId })
    if ($fromList.Count -eq 1) { $rec = $fromList[0]; $source = 'section 1 list' }
}
try {
    $byId = Get-Defender "/api/recommendations/$([uri]::EscapeDataString($RecommendationId))" 'recommendation-by-id.json'
    $byIdProp = $byId.PSObject.Properties['id']
    $byIdId = if ($byIdProp) { [string]$byIdProp.Value } else { '(no id field)' }
    if ($byIdId -cne $RecommendationId) {
        Write-Warning "GET /api/recommendations/{id} returned '$byIdId', not '$RecommendationId' (saved as recommendation-by-id.json). Its answer is not used."
    }
}
catch { Write-Warning "GET /api/recommendations/{id} failed: $($_.Exception.Message)" }
if (-not $rec) { throw "Recommendation '$RecommendationId' was not found by the OData id filter or in the list." }
Write-Host "  source: $source" -ForegroundColor DarkGray
$rec.PSObject.Properties | Where-Object Name -notlike '@odata*' | ForEach-Object {
    $highlight = $_.Name -match 'status|state|exception|exclu|exposed|count'
    $value = if ($_.Value -is [array]) { $_.Value -join ', ' } else { "$($_.Value)" }
    Write-Host ("  {0,-32} {1}" -f $_.Name, $value) -ForegroundColor $(if ($highlight) { 'Yellow' } else { 'Gray' })
}

# 3. Exposed devices by device group: compare with the exception's device groups in the portal
Write-Host "`n== 3. Exposed devices by device group (machineReferences) ==" -ForegroundColor Cyan
$machines = Get-DefenderAll "/api/recommendations/$([uri]::EscapeDataString($RecommendationId))/machineReferences" 'machineReferences.json'
# machineReferences is fetched by id in the path like the by-id call above, and its rows do not name the
# recommendation. Compare its size with the recommendation's own exposed count to catch a wrong answer.
$exposedProp = $rec.PSObject.Properties['exposedMachinesCount']
if ($exposedProp -and $null -ne $exposedProp.Value -and [int]$exposedProp.Value -ne @($machines).Count) {
    Write-Warning "machineReferences listed $(@($machines).Count) device(s) but the recommendation reports exposedMachinesCount $($exposedProp.Value). This can mean the list belongs to another recommendation (the by-id path is unreliable for some ids), or only that the counts disagree (devices without a group, data lag): treat section 3 with caution."
}
else { Write-Host "  machineReferences listed $(@($machines).Count) device(s); exposedMachinesCount: $(if ($exposedProp) { $exposedProp.Value } else { '(not reported)' })" -ForegroundColor DarkGray }
$machines | Group-Object rbacGroupName | Sort-Object Name |
    Format-Table @{ n = 'device group'; e = { $_.Name } }, @{ n = 'devices listed'; e = { $_.Count } } -AutoSize | Out-Host

Write-Host @"
== How to read this ==
- If section 1 shows status values such as an exception state, the API reports exceptions at recommendation level.
- Section 2: compare 'status' and the counts with what the portal shows for this recommendation.
- Section 3: if device groups covered by the exception still appear here, machineReferences does NOT
  reflect exception scope, so the job cannot tell which device groups are excepted from this API.
Raw responses saved in: $OutputDirectory
"@
