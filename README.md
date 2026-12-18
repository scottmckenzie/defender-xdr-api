# defender-xdr-api

Read-only PowerShell scripts for the Microsoft Defender XDR API. They send only GET requests to Defender.

## Get-DefenderRecommendationState.ps1

A probe for the Defender Vulnerability Management recommendations API. It shows whether the API tells you that a
recommendation has an exception, and for which device groups.

It sends only GET requests to the Defender API, plus the sign-in token request. Nothing is written to Defender.

### What it does

1. `GET /api/recommendations`: counts every distinct `status` value across the tenant. With `-Search`, it also
   lists the recommendations whose name or id contains the text.
2. Gets every field of the recommendation you name, highlighting fields that look like state or exceptions. The
   record comes from `GET /api/recommendations?$filter=id eq '<id>'`.
   `GET /api/recommendations/<id>` is also called, but only to compare: it has been seen to return a different
   recommendation for some ids. When it does, the probe prints a warning and saves that answer as
   `recommendation-by-id.json`.
3. `GET /api/recommendations/<id>/machineReferences`: exposed devices per device group. Compare them with the
   exception's scope in the portal. The probe warns when the device count differs from the recommendation's
   `exposedMachinesCount`, because the list may then belong to another recommendation.

Raw responses are saved in `-OutputDirectory`, by default `./defender-probe-<UTC timestamp>/`. They contain your
tenant's device and vulnerability data. Keep them out of version control; `.gitignore` already excludes the
default folder name.

### Requirements

- PowerShell 7.2 or later.
- An identity with the application permission `SecurityRecommendation.Read.All` on the WindowsDefenderATP API,
  admin-consented.
- For `-Identity`: the `Az.Accounts` module, on an Azure VM or an Azure Arc-enabled server.

### Usage

Managed identity of the machine it runs on (preferred, no secret to handle):

```powershell
./Get-DefenderRecommendationState.ps1 -Identity -Search 'openssl'
./Get-DefenderRecommendationState.ps1 -Identity -RecommendationId 'va-_-openssl-_-openssl'
# User-assigned identity:
./Get-DefenderRecommendationState.ps1 -Identity -IdentityClientId <client-id> -RecommendationId '<id>'
```

App registration with a certificate in `CurrentUser\My` or `LocalMachine\My`:

```powershell
./Get-DefenderRecommendationState.ps1 -TenantId <tenant-guid> -ClientId <app-guid> `
    -CertificateThumbprint <thumbprint> -Search 'openssl'
```

App registration with a client secret:

```powershell
./Get-DefenderRecommendationState.ps1 -TenantId <tenant-guid> -ClientId <app-guid> `
    -ClientSecret (Read-Host -AsSecureString 'Client secret') -RecommendationId 'va-_-openssl-_-openssl'
```

`-ApiBaseUrl` (default `https://api.security.microsoft.com`) and `-AuthorityHost` (default
`https://login.microsoftonline.com`) can be changed for other clouds.

### Reading the output

- **Section 1:** if it shows status values such as an exception state, the API reports exceptions at
  recommendation level.
- **Section 2:** compare `status` and the counts with what the portal shows for the recommendation.
- **Section 3:** if device groups covered by the exception still appear, `machineReferences` does not reflect the
  exception's scope, so this API cannot tell you which device groups are excepted.

## Get-DefenderSoftwareVersionSummary.ps1

Counts the rows of a Defender Vulnerability Management export by software name, software version, OS version and
change status, for the software you name. Use it to see what the export reports in `softwareVersion`, for example
whether rows for Windows itself carry the full OS build.

- By default it reads the changes export, `GET /api/machines/SoftwareVulnerabilityChangesByMachine`, for the last
  `-SinceDays` days (default 12, at most 14). With `-Full` it reads the full export,
  `GET /api/machines/SoftwareVulnerabilitiesByMachine`, which can take a long time on a large tenant.
- Each page is filtered as it arrives and then dropped, so memory use stays flat. It prints one progress line per
  page; `-MaxPages` stops early. It never prints or saves device names, ids or paths.
- `-SoftwareVendor` and `-SoftwareName` take wildcards (defaults `microsoft` and `windows*`); use `'*'` for all.
- With `-CountDistinct` it shows, per software, the rows and the distinct device + software version combinations,
  most rows first (`-Top`, default 40), and the totals. Rows per combination is about the number of CVEs per device
  and version. Device ids are held in memory only for this count, and memory grows with the number of combinations.
- It needs the application permission `Vulnerability.Read.All`. Sign-in is the same as for the recommendations
  probe (`-Identity`, a certificate or a client secret).

```powershell
./Get-DefenderSoftwareVersionSummary.ps1 -Identity
./Get-DefenderSoftwareVersionSummary.ps1 -Identity -Full -MaxPages 20 -SoftwareName 'edge*'
./Get-DefenderSoftwareVersionSummary.ps1 -Identity -Full -SoftwareVendor '*' -SoftwareName '*' -CountDistinct
```

## Licence

MIT. See [LICENSE](LICENSE).
