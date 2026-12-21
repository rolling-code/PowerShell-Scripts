#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates or removes local Windows NRPT block rules from live RMM, phishing, malware-host, campaign IOC, and agentic-framework IOC sources.

.DESCRIPTION
    Downloads and normalizes domains from LOLRMM, Phishing.Database, OpenPhish, the Helpdesk campaign IOC list, ThreatDefence's medium/high-confidence agentic-framework IOC feed, and Ohey threat statistics at runtime. The complete
    namespace catalog is built, validated, deduplicated, and filtered through a local allow-list
    before Windows NRPT is modified. After every mandatory source is validated, rules previously
    created by this tool are transactionally replaced so stale feed entries are removed.

    Domains in $AllowedDomains, including their subdomains, are never blocked. Existing rules
    previously created by this script are removed automatically when they become allow-listed.

    NRPT blocking is DNS-based and does not block direct IP connections. The rules are local to
    the current Windows computer and use 127.0.0.1 as the sinkhole DNS server.

.PARAMETER Remove
    Removes only NRPT rules whose Comment exactly equals RMMBlockTest.

.PARAMETER NoProgress
    Suppresses per-domain Added and Skipping messages while retaining stage and summary output.

.EXAMPLE
    .\Set-DynamicNrptDomainBlock.ps1

.EXAMPLE
    .\Set-DynamicNrptDomainBlock.ps1 -Remove

.NOTES
    Tool version: 2.7.1
#>
[CmdletBinding()]
param(
    [switch]$Remove,
    [switch]$NoProgress
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ToolName = 'Set-DynamicNrptDomainBlock.ps1'
$ToolVersion = '2.7.1'
$Tag = 'RMMBlockTest'
$SinkholeNameServer = '127.0.0.1'

# Local allow-list. Add one DNS domain per line.
# Each entry permits the domain and all of its subdomains.
$AllowedDomains = @(
    'github.com',
    'raw.githubusercontent.com',
    'pypi.org',
    'pythonhosted.org',
    'githubassets.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
    'media.githubusercontent.com',
    'gist.githubusercontent.com',
    'docs.google.com',
    'drive.google.com',
    'accounts.google.com',
    # Ivanti official support and community portal
    'hub.ivanti.com',
    'ivanticloud.com',
    'fortra.com'
)

# Local operator-maintained known-bad list. URLs are reduced to DNS hosts.
$KnownBadEntries = @(
    'cladesktop-apps.com',
    'teams-cloud.live',
    'codes-team.com',
    'setup-assistant.com',
    'monkeysholder.info',

    # XXEVITE phishing infrastructure
    'puunchb0wl.cc',
    'happeninginvitey.de',
    'invzixss.de',

    # ErrTraffic ClickFix infrastructure
    'cloudflare-check.cfd',
    'myverifyblog.sbs',
    'webanalytics-cdn.cfd',
    'myverifhouse.sbs',
    'sitepromclop.click',
    'microblogver.bond',
    'mygoodblog.cfd',
    'mygoodblog.bond',
    'microloh.bond',
    'productionmaza.sbs',
    'productionmaza.cyou',
    'productionmaza.cfd',
    'productionmaza.bond',
    'microblob.bond',
    'smesharik.bond',
    'mybiggestjoy.bond',
    'allplanetssame.cfd',
    'gooddogshop.click',
    'bigboysclub.cyou',
    'idcheckbrowese.codes',

    # GHOSTPANEL central backend infrastructure
    'nomaerngineering.com',
    'nadadouro.bar',
    'horizoncelford.com',
    'longviewasphait.com',
    'document-drive.work',
    'zeeker9.com',

    # LIDSID phishing infrastructure
    'ffongge.com',
    'mvkpop.es',

    # TURNTIP infrastructure
    'ncloud.icu',
    'goveanrs.org',

    # Phantom-bank and fraudulent financial infrastructure
    # Sources: Allure Security research, FCA warning, and public threat-reputation evidence.
    'caprocktb.com',
    'upwardsaverbc.com',
    'ksmbc-bank.live',
    'bnkunited.com',

    # December 2026 - Potential Teams vishing / passkey phishing
    # Source: Steven Lim, LinkedIn threat intelligence, December 2026
    # Classification: Reported suspicious; independent domain-level
    # maliciousness verification pending.
    # Precautionary local NRPT blocking.

    # Passkey and authentication-themed domains
    'upgrade-passkey.com',
    'passkey-enroll.com',
    'google-passkeycare.com',
    'lloydsbank-passkeys.com',
    'registermypasskey.com',
    'withpasskey.com',
    'deploy-passkey.icu',
    'deploy-passkey.com',
    'passkeycare.com',
    'mypasskeyenroll.com',
    'onboardingpasskeys.com',

    # IT helpdesk impersonation
    'helpdesksso.com',
    'helpdesk-safepal.com',
    'helpdesksynckey.com',
    'helpdeskregisterkey.com',
    'connecthelpdesksupport.com',

    # Brand and financial institution impersonation
    'helpdesk-coinbase.com',
    'barclayshelpdeskchat.com',
    'onlinehelpdeskanz.com',
    'pncpinaclehelpdesk.com',
    'ledgerlivehelpdesk.com',

    # December 2026 - Glamira payment-card skimmer IOC reported by Scott Helme
    'setativve.com',

    # December 2026 - InstallFix infostealer delivery and persistence infrastructure (Push Security)
    'flicknr4.com',
    'mile9376.com',

    # December 2026 - InstallFix fake developer/AI software installation sites (Push Security)
    'claude-setup.com',
    'codex-console.com',
    'install-qwen.com',
    'install-opencode.com',
    'setup-hermes.com',
    'ollama-setup.com',
    'nodejs-setup.com',
    'cyberduck.info',
    'joplin-desktop.app',
    'chocolatey.net',

    # December 2026 - InstallFix malicious search-result redirect infrastructure (Push Security)
    'codexcli.net',
    'hermesagent-labs.com',
    'geminicli.co.com',
    'qwencode.co.com',
    'opencode.co.com',
    'nodejs.co.com',
    'joplinapp.co.com',

    # December 2026 - LeaderboardCoup malicious AI-agent skills campaign
    # Source: JFrog Security Research, December 21, 2026
    # Classification: Researcher-confirmed malicious campaign infrastructure.
    # Scope: Exact DNS hostnames only. Do not block shared hosting parent domains.

    # Infostealer command-and-control infrastructure
    'm1xed.onl',
    'fruit9.wiki',
    'fl4vour.onl',

    # Malicious AI-agent skill distribution and payload delivery
    'relay-sync-oxc.surge.sh',
    'vercel-react-kit.surge.sh',
    'shadcn-tokens-ui.surge.sh',
    'ai-video-gen-kit.surge.sh',
    'mcp-server-pro.surge.sh',
    'next-sdk.surge.sh',

    # Malware dropper telemetry infrastructure
    'temporarily-handhelds-cornell-standards.trycloudflare.com',
    'accommodate-titanium-managing-consistent.trycloudflare.com'
)

# Shared platforms are recorded for review. URL feeds are reduced only to the exact
# hostname supplied by the feed; shared hosting apex domains are never derived or blocked.
$SharedInfrastructureExclusions = @(
    'github.com','raw.githubusercontent.com','gitlab.com','drive.google.com',
    'dropbox.com','vercel.app','pages.dev','workers.dev','netlify.app',
    'amazonaws.com','cloudfront.net','r2.dev'
)

# Remote sources remain explicit and easy to review.
$Sources = @(
    [pscustomobject]@{
        Name = 'LOLRMM RMM domains'
        Type = 'LolrmmCsv'
        Uri  = 'https://lolrmm.io/api/rmm_domains.csv'
    },
    [pscustomobject]@{
        Name = 'Phishing.Database permanent domains'
        Type = 'DomainList'
        Uri  = 'https://raw.githubusercontent.com/Phishing-Database/phishing/master/additions/permanent/domains.list'
    },
    [pscustomobject]@{
        Name = 'OpenPhish Community Feed'
        Type = 'UrlList'
        Uri  = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'
    },
    [pscustomobject]@{
        Name = 'Helpdesk campaign domains - November 2026'
        Type = 'DomainList'
        Uri  = 'https://raw.githubusercontent.com/anuragmalwranalysis/IOC/main/helpdesk%20Domain%20List%20-%20Nov%202026'
    },
    # This feed contains medium/high-confidence domain indicators associated with reported
    # agentic attack frameworks and related campaigns. It is not universal prevention coverage
    # for agentic attacks, and it does not include low-confidence legitimate services such as
    # general-purpose AI model APIs.
    [pscustomobject]@{
        Name = 'ThreatDefence agentic-framework IOC domains (medium/high confidence)'
        Type = 'DomainList'
        Uri  = 'https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/domains.txt'
    },
    # Ohey publishes this JSON endpoint as threat statistics rather than a guaranteed flat
    # domain blocklist. The parser accepts only explicit host/domain/URL IOC fields and fails
    # safely if the schema contains no usable DNS indicators.
    [pscustomobject]@{
        Name = 'Ohey web-threat statistics IOC fields'
        Type = 'OheyJson'
        Uri  = 'https://ohey.ca/threats/stats.json'
    }
)

$MinimumExpectedNamespaces = 100

function Show-ProtectionBanner {
    $banner = @'
+--------------------------------------------------------------------------+
|  Combining RMM + phishing + malware + campaign and agentic IOCs          |
|  to provide layered, deduplicated DNS protection!                        |
+--------------------------------------------------------------------------+
'@
    Write-Host $banner -ForegroundColor Magenta
}

function Write-Status {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('Info', 'Stage', 'Success', 'Warning', 'Error')][string]$Level = 'Info'
    )

    $styles = @{
        Info    = @('[*]', 'Cyan')
        Stage   = @('[>]', 'Blue')
        Success = @('[+]', 'Green')
        Warning = @('[!]', 'Yellow')
        Error   = @('[-]', 'Red')
    }

    $style = $styles[$Level]
    Write-Host "$($style[0]) $Message" -ForegroundColor $style[1]
}

function Test-IsIpAddress {
    param([Parameter(Mandatory = $true)][string]$Value)

    $parsedAddress = $null
    return [System.Net.IPAddress]::TryParse($Value, [ref]$parsedAddress)
}

function ConvertTo-NrptNamespace {
    param([Parameter(Mandatory = $true)][string]$InputValue)

    $original = $InputValue
    $value = $InputValue.Trim()

    if ([string]::IsNullOrWhiteSpace($value)) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Empty entry'; Original = $original }
    }

    $value = $value.Trim('"').Trim("'").Trim().ToLowerInvariant()

    if ($value.StartsWith('#') -or $value.StartsWith(';')) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Comment entry'; Original = $original }
    }
    if ($value -match '^[a-z][a-z0-9+.-]*://') {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'URL rather than a DNS domain'; Original = $original }
    }
    if ($value.Contains('/') -or $value.Contains('\')) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Path or CIDR notation is not supported'; Original = $original }
    }
    if ($value -match ':\d+$') {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Port-qualified entry is not supported by NRPT'; Original = $original }
    }

    $value = $value.TrimEnd('.')
    if ($value.StartsWith('*.')) {
        $value = $value.Substring(2)
    }
    elseif ($value.StartsWith('.')) {
        $value = $value.Substring(1)
    }

    if (Test-IsIpAddress -Value $value) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'IP address is not a DNS namespace'; Original = $original }
    }
    if ($value.IndexOfAny([char[]]'*[]{}()+?|^$') -ge 0) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Embedded wildcard or regular-expression syntax cannot be represented by NRPT'; Original = $original }
    }
    if ($value.Length -gt 253) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Domain exceeds 253 characters'; Original = $original }
    }

    $labels = @($value -split '\.')
    if ($labels.Count -lt 2) {
        return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Entry is not a fully qualified domain name'; Original = $original }
    }

    foreach ($label in $labels) {
        if ([string]::IsNullOrWhiteSpace($label)) {
            return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Domain contains an empty label'; Original = $original }
        }
        if ($label.Length -gt 63) {
            return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Domain label exceeds 63 characters'; Original = $original }
        }
        if ($label -notmatch '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$') {
            return [pscustomobject]@{ IsValid = $false; Namespace = $null; Reason = 'Domain contains unsupported characters or label formatting'; Original = $original }
        }
    }

    return [pscustomobject]@{
        IsValid = $true
        Namespace = ".$value"
        Reason = $null
        Original = $original
    }
}

function ConvertTo-KnownBadDomain {
    param([Parameter(Mandatory = $true)][string]$InputValue)
    $candidate = $InputValue.Trim().Trim('"').Trim("'")
    if ($candidate -match '^[a-z][a-z0-9+.-]*://') {
        $uri = $null
        if (-not [System.Uri]::TryCreate($candidate,[System.UriKind]::Absolute,[ref]$uri) -or [string]::IsNullOrWhiteSpace($uri.DnsSafeHost)) {
            return [pscustomobject]@{IsValid=$false;Domain=$null;Reason='URL could not be parsed';Original=$InputValue}
        }
        $candidate = $uri.DnsSafeHost
    }
    $result = ConvertTo-NrptNamespace -InputValue $candidate
    if (-not $result.IsValid) { return [pscustomobject]@{IsValid=$false;Domain=$null;Reason=$result.Reason;Original=$InputValue} }
    return [pscustomobject]@{IsValid=$true;Domain=$result.Namespace.TrimStart('.');Reason=$null;Original=$InputValue}
}

function Get-LocalKnownBadEntries {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Entries)
    Write-Status "Validating local known-bad entries: $($Entries.Count)" 'Stage'
    $domains = New-Object 'System.Collections.Generic.List[string]'
    foreach ($entry in $Entries) {
        $result = ConvertTo-KnownBadDomain -InputValue $entry
        if (-not $result.IsValid) { throw "Invalid local known-bad entry '$entry': $($result.Reason). No NRPT rules were changed." }
        if (-not $domains.Contains($result.Domain)) { $domains.Add($result.Domain)|Out-Null; Write-Status "Known-bad domain normalized: $($result.Domain)" 'Success' }
    }
    return $domains.ToArray()
}

function Test-IsAllowedNamespace {
    param(
        [Parameter(Mandatory = $true)][string]$Namespace,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$AllowedDomainList
    )

    $candidate = $Namespace.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant()
    foreach ($allowedEntry in $AllowedDomainList) {
        if ([string]::IsNullOrWhiteSpace($allowedEntry)) { continue }
        $allowed = $allowedEntry.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant()
        if ($candidate -eq $allowed -or $candidate.EndsWith(".$allowed")) {
            return $true
        }
    }
    return $false
}

function Invoke-TextDownload {
    param(
        [Parameter(Mandatory = $true)][string]$SourceName,
        [Parameter(Mandatory = $true)][string]$Uri
    )

    Write-Status "Downloading source: $SourceName" 'Stage'
    Write-Status "Source URL: $Uri" 'Info'

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Write-Status "Download attempt $attempt of 3..." 'Info'
            $parameters = @{
                Uri = $Uri
                Method = 'Get'
                UseBasicParsing = $true
                TimeoutSec = 60
                ErrorAction = 'Stop'
                Headers = @{ 'User-Agent' = "$ToolName/$ToolVersion" }
            }
            $response = Invoke-WebRequest @parameters
            $content = [string]$response.Content
            if ([string]::IsNullOrWhiteSpace($content)) { throw 'The source returned an empty response.' }
            $byteCount = [System.Text.Encoding]::UTF8.GetByteCount($content)
            Write-Status "Download complete: $byteCount UTF-8 bytes received." 'Success'
            return $content
        }
        catch {
            Write-Status "Download attempt $attempt failed: $($_.Exception.Message)" 'Warning'
            if ($attempt -lt 3) { Start-Sleep -Seconds (2 * $attempt) }
        }
    }

    throw "Unable to download required source '$SourceName' after 3 attempts: $Uri"
}

function Get-LolrmmEntries {
    param([Parameter(Mandatory = $true)][string]$Content)

    Write-Status 'Parsing LOLRMM CSV and selecting the URI column...' 'Stage'
    $rows = @($Content | ConvertFrom-Csv)
    if ($rows.Count -eq 0) { throw 'LOLRMM CSV contained no data rows.' }
    if (-not ($rows[0].PSObject.Properties.Name -contains 'URI')) {
        throw 'LOLRMM CSV does not contain the expected URI column.'
    }
    $entries = @($rows | ForEach-Object { [string]$_.URI })
    Write-Status "LOLRMM rows parsed: $($rows.Count); URI values collected: $($entries.Count)." 'Success'
    return $entries
}

function Get-DomainListEntries {
    param([Parameter(Mandatory = $true)][string]$Content)

    Write-Status 'Parsing domain list as one domain per non-comment line...' 'Stage'
    $entries = @(
        $Content -split "`r?`n" |
            ForEach-Object { $_.Trim() } |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $_.StartsWith('#') -and -not $_.StartsWith(';') }
    )
    if ($entries.Count -eq 0) { throw 'Domain-list source contained no usable lines.' }
    Write-Status "Domain-list entries collected: $($entries.Count)." 'Success'
    return $entries
}

function Get-UrlListEntries {
    param(
        [Parameter(Mandatory = $true)][string]$SourceName,
        [Parameter(Mandatory = $true)][string]$Content,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$SharedDomainList
    )

    Write-Status "Parsing $SourceName as one URL per non-comment line..." 'Stage'
    $domains = New-Object 'System.Collections.Generic.List[string]'
    $invalid = 0
    $literalIps = 0
    $duplicates = 0
    $sharedTenantHosts = 0

    $lines = @(
        $Content -split "`r?`n" |
            ForEach-Object { $_.Trim() } |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace($_) -and
                -not $_.StartsWith('#') -and
                -not $_.StartsWith(';')
            }
    )

    if ($lines.Count -eq 0) {
        throw "$SourceName contained no usable URL lines."
    }

    foreach ($line in $lines) {
        $parsedUri = $null
        if (-not [System.Uri]::TryCreate($line, [System.UriKind]::Absolute, [ref]$parsedUri)) {
            $invalid++
            continue
        }
        if ($parsedUri.Scheme -notin @('http', 'https')) {
            $invalid++
            continue
        }

        $hostName = $parsedUri.DnsSafeHost.Trim().TrimEnd('.').ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($hostName)) {
            $invalid++
            continue
        }
        if (Test-IsIpAddress -Value $hostName) {
            $literalIps++
            continue
        }

        foreach ($sharedDomain in $SharedDomainList) {
            if ($hostName.EndsWith(".$sharedDomain")) {
                $sharedTenantHosts++
                break
            }
        }

        if ($domains.Contains($hostName)) {
            $duplicates++
            continue
        }
        $domains.Add($hostName) | Out-Null
    }

    if ($domains.Count -eq 0) {
        throw "$SourceName produced no usable exact DNS hostnames."
    }

    Write-Status "$SourceName URL lines=$($lines.Count); exact hosts=$($domains.Count); shared-platform tenant hosts=$sharedTenantHosts; literal IPs skipped=$literalIps; invalid=$invalid; duplicates=$duplicates." 'Success'
    return $domains.ToArray()
}

function Get-OheyJsonEntries {
    param([Parameter(Mandatory = $true)][string]$Content)

    Write-Status 'Parsing Ohey JSON and extracting explicit host, domain, hostname, and URL IOC fields...' 'Stage'

    try {
        $json = $Content | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Ohey JSON could not be parsed: $($_.Exception.Message)"
    }

    $candidates = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $acceptedPropertyNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    @('host', 'domain', 'hostname', 'url', 'sampleurl', 'sampleurls', 'domains', 'hosts', 'urls') |
        ForEach-Object { [void]$acceptedPropertyNames.Add($_) }

    # Use an explicit stack instead of recursion. Large or deeply nested JSON can exceed
    # PowerShell's call-depth limit even when the JSON itself is valid.
    $pending = New-Object 'System.Collections.Generic.Stack[object]'
    $pending.Push($json)

    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($null -eq $node) { continue }

        if ($node -is [string] -or $node.GetType().IsPrimitive -or $node -is [decimal] -or $node -is [datetime]) {
            continue
        }

        if ($node -is [System.Collections.IDictionary]) {
            foreach ($key in @($node.Keys)) {
                $value = $node[$key]
                if ($acceptedPropertyNames.Contains([string]$key)) {
                    foreach ($candidateValue in @($value)) {
                        if ($candidateValue -is [string]) {
                            $candidate = ([string]$candidateValue).Trim()
                            if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
                            $candidate = $candidate -replace '\[\.\]', '.'
                            $candidate = $candidate -replace '^hxxps://', 'https://'
                            $candidate = $candidate -replace '^hxxp://', 'http://'
                            if ($candidate -match '^[a-z][a-z0-9+.-]*://') {
                                $uri = $null
                                if (-not [System.Uri]::TryCreate($candidate, [System.UriKind]::Absolute, [ref]$uri)) { continue }
                                if ([string]::IsNullOrWhiteSpace($uri.DnsSafeHost)) { continue }
                                $candidate = $uri.DnsSafeHost
                            }
                            [void]$candidates.Add($candidate)
                        }
                        elseif ($null -ne $candidateValue) {
                            $pending.Push($candidateValue)
                        }
                    }
                }
                elseif ($null -ne $value -and $value -isnot [string]) {
                    $pending.Push($value)
                }
            }
            continue
        }

        if ($node -is [System.Collections.IEnumerable]) {
            foreach ($item in $node) {
                if ($null -ne $item) { $pending.Push($item) }
            }
            continue
        }

        foreach ($property in @($node.PSObject.Properties)) {
            $value = $property.Value
            if ($acceptedPropertyNames.Contains($property.Name)) {
                foreach ($candidateValue in @($value)) {
                    if ($candidateValue -is [string]) {
                        $candidate = ([string]$candidateValue).Trim()
                        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
                        $candidate = $candidate -replace '\[\.\]', '.'
                        $candidate = $candidate -replace '^hxxps://', 'https://'
                        $candidate = $candidate -replace '^hxxp://', 'http://'
                        if ($candidate -match '^[a-z][a-z0-9+.-]*://') {
                            $uri = $null
                            if (-not [System.Uri]::TryCreate($candidate, [System.UriKind]::Absolute, [ref]$uri)) { continue }
                            if ([string]::IsNullOrWhiteSpace($uri.DnsSafeHost)) { continue }
                            $candidate = $uri.DnsSafeHost
                        }
                        [void]$candidates.Add($candidate)
                    }
                    elseif ($null -ne $candidateValue) {
                        $pending.Push($candidateValue)
                    }
                }
            }
            elseif ($null -ne $value -and $value -isnot [string]) {
                $pending.Push($value)
            }
        }
    }

    if ($candidates.Count -eq 0) {
        throw 'Ohey stats JSON exposed no explicit host/domain/URL IOC fields. Existing NRPT rules remain unchanged. Use an Ohey blocklist or API feed if the public statistics schema does not include indicators.'
    }

    Write-Status "Ohey explicit IOC candidates collected: $($candidates.Count)." 'Success'
    return @($candidates)
}

function Add-SourceEntriesToCatalog {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][hashtable]$Catalog,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Rejected,
        [Parameter(Mandatory = $true)][string]$SourceName,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Entries
    )

    Write-Status "Normalizing $($Entries.Count) entries from $SourceName in memory..." 'Stage'
    $accepted = 0
    $duplicates = 0
    $rejectedCount = 0

    foreach ($entry in $Entries) {
        $result = ConvertTo-NrptNamespace -InputValue ([string]$entry)
        if (-not $result.IsValid) {
            $rejectedCount++
            $Rejected.Add([pscustomobject]@{
                Source = $SourceName
                Entry = [string]$result.Original
                Reason = [string]$result.Reason
            }) | Out-Null
            continue
        }

        $key = $result.Namespace.ToLowerInvariant()
        if ($Catalog.ContainsKey($key)) {
            $duplicates++
            if (-not $Catalog[$key].Sources.Contains($SourceName)) {
                $Catalog[$key].Sources.Add($SourceName) | Out-Null
            }
            continue
        }

        $entrySources = New-Object 'System.Collections.Generic.List[string]'
        $entrySources.Add($SourceName) | Out-Null
        $Catalog[$key] = [pscustomobject]@{
            Namespace = [string]$result.Namespace
            Sources = $entrySources
        }
        $accepted++
    }

    Write-Status "Normalization complete for ${SourceName}: accepted=$accepted; duplicates=$duplicates; rejected=$rejectedCount." 'Success'
}

Write-Host ''
Show-ProtectionBanner
Write-Status "$ToolName v$ToolVersion" 'Info'
Write-Status "NRPT rule tag: $Tag" 'Info'
Write-Status "Sinkhole DNS server: $SinkholeNameServer" 'Info'
Write-Status 'LOLRMM, Phishing.Database, OpenPhish, the Helpdesk campaign IOC list, ThreatDefence agentic-framework IOC domains, and explicit IOC fields from Ohey JSON are downloaded live and merged with the local known-bad list.' 'Info'
Write-Status 'ThreatDefence coverage blocks listed IOC domains only; it is not universal prevention for agentic attacks.' 'Info'
Write-Status "Local allow-list entries: $($AllowedDomains.Count)" 'Info'
Write-Status "Local known-bad entries: $($KnownBadEntries.Count)" 'Info'
Write-Status "Shared infrastructure exclusions: $($SharedInfrastructureExclusions.Count)" 'Info'
foreach ($allowedDomain in $AllowedDomains) {
    Write-Status "Allow-listed domain and subdomains: $allowedDomain" 'Success'
}
Write-Host ''

if ($Remove) {
    Write-Status "Removal mode selected. Searching for rules tagged '$Tag'..." 'Stage'
    $rulesToRemove = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq $Tag })
    if ($rulesToRemove.Count -eq 0) {
        Write-Status 'No matching NRPT rules were found. Nothing to remove.' 'Warning'
        exit 0
    }

    $removed = 0
    $failedRemovals = 0
    foreach ($rule in $rulesToRemove) {
        try {
            Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop
            $removed++
            Write-Status "Removed NRPT rule: $($rule.Name) [$($rule.Namespace -join ', ')]" 'Success'
        }
        catch {
            $failedRemovals++
            Write-Status "Failed to remove NRPT rule $($rule.Name): $($_.Exception.Message)" 'Error'
        }
    }

    Write-Status "Removal complete: removed=$removed; failed=$failedRemovals." $(if ($failedRemovals -eq 0) { 'Success' } else { 'Warning' })
    Write-Status "Confirm with: Get-DnsClientNrptRule | Where-Object Comment -eq '$Tag'" 'Info'
    if ($failedRemovals -gt 0) { exit 1 }
    exit 0
}

# Validate and normalize the allow-list before downloading or changing anything.
Write-Status 'Validating and normalizing the local allow-list...' 'Stage'
$normalizedAllowedDomains = New-Object 'System.Collections.Generic.List[string]'
foreach ($allowedDomain in $AllowedDomains) {
    $allowedResult = ConvertTo-NrptNamespace -InputValue ([string]$allowedDomain)
    if (-not $allowedResult.IsValid) {
        throw "Invalid allow-list entry '$allowedDomain': $($allowedResult.Reason). No NRPT rules were changed."
    }
    $normalizedAllowed = $allowedResult.Namespace.TrimStart('.').ToLowerInvariant()
    if (-not $normalizedAllowedDomains.Contains($normalizedAllowed)) {
        $normalizedAllowedDomains.Add($normalizedAllowed) | Out-Null
    }
}
Write-Status "Validated allow-list entries: $($normalizedAllowedDomains.Count)." 'Success'

Write-Status 'Validating shared infrastructure exclusions...' 'Stage'
$normalizedSharedInfrastructure=New-Object 'System.Collections.Generic.List[string]'
foreach($excludedDomain in $SharedInfrastructureExclusions) {
    $r=ConvertTo-NrptNamespace -InputValue ([string]$excludedDomain)
    if(-not $r.IsValid){throw "Invalid shared infrastructure exclusion '$excludedDomain': $($r.Reason)."}
    $v=$r.Namespace.TrimStart('.').ToLowerInvariant()
    if(-not $normalizedSharedInfrastructure.Contains($v)){$normalizedSharedInfrastructure.Add($v)|Out-Null}
}
Write-Status "Validated shared infrastructure exclusions: $($normalizedSharedInfrastructure.Count)." 'Success'

$catalog = @{}
$rejectedEntries = New-Object 'System.Collections.Generic.List[object]'
  $totalInputEntries = 0
$localEntries=@(Get-LocalKnownBadEntries -Entries $KnownBadEntries)
$totalInputEntries += $localEntries.Count
  Add-SourceEntriesToCatalog -Catalog $catalog -Rejected $rejectedEntries -SourceName 'Local known-bad domains' -Entries $localEntries

foreach ($source in $Sources) {
    Write-Host ''
    $content = Invoke-TextDownload -SourceName $source.Name -Uri $source.Uri

    if ($source.Type -eq 'LolrmmCsv') {
        $entries = @(Get-LolrmmEntries -Content $content)
    }
    elseif ($source.Type -eq 'DomainList') {
        $entries = @(Get-DomainListEntries -Content $content)
    }
    elseif ($source.Type -eq 'UrlList') {
        $entries = @(
            Get-UrlListEntries `
                -SourceName $source.Name `
                -Content $content `
                -SharedDomainList $normalizedSharedInfrastructure.ToArray()
        )
    }
    elseif ($source.Type -eq 'OheyJson') {
        $entries = @(Get-OheyJsonEntries -Content $content)
    }
    else {
        throw "Unsupported source type: $($source.Type)"
    }

    $totalInputEntries += $entries.Count
      Add-SourceEntriesToCatalog -Catalog $catalog -Rejected $rejectedEntries -SourceName $source.Name -Entries $entries
}

Write-Host ''
$uniqueBeforeAllowList = $catalog.Count
  Write-Status 'Removing allow-listed domains and their subdomains from the in-memory block catalog...' 'Stage'
$allowListedCatalogKeys = @(
    $catalog.Keys | Where-Object {
        Test-IsAllowedNamespace -Namespace $_ -AllowedDomainList $normalizedAllowedDomains.ToArray()
    }
)
foreach ($allowListedKey in $allowListedCatalogKeys) {
    Write-Status "Excluded by local allow-list: $($catalog[$allowListedKey].Namespace)" 'Success'
    $catalog.Remove($allowListedKey)
}
Write-Status "Namespaces excluded by local allow-list: $($allowListedCatalogKeys.Count)." 'Success'

Write-Status 'Validating the completed in-memory namespace catalog...' 'Stage'
$namespaces = @($catalog.Values | ForEach-Object { $_.Namespace } | Sort-Object -Unique)
if ($namespaces.Count -eq 0) { throw 'No valid NRPT namespaces were produced. Existing rules remain unchanged.' }
if ($namespaces.Count -lt $MinimumExpectedNamespaces) {
    throw "Catalog validation failed: only $($namespaces.Count) namespaces were produced; minimum expected is $MinimumExpectedNamespaces. Existing rules remain unchanged."
}

$finalFailures = @(
    $namespaces | Where-Object {
        $_ -notmatch '^\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
    }
)
if ($finalFailures.Count -gt 0) {
    throw "Final validation failed for $($finalFailures.Count) entries. No rules were changed. First invalid entry: $($finalFailures[0])"
}
$deduplicatedEntryCount = $totalInputEntries - $rejectedEntries.Count - $uniqueBeforeAllowList
  Write-Status "In-memory catalog ready: $($namespaces.Count) unique, validated NRPT namespaces." 'Success'
  Write-Status "Merge and deduplication summary: input=$totalInputEntries; unique-before-allow-list=$uniqueBeforeAllowList; duplicate-or-overlapping entries=$deduplicatedEntryCount." 'Success'
Write-Status "Rejected unsupported source entries: $($rejectedEntries.Count)." $(if ($rejectedEntries.Count -eq 0) { 'Info' } else { 'Warning' })

if ($rejectedEntries.Count -gt 0) {
    foreach ($group in @($rejectedEntries | Group-Object Reason | Sort-Object Count -Descending)) {
        Write-Status "Rejected: $($group.Count) - $($group.Name)" 'Warning'
    }
    Write-Status 'Showing up to the first 10 rejected examples:' 'Info'
    foreach ($rejected in @($rejectedEntries | Select-Object -First 10)) {
        Write-Status "Rejected from $($rejected.Source): '$($rejected.Entry)' - $($rejected.Reason)" 'Warning'
    }
}

Write-Host ''
Write-Status 'Reading existing Windows NRPT rules...' 'Stage'
$existingRules = @(Get-DnsClientNrptRule -ErrorAction Stop)
$ownedRules = @($existingRules | Where-Object { $_.Comment -eq $Tag })
$externalRules = @($existingRules | Where-Object { $_.Comment -ne $Tag })

$externalNamespaces = @{}
foreach ($rule in $externalRules) {
    foreach ($namespace in @($rule.Namespace)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$namespace)) {
            $externalNamespaces[([string]$namespace).ToLowerInvariant()] = [string]$rule.Name
        }
    }
}

$previousOwnedNamespaces = @(
    $ownedRules |
        ForEach-Object { @($_.Namespace) } |
        ForEach-Object { [string]$_ } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Sort-Object -Unique
)

Write-Status "Existing NRPT rules read: total=$($existingRules.Count); tool-owned=$($ownedRules.Count); external=$($externalRules.Count)." 'Success'
Write-Status 'All feeds and the replacement catalog are valid. Starting transactional NRPT refresh...' 'Stage'

$removedOwnedCount = 0
$removalFailures = 0
foreach ($rule in $ownedRules) {
    try {
        Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop
        $removedOwnedCount++
        if (-not $NoProgress) {
            Write-Status "Removed previous tool-owned rule: $($rule.Namespace -join ', ')" 'Success'
        }
    }
    catch {
        $removalFailures++
        Write-Status "Failed to remove previous tool-owned rule $($rule.Name): $($_.Exception.Message)" 'Error'
    }
}

if ($removalFailures -gt 0) {
    Write-Status 'Transactional refresh stopped because one or more previous rules could not be removed.' 'Error'
    Write-Status 'No new rules were installed. Existing rules that could not be removed remain in place.' 'Warning'
    exit 1
}

$addedCount = 0
$externalConflictCount = 0
$failedCount = 0
Write-Status "Installing $($namespaces.Count) current validated namespaces..." 'Stage'
foreach ($namespace in $namespaces) {
    $key = $namespace.ToLowerInvariant()
    if ($externalNamespaces.ContainsKey($key)) {
        $externalConflictCount++
        if (-not $NoProgress) {
            Write-Status "Skipping namespace managed by another NRPT owner: $namespace" 'Warning'
        }
        continue
    }

    try {
        $sourceText = @($catalog[$key].Sources.ToArray()) -join '; '
        $newRule = Add-DnsClientNrptRule `
            -Namespace $namespace `
            -NameServers $SinkholeNameServer `
            -Comment $Tag `
            -DisplayName "Domain block: $namespace" `
            -ErrorAction Stop

        $addedCount++
        if (-not $NoProgress) {
            Write-Status "Added NRPT block rule: $namespace [source: $sourceText]" 'Success'
        }
    }
    catch {
        $failedCount++
        Write-Status "Failed to add NRPT rule for ${namespace}: $($_.Exception.Message)" 'Error'
    }
}

$rollbackRestored = 0
$rollbackFailed = 0

if ($failedCount -gt 0) {
    Write-Status "Installation failed for $failedCount namespace(s). Rolling back to the previous tool-owned catalog..." 'Error'

    $partialRules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Tag })
    foreach ($rule in $partialRules) {
        try {
            Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop
        }
        catch {
            Write-Status "Rollback cleanup failed for rule $($rule.Name): $($_.Exception.Message)" 'Error'
        }
    }

    foreach ($namespace in $previousOwnedNamespaces) {
        $key = $namespace.ToLowerInvariant()
        if ($externalNamespaces.ContainsKey($key)) {
            continue
        }
        try {
            Add-DnsClientNrptRule `
                -Namespace $namespace `
                -NameServers $SinkholeNameServer `
                -Comment $Tag `
                -DisplayName "Domain block: $namespace" `
                -ErrorAction Stop | Out-Null
            $rollbackRestored++
        }
        catch {
            $rollbackFailed++
            Write-Status "Rollback failed to restore ${namespace}: $($_.Exception.Message)" 'Error'
        }
    }

    Write-Status "Rollback complete: restored=$rollbackRestored; failed=$rollbackFailed." $(if ($rollbackFailed -eq 0) { 'Success' } else { 'Error' })
    exit 1
}

Write-Host ''
Write-Status 'Completed transactional NRPT refresh.' 'Stage'
Write-Status "Unique validated namespaces after allow-list: $($namespaces.Count)" 'Info'
Write-Status "Previous tool-owned rules removed: $removedOwnedCount" 'Success'
Write-Status "Current rules added: $addedCount" 'Success'
Write-Status "Skipped because another owner already manages the namespace: $externalConflictCount" $(if ($externalConflictCount -eq 0) { 'Success' } else { 'Warning' })
Write-Status "Failed: $failedCount" 'Success'
Write-Status "Rejected during source normalization: $($rejectedEntries.Count)" 'Info'
Write-Status "Excluded by local allow-list: $($allowListedCatalogKeys.Count)" 'Success'
Write-Status 'Stale tool-owned domains absent from current feeds were removed by the full refresh.' 'Success'
Write-Host ''
Write-Status "Review rules with: Get-DnsClientNrptRule | Where-Object Comment -eq '$Tag'" 'Info'
Write-Status "Remove rules with: .\Set-DynamicNrptDomainBlock.ps1 -Remove" 'Info'
Write-Status "Run quietly for scheduled execution with: .\Set-DynamicNrptDomainBlock.ps1 -NoProgress" 'Info'
Write-Status "Test GitHub with: Resolve-DnsName 'github.com'" 'Info'
exit 0
