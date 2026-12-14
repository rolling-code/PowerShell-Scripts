#requires -Version 7.0
<#
.SYNOPSIS
    VerifyCF v1.1.0 - read-only Cloudflare public-path verification from CSV.
.DESCRIPTION
    Reads CSV with Hostname and optional IP Address columns. Sends one initial-hop HTTPS
    GET request per unique hostname, inspects HTTP response headers for Cloudflare edge
    indicators, and separately collects public DNS/NS evidence. Never follows redirects,
    probes origin IPs, sends attack payloads, or assumes that Cloudflare means WAF enabled.
    A reachable response without Cloudflare headers is HTTP Proxy Not Observed on the tested path,
    NOT proof that Cloudflare or WAF is absent globally.
    Input IP Address values are inventory only and are never used as HTTP targets.
    CSV and JSON evidence are written to the specified output directory.
.PARAMETER InputFile
    CSV file with Hostname (or Host, FQDN, Domain, URL, Asset Name) and optional IP Address.
.PARAMETER OutputDirectory
    Directory for timestamped CSV and JSON results; defaults to the current directory.
.PARAMETER IncludeHttpFallback
    If HTTPS fails without an HTTP response, try HTTP for that hostname.
.PARAMETER TimeoutSeconds
    Per-request timeout (default 12 seconds).
.PARAMETER DelayMilliseconds
    Pause between hosts (default 150 milliseconds).
.PARAMETER SkipDns
    Skip DNS and authoritative nameserver lookups.
.PARAMETER IncludeServiceEndpoints
    Also perform HTTPS checks on msoid.* and enterpriseenrollment.* names. By default,
    these identity/enrollment DNS service records are classified Not Applicable to
    generic website WAF testing; DNS is still inspected.
.EXAMPLE
    .\VerifyCF.ps1 -InputFile '.\Web_assets_without_a_WAF_confirmed_by_live_tests.csv'
.EXAMPLE
    .\VerifyCF.ps1 -InputFile '.\assets.csv' -IncludeHttpFallback -TimeoutSeconds 20
.NOTES
    PowerShell 7+. Does not require AssetAttributionEngine.psm1 or third-party modules.
    No claim is made about Cloudflare WAF enforcement or origin-IP concealment.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [Alias('InputPath')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InputFile,
    [string]$OutputDirectory = (Get-Location).Path,
    [ValidateRange(2,120)][int]$TimeoutSeconds = 12,
    [ValidateRange(0,10000)][int]$DelayMilliseconds = 150,
    [switch]$IncludeHttpFallback,
    [switch]$SkipDns,
    [switch]$IncludeServiceEndpoints
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ToolVersion = '1.1.0'

function Write-Status {
    param([string]$Text,[ValidateSet('Step','Info','Good','Warn','Bad')][string]$Level='Info')
    $labels = @{ Step='[>]'; Info='[*]'; Good='[+]'; Warn='[!]'; Bad='[-]' }
    $colors = @{ Step='Blue'; Info='Cyan'; Good='Green'; Warn='Yellow'; Bad='Red' }
    Write-Host "$($labels[$Level]) $Text" -ForegroundColor $colors[$Level]
}
function Show-Banner {
    $banner = @'
     _______ ______ ______  _____ _______ __   __
    |   |   |   __ \   __ \|     |    ___|  | |  |
    |       |   __ <   __ <|   --|    ___|  |_|  |
    |__|_|__|______/______/|_____|_______|_______|
           .-~~~~~~~~~~~~~~~~~~~~~~~~~-.
          (  CLOUDFLARE PATH INSPECTOR  )
           `-~~~~~~~~~~~~~~~~~~~~~~~~~-'
'@
    Write-Host $banner -ForegroundColor Cyan
    Write-Host "    VerifyCF v$ToolVersion | Public-path evidence, not WAF proof" -ForegroundColor White
    Write-Host ''
}
function Get-Value {
    param($Object,[string]$Name)
    if ($null -eq $Object) { return '' }
    $prop = $Object.PSObject.Properties | Where-Object { $_.Name -ieq $Name } | Select-Object -First 1
    if ($null -eq $prop) { return '' }
    return [string]$prop.Value
}
function Get-Hostname {
    param([string]$Value)
    $v = $Value.Trim().Trim('"').Trim("'")
    if (-not $v -or $v -match '[\s,;]') { return $null }
    if ($v -notmatch '^(?i)https?://') { $v = 'https://' + $v }
    $uri = $null
    if (-not [uri]::TryCreate($v,[UriKind]::Absolute,[ref]$uri)) { return $null }
    if ($uri.Scheme -notin @('https','http')) { return $null }
    $hostName = $uri.IdnHost.TrimEnd('.').ToLowerInvariant()
    if ($hostName -notmatch '^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$' -or $hostName -notmatch '\.') { return $null }
    if ($hostName.Length -gt 253 -or $hostName.Contains('..')) { return $null }
    return $hostName
}
function Get-Header {
    param($Headers,[string]$Name)
    if ($null -eq $Headers) { return '' }
    foreach ($key in $Headers.Keys) {
        if ([string]$key -ieq $Name) { return [string]($Headers[$key] -join ', ') }
    }
    return ''
}
function Invoke-PublicRequest {
    param([string]$Url)
    $result = [ordered]@{ Url=$Url; Status=$null; Headers=@{}; Redirect=''; Error=''; ElapsedMs=0 }
    $handler = $null; $client = $null; $request = $null; $response = $null
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseCookies = $false
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]$Url)
        $request.Headers.UserAgent.ParseAdd("VerifyCF/$ToolVersion")
        $response = $client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        $result.Status = [int]$response.StatusCode
        foreach ($h in $response.Headers) { $result.Headers[$h.Key] = @($h.Value) }
        foreach ($h in $response.Content.Headers) { $result.Headers[$h.Key] = @($h.Value) }
        if ($response.Headers.Location) {
            $result.Redirect = ([uri]::new([uri]$Url,$response.Headers.Location)).AbsoluteUri
        }
    }
    catch {
        $errorChain = [System.Collections.Generic.List[string]]::new()
        $ex = $_.Exception
        while ($null -ne $ex -and $errorChain.Count -lt 6) {
            if ($ex.Message) { $errorChain.Add($ex.Message) }
            $ex = $ex.InnerException
        }
        $result.Error = ($errorChain -join ' | ')
    }
    finally {
        $watch.Stop()
        $result.ElapsedMs = $watch.ElapsedMilliseconds
        if ($response) { $response.Dispose() }
        if ($request) { $request.Dispose() }
        if ($client) { $client.Dispose() }
        if ($handler) { $handler.Dispose() }
    }
    return [pscustomobject]$result
}
function Get-CloudflareSignals {
    param($Response)
    $server = Get-Header $Response.Headers 'Server'
    $ray = Get-Header $Response.Headers 'CF-Ray'
    $cache = Get-Header $Response.Headers 'CF-Cache-Status'
    $mitigated = Get-Header $Response.Headers 'CF-Mitigated'
    $cookie = Get-Header $Response.Headers 'Set-Cookie'
    $signals = [System.Collections.Generic.List[string]]::new()
    if ($server -match '(?i)(^|[,\s])cloudflare([,\s/]|$)') { $signals.Add('Server: cloudflare') }
    if ($ray) { $signals.Add('CF-Ray') }
    if ($cache) { $signals.Add('CF-Cache-Status') }
    if ($mitigated) { $signals.Add('CF-Mitigated') }
    if ($cookie -match '(?i)(?:^|[,;\s])(?:__cf_bm|cf_clearance|__cflb)=') { $signals.Add('Cloudflare cookie') }
    $status = if ($signals.Count -gt 0) { 'Confirmed' }
        elseif ($null -ne $Response.Status) { 'HTTP Proxy Not Observed' }
        else { 'Inconclusive' }
    return [pscustomobject]@{
        Assessment=$status; Indicators=($signals -join '; '); Server=$server
        CfRay=$ray; CfCacheStatus=$cache; CfMitigated=$mitigated
    }
}
function Get-EndpointCategory {
    param([string]$HostName)
    if ($HostName -match '^(?i:msoid)\.') { return 'Identity DNS service (msoid)' }
    if ($HostName -match '^(?i:enterpriseenrollment)\.') { return 'Device enrollment DNS service' }
    return 'Web endpoint candidate'
}
function Get-FailureCategory {
    param([string]$ErrorText)
    if (-not $ErrorText) { return '' }
    if ($ErrorText -match '(?i)no such host|name or service not known|nodename nor servname|host is unknown') { return 'DNS resolution failure' }
    if ($ErrorText -match '(?i)certificate|remote certificate|trust relationship|authenticationexception') { return 'TLS certificate or authentication failure' }
    if ($ErrorText -match '(?i)SSL connection|TLS|handshake') { return 'TLS handshake failure' }
    if ($ErrorText -match '(?i)timed out|timeout|canceled') { return 'Timeout' }
    if ($ErrorText -match '(?i)connection refused|actively refused') { return 'Connection refused' }
    if ($ErrorText -match '(?i)connection reset|forcibly closed') { return 'Connection reset' }
    return 'HTTP transport failure'
}
function Get-CombinedAssessment {
    param([string]$HttpAssessment,[string]$DnsAssessment,[string]$Category)
    if ($Category -ne 'Web endpoint candidate' -and $HttpAssessment -eq 'Not Tested') {
        return 'Not Applicable - DNS service endpoint'
    }
    if ($HttpAssessment -eq 'Confirmed') { return 'Confirmed Cloudflare HTTP traversal' }
    if ($HttpAssessment -eq 'HTTP Proxy Not Observed' -and $DnsAssessment -eq 'Cloudflare NS observed') {
        return 'DNS-only candidate - Cloudflare HTTP proxy not observed'
    }
    if ($HttpAssessment -eq 'HTTP Proxy Not Observed') { return 'Cloudflare HTTP proxy not observed' }
    return 'Inconclusive - no HTTP response'
}
function Get-DnsEvidence {
    param([string]$HostName)
    $result = [ordered]@{ Addresses=''; Nameservers=''; CloudflareDns='Unknown'; Error='' }
    try {
        $addresses = @([Net.Dns]::GetHostAddresses($HostName) | ForEach-Object IPAddressToString | Sort-Object -Unique)
        $result.Addresses = $addresses -join '; '
    } catch { $result.Error = "Address lookup: $($_.Exception.Message)" }
    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        try {
            # Ascend from hostname to parent zones until authoritative NS records are found.
            $parts = $HostName.Split('.')
            for ($i=0; $i -lt ($parts.Length - 1); $i++) {
                $zone = ($parts[$i..($parts.Length-1)] -join '.')
                $ns = @(Resolve-DnsName -Name $zone -Type NS -DnsOnly -ErrorAction Stop |
                    Where-Object { $_.Type -eq 'NS' -and $_.NameHost } |
                    ForEach-Object { ([string]$_.NameHost).TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
                if ($ns.Count -gt 0) {
                    $result.Nameservers = $ns -join '; '
                    $cfNs = @($ns | Where-Object { $_ -match '(^|\.)ns\.cloudflare\.com$' }).Count
                    $result.CloudflareDns = if ($cfNs -eq $ns.Count) { 'Cloudflare NS observed' }
                        elseif ($cfNs -gt 0) { 'Mixed NS (review)' }
                        else { 'Other NS observed' }
                    break
                }
            }
        } catch { $result.Error = (@($result.Error, "NS lookup: $($_.Exception.Message)") | Where-Object { $_ }) -join '; ' }
    }
    return [pscustomobject]$result
}

Show-Banner
Write-Status 'Mode: public HTTPS initial hop, no redirects followed, no origin-IP probing.' Step
Write-Status 'Cloudflare traversal, DNS association, and WAF enforcement are separate questions.' Info
$inputRows = @(Import-Csv -LiteralPath $InputFile)
if ($inputRows.Count -eq 0) { throw 'Input CSV has no data rows.' }
$headers = @($inputRows[0].PSObject.Properties.Name)
$targetColumn = @('Hostname','Host','FQDN','Domain','URL','Asset Name','Asset') | Where-Object { $headers -contains $_ } | Select-Object -First 1
if (-not $targetColumn) { throw "CSV must have a hostname column. Found: $($headers -join ', ')" }
$ipColumn = @('IP Address','IPAddress','IP','IPs') | Where-Object { $headers -contains $_ } | Select-Object -First 1
Write-Status "CSV rows=$($inputRows.Count) | Hostname column=$targetColumn | Inventory IP column=$(if ($ipColumn) { $ipColumn } else { 'none' })" Good
$targets = [System.Collections.Generic.List[object]]::new()
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$invalid = 0
foreach ($row in $inputRows) {
    $raw = Get-Value $row $targetColumn
    $hostName = Get-Hostname $raw
    if (-not $hostName) {
        $invalid++
        Write-Status "Skipping invalid hostname: $raw" Warn
        continue
    }
    if ($seen.Add($hostName)) {
        $targets.Add([pscustomobject]@{ Host=$hostName; InventoryIP=if ($ipColumn) { Get-Value $row $ipColumn } else { '' } })
    }
}
if ($targets.Count -eq 0) { throw 'No valid hostnames found in input CSV.' }
Write-Status "Unique hostnames=$($targets.Count) | Invalid rows=$invalid | Duplicate rows=$($inputRows.Count-$targets.Count-$invalid)" Good
$results = [System.Collections.Generic.List[object]]::new()
$i = 0
foreach ($target in $targets) {
    $i++
    $hostName = $target.Host
    Write-Host ''
    Write-Status "[$i/$($targets.Count)] Checking $hostName" Step
    $dns = [pscustomobject]@{ Addresses=''; Nameservers=''; CloudflareDns='Not Tested'; Error='' }
    if (-not $SkipDns) {
        Write-Status "  DNS: resolving $hostName and authoritative NS" Info
        $dns = Get-DnsEvidence $hostName
        Write-Status "  DNS addresses: $(if ($dns.Addresses) { $dns.Addresses } else { 'unresolved' })" Info
        Write-Status "  DNS NS: $(if ($dns.Nameservers) { $dns.Nameservers } else { 'unavailable' }) | $($dns.CloudflareDns)" Info
    }
    $category = Get-EndpointCategory $hostName
    $response = [pscustomobject]@{ Url=''; Status=$null; Headers=@{}; Redirect=''; Error=''; ElapsedMs=0 }
    $cf = [pscustomobject]@{ Assessment='Not Tested'; Indicators=''; Server=''; CfRay=''; CfCacheStatus=''; CfMitigated='' }
    if ($category -ne 'Web endpoint candidate' -and -not $IncludeServiceEndpoints) {
        Write-Status "  ${category}: DNS-only classification; generic HTTPS homepage test skipped" Warn
    }
    else {
        $url = "https://$hostName/"
        Write-Status "  HTTP: GET $url (headers only, no redirects)" Info
        $response = Invoke-PublicRequest $url
        if ($null -eq $response.Status -and $IncludeHttpFallback) {
            $url = "http://$hostName/"
            Write-Status "  HTTPS unavailable: trying HTTP $url" Warn
            $response = Invoke-PublicRequest $url
        }
        $cf = Get-CloudflareSignals $response
        $level = if ($cf.Assessment -eq 'Confirmed') { 'Good' } elseif ($cf.Assessment -eq 'HTTP Proxy Not Observed') { 'Warn' } else { 'Bad' }
        Write-Status "  Response: $(if ($null -ne $response.Status) { "HTTP $($response.Status)" } else { 'No HTTP response' }) | $($response.ElapsedMs) ms" Info
        if ($response.Redirect) { Write-Status "  Redirect recorded, NOT followed: $($response.Redirect)" Warn }
        Write-Status "  Cloudflare public path: $($cf.Assessment)" $level
        Write-Status "  Signals: $(if ($cf.Indicators) { $cf.Indicators } else { 'none observed' })" Info
        Write-Status "  Server=$($cf.Server) | CF-Ray=$($cf.CfRay) | CF-Cache-Status=$($cf.CfCacheStatus)" Info
        if ($response.Error) { Write-Status "  Failure: $(Get-FailureCategory $response.Error) | $($response.Error)" Warn }
    }
    $combined = Get-CombinedAssessment -HttpAssessment $cf.Assessment -DnsAssessment $dns.CloudflareDns -Category $category
    Write-Status "  Overall: $combined | WAF=Not Verified" $(if ($cf.Assessment -eq 'Confirmed') { 'Good' } else { 'Info' })
    $results.Add([pscustomobject][ordered]@{
        CheckedAtUtc=[DateTime]::UtcNow.ToString('o'); Hostname=$hostName
        InventoryIP=$target.InventoryIP; ResolvedIPs=$dns.Addresses; NameServers=$dns.Nameservers
        EndpointCategory=$category; CloudflareDns=$dns.CloudflareDns
        CloudflarePublicPath=$cf.Assessment; CloudflareAssessment=$combined
        CloudflareIndicators=$cf.Indicators; WafEnforcement='Not Verified'
        DirectOriginReachability='Not Tested'; TestedURL=$response.Url; HttpStatus=$response.Status
        RedirectNotFollowed=$response.Redirect; ServerHeader=$cf.Server; CfRay=$cf.CfRay
        CfCacheStatus=$cf.CfCacheStatus; CfMitigated=$cf.CfMitigated
        ElapsedMs=$response.ElapsedMs; HttpFailureCategory=(Get-FailureCategory $response.Error)
        HttpError=$response.Error; DnsError=$dns.Error
    })
    if ($DelayMilliseconds -gt 0 -and $i -lt $targets.Count) { Start-Sleep -Milliseconds $DelayMilliseconds }
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$csvPath = Join-Path $OutputDirectory "VerifyCF-Results-$stamp.csv"
$jsonPath = Join-Path $OutputDirectory "VerifyCF-Results-$stamp.json"
$results.ToArray() | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding utf8
ConvertTo-Json -InputObject $results.ToArray() -Depth 5 | Set-Content -LiteralPath $jsonPath -Encoding utf8
$confirmed = @($results | Where-Object { $_.CloudflarePublicPath -eq 'Confirmed' }).Count
$notObserved = @($results | Where-Object { $_.CloudflarePublicPath -eq 'HTTP Proxy Not Observed' }).Count
$dnsOnlyCandidates = @($results | Where-Object { $_.CloudflareAssessment -like 'DNS-only candidate*' }).Count
$inconclusive = @($results | Where-Object { $_.CloudflarePublicPath -eq 'Inconclusive' }).Count
$serviceSkipped = @($results | Where-Object { $_.CloudflareAssessment -eq 'Not Applicable - DNS service endpoint' }).Count
Write-Host ''
Write-Status "COMPLETE | Targets=$($results.Count) | CF confirmed=$confirmed | HTTP proxy not observed=$notObserved | Inconclusive=$inconclusive" Good
Write-Status "Cloudflare DNS-only candidates=$dnsOnlyCandidates | Identity/enrollment endpoints skipped=$serviceSkipped" Info
Write-Status "CSV: $csvPath" Good
Write-Status "JSON: $jsonPath" Good
Write-Status 'HTTP proxy not observed is not proof of no WAF; WAF enforcement and direct-origin reachability were not tested.' Warn
