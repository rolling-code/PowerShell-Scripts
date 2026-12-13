#requires -Version 7.2
<#
.SYNOPSIS
    Enriches CVEs from a single asset CSV or a legacy text list with current CISA KEV, FIRST EPSS, and NVD evidence.
.DESCRIPTION
    Downloads the latest CISA Known Exploited Vulnerabilities JSON catalog and the current
    FIRST EPSS daily CSV, validates and deduplicates CVE identifiers from the input, retrieves
    NVD CVSS and description data, and exports evidence-focused CSV, JSON, and Excel reports.

    Preferred: -ContextCsvPath alone supplies CVE, Asset, and AssetExposure.
    Additional evidence columns are optional and default to Unknown. CSV help rows
    beginning with # in the CVE column are ignored. Legacy TXT remains optional.
    Supports multiple asset rows per CVE and enumerated exposure tiers: Internet,
    VPNRestricted, Internal, Isolated, and Unknown. Exposure scores are relative triage
    indicators, not proof that a host is vulnerable. RiskScoreFactors explains each score.
    Threat intelligence is kept separate from applicability and business context. Optional
    asset-context CSV input can supply presence, version, exposure, reachability, prerequisites,
    compensating controls, and criticality. Missing context remains Unknown and is never invented.

    This product uses data from the NVD API but is not endorsed or certified by the NVD.
.VERSION
    2.6.0
#>
[CmdletBinding()]
param(
    [string]$CveListPath,

    [string]$ContextCsvPath,
    [ValidateSet('Internet','VPNRestricted','Internal','Isolated','Unknown')]
    [string]$AssetExposure,
    [string]$AssetName,

    [string]$OutputDirectory = (Join-Path $PWD ('CveRiskAssessment-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),

    [string]$CacheDirectory = (Join-Path $env:LOCALAPPDATA 'CveRiskAssessment\Cache'),

    [ValidateRange(0, 168)]
    [int]$MaximumCacheAgeHours = 24,

    [string]$NvdApiKey = $env:NVD_API_KEY,

    [switch]$SkipNvd,
    [switch]$DoNotInstallMissingModules,
    [switch]$ForceFeedRefresh
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptVersion = '2.6.0'
$MaximumContextualRiskScore = 22
$ExposurePoints = [ordered]@{
    Internet = 6
    VPNRestricted = 3
    Internal = 2
    Isolated = 0
    Unknown = 0
}
$StartedUtc = [datetime]::UtcNow
$UserAgent = "Invoke-CveRiskAssessment/$ScriptVersion"
$KevUri = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
$EpssUri = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
$NvdBaseUri = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
$SourceUrls = [ordered]@{
    CisaKev = $KevUri
    FirstEpss = $EpssUri
    NvdCveApi = $NvdBaseUri
}
$Errors = [System.Collections.Generic.List[object]]::new()

function Write-Stage { param([string]$Message) Write-Host ('[{0}] [STEP] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Cyan }
function Write-InfoMessage { param([string]$Message) Write-Host ('[{0}] [INFO] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Gray }
function Write-Pass { param([string]$Message) Write-Host ('[{0}] [PASS] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Green }
function Write-WarnMessage { param([string]$Message) Write-Host ('[{0}] [WARN] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Yellow }
function Write-Fail { param([string]$Message) Write-Host ('[{0}] [FAIL] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Red }

function Get-SafeProperty {
    param([AllowNull()]$InputObject, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $InputObject) { return $null }
    $Property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $Property) { return $null }
    return $Property.Value
}

function Get-InputFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    # Open with shared read/write/delete access to tolerate spreadsheet editors.
    # If the editor holds an exclusive lock, do not abort a completed assessment.
    for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
        $Stream = $null
        $Algorithm = $null
        try {
            $Resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
            $Stream = [System.IO.FileStream]::new(
                $Resolved,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
            )
            $Algorithm = [System.Security.Cryptography.SHA256]::Create()
            $Digest = $Algorithm.ComputeHash($Stream)
            return [Convert]::ToHexString($Digest)
        }
        catch [System.IO.IOException] {
            if ($Attempt -lt 3) { Start-Sleep -Milliseconds 300 }
            else {
                Write-Warning "Input CSV SHA-256 unavailable (file locked). Assessment will continue; close the CSV editor to restore hash evidence. $($_.Exception.Message)"
                return $null
            }
        }
        catch [System.UnauthorizedAccessException] {
            Write-Warning "Input CSV SHA-256 unavailable (access denied). Assessment will continue. $($_.Exception.Message)"
            return $null
        }
        finally {
            if ($null -ne $Algorithm) { $Algorithm.Dispose() }
            if ($null -ne $Stream) { $Stream.Dispose() }
        }
    }
}

function Add-CollectionError {
    param([string]$Stage, [string]$CveId, [string]$Message)
    $Errors.Add([pscustomobject]@{
        TimestampUtc = [datetime]::UtcNow.ToString('o')
        Stage = $Stage
        CveId = $CveId
        Message = $Message
    })
}

function Ensure-Module {
    param([Parameter(Mandatory)][string]$Name)
    if (-not (Get-Module -ListAvailable -Name $Name)) {
        if ($DoNotInstallMissingModules) { throw "Required module '$Name' is not installed." }
        Write-WarnMessage "Installing missing module '$Name' for the current user."
        Install-Module -Name $Name -Scope CurrentUser -Force -AllowClobber
    }
    Import-Module $Name -ErrorAction Stop
}

function Test-CacheFresh {
    param([Parameter(Mandatory)][string]$Path)
    if ($ForceFeedRefresh -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $Age = [datetime]::UtcNow - (Get-Item -LiteralPath $Path).LastWriteTimeUtc
    return $Age.TotalHours -le $MaximumCacheAgeHours
}

function Save-RemoteFile {
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)][string]$Label)
    if (Test-CacheFresh -Path $Destination) {
        Write-Pass "$Label cache is current: $Destination"
        return
    }
    Write-InfoMessage "Downloading $Label from $Uri"
    $TemporaryPath = "$Destination.download"
    Invoke-WebRequest -Uri $Uri -OutFile $TemporaryPath -UserAgent $UserAgent -MaximumRedirection 10
    if (-not (Test-Path -LiteralPath $TemporaryPath) -or (Get-Item -LiteralPath $TemporaryPath).Length -eq 0) {
        throw "$Label download was empty."
    }
    Move-Item -LiteralPath $TemporaryPath -Destination $Destination -Force
    Write-Pass "$Label downloaded: $Destination"
}

function Expand-GzipFile {
    param([Parameter(Mandatory)][string]$SourcePath, [Parameter(Mandatory)][string]$DestinationPath)
    $InputStream = [System.IO.File]::OpenRead($SourcePath)
    try {
        $GzipStream = [System.IO.Compression.GzipStream]::new($InputStream, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $OutputStream = [System.IO.File]::Create($DestinationPath)
            try { $GzipStream.CopyTo($OutputStream) }
            finally { $OutputStream.Dispose() }
        }
        finally { $GzipStream.Dispose() }
    }
    finally { $InputStream.Dispose() }
}

function Get-EnglishDescription {
    param($CveObject)
    foreach ($Description in @(Get-SafeProperty $CveObject 'descriptions')) {
        if ([string](Get-SafeProperty $Description 'lang') -eq 'en') { return [string](Get-SafeProperty $Description 'value') }
    }
    return ''
}

function Get-PrimaryCvss {
    param($Metrics)
    $Candidates = @(
        @{ Name='cvssMetricV40'; Version='4.0' },
        @{ Name='cvssMetricV31'; Version='3.1' },
        @{ Name='cvssMetricV30'; Version='3.0' },
        @{ Name='cvssMetricV2'; Version='2.0' }
    )
    foreach ($Candidate in $Candidates) {
        $Entries = @(Get-SafeProperty $Metrics $Candidate.Name)
        if ($Entries.Count -eq 0) { continue }
        $Preferred = @($Entries | Where-Object { [string](Get-SafeProperty $_ 'type') -eq 'Primary' } | Select-Object -First 1)
        $Entry = if ($Preferred.Count -gt 0) { $Preferred[0] } else { $Entries[0] }
        $CvssData = Get-SafeProperty $Entry 'cvssData'
        if ($null -eq $CvssData) { continue }
        return [pscustomobject]@{
            Version = $Candidate.Version
            BaseScore = Get-SafeProperty $CvssData 'baseScore'
            Severity = Get-SafeProperty $CvssData 'baseSeverity'
            Vector = Get-SafeProperty $CvssData 'vectorString'
            Source = Get-SafeProperty $Entry 'source'
        }
    }
    return [pscustomobject]@{ Version=''; BaseScore=$null; Severity=''; Vector=''; Source='' }
}

function Get-NvdEvidence {
    param([Parameter(Mandatory)][string]$CveId, [Parameter(Mandatory)][int]$Position, [Parameter(Mandatory)][int]$Total)
    if ($SkipNvd) { return $null }
    Write-InfoMessage "[$Position/$Total] Retrieving NVD record for $CveId"
    $Headers = @{ 'User-Agent' = $UserAgent }
    if (-not [string]::IsNullOrWhiteSpace($NvdApiKey)) { $Headers.apiKey = $NvdApiKey }
    $Uri = "${NvdBaseUri}?cveId=$([uri]::EscapeDataString($CveId))"
    try {
        $Response = Invoke-RestMethod -Method Get -Uri $Uri -Headers $Headers -MaximumRetryCount 3 -RetryIntervalSec 2
        $Vulnerabilities = @(Get-SafeProperty $Response 'vulnerabilities')
        if ($Vulnerabilities.Count -eq 0) { return $null }
        return Get-SafeProperty $Vulnerabilities[0] 'cve'
    }
    catch {
        Add-CollectionError -Stage 'NVD' -CveId $CveId -Message $_.Exception.Message
        Write-WarnMessage "NVD lookup failed for $CveId; continuing."
        return $null
    }
    finally {
        if ($Position -lt $Total) {
            $Delay = if ([string]::IsNullOrWhiteSpace($NvdApiKey)) { 6.1 } else { 0.7 }
            Start-Sleep -Milliseconds ([int]($Delay * 1000))
        }
    }
}

function Normalize-ContextValue {
    param([AllowNull()]$Value, [string[]]$Allowed, [string]$Default='Unknown')
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $Default }
    foreach ($Candidate in $Allowed) {
        if ([string]$Value -ieq $Candidate) { return $Candidate }
    }
    return $Default
}

function Get-ContextsForCve {
    param([string]$CveId, [hashtable]$ContextMap)
    if ($ContextMap.ContainsKey($CveId)) { return @($ContextMap[$CveId].ToArray()) }
    return @()
}
function Get-ExposureAssessment {
    param([string]$Exposure, [string]$Applicability)
    $Definition = switch ($Exposure) {
        'Internet'      { @{ Points=6; Tier='E1_PUBLIC'; Path='Publicly exposed (operator asserted)' } }
        'VPNRestricted' { @{ Points=3; Tier='E2_VPN_RESTRICTED'; Path='VPN restricted (operator asserted; verify pre-auth boundary)' } }
        'Internal'      { @{ Points=2; Tier='E3_INTERNAL'; Path='Internal network (operator asserted)' } }
        'Isolated'      { @{ Points=0; Tier='E4_ISOLATED'; Path='Isolated (operator asserted; verify segmentation)' } }
        default         { @{ Points=0; Tier='E0_UNKNOWN'; Path='Exposure unknown' } }
    }
    $Qualification = if ($Applicability -eq 'Confirmed') { 'CONFIRMED_APPLICABILITY' }
        elseif ($Applicability -eq 'NotConfirmed') { 'NOT_CONFIRMED' }
        else { 'APPLICABILITY_UNVERIFIED' }
    return [pscustomobject]@{
        ExposurePoints = [int]$Definition.Points
        ExposureTier = [string]$Definition.Tier
        ExposureRationale = [string]$Definition.Path
        ExposureQualification = $Qualification
    }
}
function Get-ApplicabilityDisposition {
    param([string]$ComponentPresence, [string]$AffectedVersion, [string]$Reachability, [string]$ExploitPrerequisites)
    if ($ComponentPresence -eq 'NotDetected' -or $AffectedVersion -eq 'NotConfirmed' -or $Reachability -eq 'NotReachable' -or $ExploitPrerequisites -eq 'NotMet') { return 'NotConfirmed' }
    if ($ComponentPresence -eq 'Confirmed' -and $AffectedVersion -eq 'Confirmed' -and $Reachability -eq 'Confirmed' -and $ExploitPrerequisites -eq 'Met') { return 'Confirmed' }
    if (($ComponentPresence -eq 'Confirmed' -or $AffectedVersion -eq 'Confirmed') -and $Reachability -ne 'NotReachable') { return 'LikelyOrProbable' }
    return 'Inconclusive'
}

function Get-ContextualPriority {
    param(
        [bool]$IsKev,
        [AllowNull()][Nullable[double]]$Epss,
        [AllowNull()][Nullable[double]]$Percentile,
        [AllowNull()][Nullable[double]]$CvssBaseScore,
        [string]$CvssSeverity,
        [string]$Applicability,
        [string]$AssetExposure,
        [string]$CompensatingControls,
        [string]$BusinessCriticality
    )
    $Factors = [System.Collections.Generic.List[string]]::new()
    $Score = 0
    if ($IsKev) { $Score += 5; $Factors.Add('CISA_KEV:+5') }
    if ($null -ne $Epss) {
        $Points = if ($Epss -ge 0.50) { 4 } elseif ($Epss -ge 0.10) { 3 } elseif ($Epss -ge 0.02) { 2 } elseif ($Epss -ge 0.005) { 1 } else { 0 }
        $Score += $Points
        if ($Points -gt 0) { $Factors.Add("EPSS:+$Points") }
    }
    if ($null -ne $Percentile -and $Percentile -ge 0.95) { $Score++; $Factors.Add('EPSS_PERCENTILE:+1') }
    if ($Applicability -eq 'Confirmed') { $Score += 4; $Factors.Add('APPLICABILITY:+4') }
    elseif ($Applicability -eq 'LikelyOrProbable') { $Score += 2; $Factors.Add('APPLICABILITY:+2') }
    $Exposure = Get-ExposureAssessment -Exposure $AssetExposure -Applicability $Applicability
    $Score += $Exposure.ExposurePoints
    $Factors.Add("EXPOSURE_$($Exposure.ExposureTier):+$($Exposure.ExposurePoints)")
    if ($BusinessCriticality -eq 'Critical') { $Score += 2; $Factors.Add('BUSINESS_CRITICAL:+2') }
    elseif ($BusinessCriticality -eq 'High') { $Score++; $Factors.Add('BUSINESS_HIGH:+1') }
    if ($CompensatingControls -eq 'Strong') { $Score -= 2; $Factors.Add('CONTROLS_STRONG:-2') }
    elseif ($CompensatingControls -eq 'Partial') { $Score--; $Factors.Add('CONTROLS_PARTIAL:-1') }
    $HasP2Signal = $IsKev -or ($null -ne $Epss -and $Epss -ge 0.10) -or
        ($null -ne $CvssBaseScore -and $CvssBaseScore -ge 7.0) -or
        ($CvssSeverity -in @('HIGH','CRITICAL')) -or ($BusinessCriticality -in @('High','Critical'))
    $HasP1Signal = $IsKev -and (($null -ne $CvssBaseScore -and $CvssBaseScore -ge 9.0) -or
        ($CvssSeverity -eq 'CRITICAL') -or ($BusinessCriticality -eq 'Critical'))
    $Priority = if ($Applicability -eq 'NotConfirmed') { 'DEPRIORITIZE_PENDING_NEW_EVIDENCE' }
        elseif ($Applicability -eq 'Inconclusive') {
            if ($IsKev -or $Score -ge 7) { 'VALIDATE_URGENTLY' } else { 'VALIDATE' }
        }
        elseif ($Score -ge 15 -and $HasP1Signal) { 'P1_CRITICAL' }
        elseif ($Score -ge 9 -and $HasP2Signal) { 'P2_HIGH' }
        elseif ($Score -ge 5) { 'P3_MEDIUM' }
        else { 'P4_LOW' }
    # This is an exposure-relative triage signal, NOT a claim of confirmed exploitability.
    $ExposureRisk = switch ($AssetExposure) {
        'Internet' { 'VERY_HIGH_PUBLIC_EXPOSURE' }
        'VPNRestricted' { 'ELEVATED_VPN_RESTRICTED' }
        'Internal' { 'MODERATE_INTERNAL_EXPOSURE' }
        'Isolated' { 'LOWER_ISOLATED_EXPOSURE' }
        default { 'UNKNOWN_EXPOSURE' }
    }
    return [pscustomobject]@{
        Priority = $Priority
        RiskScore = $Score
        ScoreFactors = ($Factors -join '; ')
        ExposureRisk = $ExposureRisk
        ExposureTier = $Exposure.ExposureTier
        ExposureRationale = $Exposure.ExposureRationale
        ExposureQualification = $Exposure.ExposureQualification
    }
}
Write-Host ''
Write-Host '============================================================' -ForegroundColor DarkCyan
Write-Host ' CVE Evidence and Risk Assessment' -ForegroundColor White
Write-Host " Version: $ScriptVersion" -ForegroundColor White
Write-Host ' Mode: READ-ONLY ENRICHMENT' -ForegroundColor Green
Write-Host '============================================================' -ForegroundColor DarkCyan
Write-Host ' CSV INPUT: Required columns are CVE, Asset, AssetExposure.' -ForegroundColor Cyan
Write-Host ' Asset = identifier only. AssetExposure = relative exposure score.' -ForegroundColor Cyan
Write-Host ' Additional evidence columns are optional; missing evidence remains Unknown.' -ForegroundColor Yellow
Write-Host ' Help rows starting with # in the CVE column are ignored.' -ForegroundColor Cyan
Write-Host ' AssetExposure allowed values (relative score contribution):' -ForegroundColor Cyan
foreach ($ExposureName in $ExposurePoints.Keys) {
    Write-Host ('   {0,-15} +{1}' -f $ExposureName, $ExposurePoints[$ExposureName]) -ForegroundColor White
}
Write-Host (' ContextualRiskScore: value/{0} (relative points; not a probability)' -f $MaximumContextualRiskScore) -ForegroundColor Cyan
Write-Host ' Unknown means unverified, not safe. Exposure values are operator asserted.' -ForegroundColor Yellow
Write-Host ''
Write-InfoMessage "Identity: $([Environment]::UserDomainName)\$([Environment]::UserName)"
Write-InfoMessage "Computer: $env:COMPUTERNAME"
if (-not [string]::IsNullOrWhiteSpace($CveListPath) -and -not [string]::IsNullOrWhiteSpace($ContextCsvPath)) {
    throw 'Supply only one input file: -ContextCsvPath (CSV) or -CveListPath (TXT).'
}
if ([string]::IsNullOrWhiteSpace($CveListPath) -and [string]::IsNullOrWhiteSpace($ContextCsvPath)) {
    throw 'Specify -ContextCsvPath (recommended single CSV input) or -CveListPath (legacy TXT input).'
}
$InputPath = if (-not [string]::IsNullOrWhiteSpace($ContextCsvPath)) { $ContextCsvPath } else { $CveListPath }
if (-not (Test-Path -LiteralPath $InputPath -PathType Leaf)) { throw "Input file was not found: $InputPath" }
Write-InfoMessage "Input file: $InputPath"
Write-InfoMessage 'CSV: CVE identifies the vulnerability; Asset names the host; AssetExposure sets exposure points.' 
Write-InfoMessage 'No asset, vulnerability, ticket, or remote system will be modified.'

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $CacheDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$CacheDirectory = (Resolve-Path -LiteralPath $CacheDirectory).Path

Write-Stage 'Reading and validating CVE input.'
$ValidCves = [System.Collections.Generic.List[string]]::new()
$InvalidLines = [System.Collections.Generic.List[object]]::new()
$ContextMap = @{}
if (-not [string]::IsNullOrWhiteSpace($ContextCsvPath)) {
    Write-Stage 'Loading asset context from the CSV input.'
    $Rows = @(Import-Csv -LiteralPath $ContextCsvPath)
    if ($Rows.Count -eq 0) { throw 'The input CSV contains no data rows.' }
    $Headers = @($Rows[0].PSObject.Properties.Name)
    foreach ($RequiredColumn in @('CVE','Asset','AssetExposure')) {
        if ($RequiredColumn -notin $Headers) { throw "CSV missing required column: $RequiredColumn" }
    }
    $LineNumber = 1
    $RowsLoaded = 0
    foreach ($Row in $Rows) {
        $LineNumber++
        $ContextCve = ([string](Get-SafeProperty $Row 'CVE')).Trim().ToUpperInvariant()
        if ($ContextCve.StartsWith('#')) { continue }
        $AssetId = ([string](Get-SafeProperty $Row 'Asset')).Trim()
        $RawExposure = ([string](Get-SafeProperty $Row 'AssetExposure')).Trim()
        if ($ContextCve -notmatch '^CVE-\d{4}-\d{4,}$') {
            $InvalidLines.Add([pscustomobject]@{ LineNumber=$LineNumber; Input=$ContextCve; Reason='Invalid CVE identifier format' })
            continue
        }
        if ([string]::IsNullOrWhiteSpace($AssetId)) {
            $InvalidLines.Add([pscustomobject]@{ LineNumber=$LineNumber; Input=$ContextCve; Reason='Missing Asset identifier' })
            continue
        }
        if ($RawExposure -notin @('Internet','VPNRestricted','Internal','Isolated','Unknown')) {
            $InvalidLines.Add([pscustomobject]@{ LineNumber=$LineNumber; Input=$ContextCve; Reason="Invalid AssetExposure '$RawExposure'" })
            continue
        }
        if (-not $ContextMap.ContainsKey($ContextCve)) { $ContextMap[$ContextCve] = [System.Collections.Generic.List[object]]::new() }
        $ContextMap[$ContextCve].Add($Row)
        $ValidCves.Add($ContextCve)
        $RowsLoaded++
    }
    Write-Pass "Valid CSV asset rows: $RowsLoaded"
    Write-InfoMessage "Exposure is read from the CSV AssetExposure column (not the Asset column)."
} else {
    $RawLines = @(Get-Content -LiteralPath $CveListPath)
    $LineNumber = 0
    foreach ($Line in $RawLines) {
        $LineNumber++
        $Trimmed = ([string]$Line).Trim()
        if ([string]::IsNullOrWhiteSpace($Trimmed) -or $Trimmed.StartsWith('#')) { continue }
        $Candidate = (($Trimmed -split '[,|;\s]')[0]).ToUpperInvariant()
        if ($Candidate -match '^CVE-\d{4}-\d{4,}$') { $ValidCves.Add($Candidate) }
        else { $InvalidLines.Add([pscustomobject]@{ LineNumber=$LineNumber; Input=$Trimmed; Reason='Invalid CVE identifier format' }) }
    }
    $TemplatePath = Join-Path $OutputDirectory 'Asset-Context-Template.csv'
    @(
        [pscustomobject]@{ CVE='CVE-2026-142748'; Asset='example-public-iis'; AssetExposure='Internet' },
        [pscustomobject]@{ CVE='# AssetExposure allowed values (relative score contribution):'; Asset=''; AssetExposure='' },
        [pscustomobject]@{ CVE='# Internet'; Asset=''; AssetExposure='+6' },
        [pscustomobject]@{ CVE='# VPNRestricted'; Asset=''; AssetExposure='+3' },
        [pscustomobject]@{ CVE='# Internal'; Asset=''; AssetExposure='+2' },
        [pscustomobject]@{ CVE='# Isolated'; Asset=''; AssetExposure='+0' },
        [pscustomobject]@{ CVE='# Unknown'; Asset=''; AssetExposure='+0' }
    ) | Export-Csv -LiteralPath $TemplatePath -NoTypeInformation -Encoding utf8
    Write-InfoMessage "TXT-only mode: context template created: $TemplatePath"
}
$Cves = @($ValidCves | Sort-Object -Unique)
if ($Cves.Count -eq 0) { throw 'No valid CVE identifiers were found in the input file.' }
Write-Pass "Valid unique CVEs: $($Cves.Count)"
if ($InvalidLines.Count -gt 0) { Write-Warning "$($InvalidLines.Count) invalid input row(s) excluded and recorded in the output." }
if ($PSBoundParameters.ContainsKey('AssetExposure') -and $ContextMap.Count -gt 0) {
    throw 'Do not combine -AssetExposure with -ContextCsvPath. Specify exposure per asset in the CSV.'
}
if ($PSBoundParameters.ContainsKey('AssetName') -and $ContextMap.Count -gt 0) {
    throw 'Do not combine -AssetName with -ContextCsvPath. Specify asset names in the CSV.'
}
Write-Stage 'Downloading or reusing authoritative threat-intelligence feeds.'
$KevPath = Join-Path $CacheDirectory 'known_exploited_vulnerabilities.json'
$EpssGzipPath = Join-Path $CacheDirectory 'epss_scores-current.csv.gz'
$EpssCsvPath = Join-Path $CacheDirectory 'epss_scores-current.csv'
Save-RemoteFile -Uri $KevUri -Destination $KevPath -Label 'CISA KEV JSON catalog'
Save-RemoteFile -Uri $EpssUri -Destination $EpssGzipPath -Label 'FIRST EPSS daily CSV'
$EpssCsvExists = Test-Path -LiteralPath $EpssCsvPath -PathType Leaf
$EpssCsvIsOlder = if ($EpssCsvExists) {
    (Get-Item -LiteralPath $EpssGzipPath).LastWriteTimeUtc -gt (Get-Item -LiteralPath $EpssCsvPath).LastWriteTimeUtc
} else {
    $true
}
if ($ForceFeedRefresh -or -not $EpssCsvExists -or $EpssCsvIsOlder) {
    Write-InfoMessage 'Decompressing EPSS CSV.'
    Expand-GzipFile -SourcePath $EpssGzipPath -DestinationPath $EpssCsvPath
}

Write-Stage 'Loading CISA KEV and FIRST EPSS evidence.'
$KevDocument = Get-Content -LiteralPath $KevPath -Raw | ConvertFrom-Json
$KevEntries = @(Get-SafeProperty $KevDocument 'vulnerabilities')
$KevByCve = @{}
foreach ($Entry in $KevEntries) { $KevByCve[[string](Get-SafeProperty $Entry 'cveID')] = $Entry }

# FIRST's daily EPSS file begins with a metadata comment before the CSV header.
# Remove comment and blank lines before parsing so cve, epss, and percentile map correctly.
$EpssDataLines = @(Get-Content -LiteralPath $EpssCsvPath | Where-Object {
    -not [string]::IsNullOrWhiteSpace($_) -and -not $_.StartsWith('#')
})
if ($EpssDataLines.Count -lt 2) { throw 'The FIRST EPSS CSV did not contain a header and data rows.' }
$EpssRows = @($EpssDataLines | ConvertFrom-Csv)
$EpssByCve = @{}
foreach ($Entry in $EpssRows) {
    $Id = [string](Get-SafeProperty $Entry 'cve')
    if (-not [string]::IsNullOrWhiteSpace($Id)) { $EpssByCve[$Id] = $Entry }
}
Write-Pass "KEV entries loaded: $($KevByCve.Count)"
Write-Pass "EPSS entries loaded: $($EpssByCve.Count)"

$Results = [System.Collections.Generic.List[object]]::new()
$Index = 0
foreach ($CveId in $Cves) {
    $Index++
    $Percent = [math]::Round(($Index / $Cves.Count) * 100, 1)
    Write-Host ('[{0}] [{1}/{2} - {3}%] Assessing {4}' -f (Get-Date -Format 'HH:mm:ss'), $Index, $Cves.Count, $Percent, $CveId) -ForegroundColor DarkCyan

    $KevEntry = if ($KevByCve.ContainsKey($CveId)) { $KevByCve[$CveId] } else { $null }
    $EpssEntry = if ($EpssByCve.ContainsKey($CveId)) { $EpssByCve[$CveId] } else { $null }
    $EpssScore = if ($EpssEntry) { [double](Get-SafeProperty $EpssEntry 'epss') } else { $null }
    $EpssPercentile = if ($EpssEntry) { [double](Get-SafeProperty $EpssEntry 'percentile') } else { $null }
    $NvdCve = Get-NvdEvidence -CveId $CveId -Position $Index -Total $Cves.Count
    $Cvss = if ($NvdCve) { Get-PrimaryCvss -Metrics (Get-SafeProperty $NvdCve 'metrics') } else { [pscustomobject]@{ Version=''; BaseScore=$null; Severity=''; Vector=''; Source='' } }
    $Contexts = @(Get-ContextsForCve -CveId $CveId -ContextMap $ContextMap)
    if ($Contexts.Count -eq 0) { $Contexts = @($null) }
    foreach ($Context in $Contexts) {

    $Asset = if ($Context) { [string](Get-SafeProperty $Context 'Asset') } elseif ($PSBoundParameters.ContainsKey('AssetName')) { $AssetName } else { '' }
    $EffectiveExposure = if ($Context) { Normalize-ContextValue (Get-SafeProperty $Context 'AssetExposure') @('Internet','VPNRestricted','Internal','Isolated','Unknown') } elseif ($PSBoundParameters.ContainsKey('AssetExposure')) { $AssetExposure } else { 'Unknown' }
    $AffectedVersion = Normalize-ContextValue (Get-SafeProperty $Context 'AffectedVersion') @('Confirmed','NotConfirmed','Unknown')
    $Reachability = Normalize-ContextValue (Get-SafeProperty $Context 'Reachability') @('Confirmed','NotReachable','Unknown')
    $ExploitPrerequisites = Normalize-ContextValue (Get-SafeProperty $Context 'ExploitPrerequisites') @('Met','NotMet','Unknown')
    $CompensatingControls = Normalize-ContextValue (Get-SafeProperty $Context 'CompensatingControls') @('None','Partial','Strong','Unknown')
    $ComponentPresence = Normalize-ContextValue (Get-SafeProperty $Context 'ComponentPresence') @('Confirmed','NotDetected','Unknown')
    $BusinessCriticality = Normalize-ContextValue (Get-SafeProperty $Context 'BusinessCriticality') @('Critical','High','Medium','Low','Unknown')
    $Applicability = Get-ApplicabilityDisposition -ComponentPresence $ComponentPresence -AffectedVersion $AffectedVersion -Reachability $Reachability -ExploitPrerequisites $ExploitPrerequisites
    $Priority = Get-ContextualPriority -IsKev ($null -ne $KevEntry) -Epss $EpssScore -Percentile $EpssPercentile -CvssBaseScore $Cvss.BaseScore -CvssSeverity ([string]$Cvss.Severity).ToUpperInvariant() -Applicability $Applicability -AssetExposure $EffectiveExposure -CompensatingControls $CompensatingControls -BusinessCriticality $BusinessCriticality

    $Results.Add([pscustomobject][ordered]@{
        CVE = $CveId
        Asset = $Asset
        NvdStatus = if ($NvdCve) { Get-SafeProperty $NvdCve 'vulnStatus' } else { 'NotReturned' }
        Published = if ($NvdCve) { Get-SafeProperty $NvdCve 'published' } else { $null }
        LastModified = if ($NvdCve) { Get-SafeProperty $NvdCve 'lastModified' } else { $null }
        Description = if ($NvdCve) { Get-EnglishDescription $NvdCve } else { '' }
        CvssVersion = $Cvss.Version
        CvssBaseScore = $Cvss.BaseScore
        CvssSeverity = $Cvss.Severity
        CvssVector = $Cvss.Vector
        CvssSource = $Cvss.Source
        CisaKev = $null -ne $KevEntry
        KevDateAdded = if ($KevEntry) { Get-SafeProperty $KevEntry 'dateAdded' } else { $null }
        KevDueDate = if ($KevEntry) { Get-SafeProperty $KevEntry 'dueDate' } else { $null }
        KevKnownRansomwareCampaignUse = if ($KevEntry) { Get-SafeProperty $KevEntry 'knownRansomwareCampaignUse' } else { '' }
        KevRequiredAction = if ($KevEntry) { Get-SafeProperty $KevEntry 'requiredAction' } else { '' }
        KevVendorProject = if ($KevEntry) { Get-SafeProperty $KevEntry 'vendorProject' } else { '' }
        KevProduct = if ($KevEntry) { Get-SafeProperty $KevEntry 'product' } else { '' }
        EpssScore = $EpssScore
        EpssProbabilityPercent = if ($null -ne $EpssScore) { [math]::Round($EpssScore * 100, 4) } else { $null }
        EpssPercentile = $EpssPercentile
        EpssPercentilePercent = if ($null -ne $EpssPercentile) { [math]::Round($EpssPercentile * 100, 4) } else { $null }
        EpssDate = if ($EpssEntry) { Get-SafeProperty $EpssEntry 'date' } else { $null }
        ComponentPresence = $ComponentPresence
        AffectedVersion = $AffectedVersion
        AssetExposure = $EffectiveExposure
        ExposureRisk = $Priority.ExposureRisk
        ExposureTier = $Priority.ExposureTier
        ExposureRationale = $Priority.ExposureRationale
        ExposureQualification = $Priority.ExposureQualification
        ContextualRiskScore = $Priority.RiskScore
        ContextualRiskScoreDisplay = ('{0}/{1}' -f $Priority.RiskScore, $MaximumContextualRiskScore)
        ContextualRiskScoreMaximum = $MaximumContextualRiskScore
        RiskScoreFactors = $Priority.ScoreFactors
        Reachability = $Reachability
        ExploitPrerequisites = $ExploitPrerequisites
        CompensatingControls = $CompensatingControls
        BusinessCriticality = $BusinessCriticality
        ApplicabilityDisposition = $Applicability
        ContextualPriority = $Priority.Priority
        Evidence = if ($Context) { Get-SafeProperty $Context 'Evidence' } else { '' }
        EvidenceSource = if ($Context) { Get-SafeProperty $Context 'EvidenceSource' } else { '' }
        AssessmentLimitation = 'Exposure is operator-asserted and not independently validated. Applicability requires component, version, reachability and prerequisite evidence; SSO/VPN alone does not prove pre-authentication protection.'
        CisaKevSource = $KevUri
        FirstEpssSource = $EpssUri
        NvdSource = "${NvdBaseUri}?cveId=$CveId"
    })
    }
}

$Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$CsvPath = Join-Path $OutputDirectory "CveRiskAssessment-$Timestamp.csv"
$JsonPath = Join-Path $OutputDirectory "CveRiskAssessment-$Timestamp.json"
$XlsxPath = Join-Path $OutputDirectory "CveRiskAssessment-$Timestamp.xlsx"
$ManifestPath = Join-Path $OutputDirectory "Feed-Manifest-$Timestamp.json"
$InvalidPath = Join-Path $OutputDirectory "Invalid-Input-$Timestamp.csv"
$ErrorPath = Join-Path $OutputDirectory "Collection-Errors-$Timestamp.csv"

Write-Stage 'Exporting structured evidence.'
$InputSha256 = Get-InputFileSha256 -Path $InputPath
$ResultArray = $Results.ToArray()
$ResultArray | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding utf8
$ResultArray | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $JsonPath -Encoding utf8
if ($InvalidLines.Count -gt 0) { $InvalidLines.ToArray() | Export-Csv -LiteralPath $InvalidPath -NoTypeInformation -Encoding utf8 }
if ($Errors.Count -gt 0) { $Errors.ToArray() | Export-Csv -LiteralPath $ErrorPath -NoTypeInformation -Encoding utf8 }

$FeedManifest = [ordered]@{
    ScriptVersion = $ScriptVersion
    GeneratedUtc = [datetime]::UtcNow.ToString('o')
    Identity = "$([Environment]::UserDomainName)\$([Environment]::UserName)"
    Sources = $SourceUrls
    CisaKev = [ordered]@{ Path=$KevPath; LastWriteUtc=(Get-Item $KevPath).LastWriteTimeUtc.ToString('o'); SHA256=(Get-FileHash $KevPath -Algorithm SHA256).Hash; CatalogVersion=(Get-SafeProperty $KevDocument 'catalogVersion'); DateReleased=(Get-SafeProperty $KevDocument 'dateReleased'); Count=$KevByCve.Count }
    FirstEpss = [ordered]@{ Path=$EpssCsvPath; LastWriteUtc=(Get-Item $EpssCsvPath).LastWriteTimeUtc.ToString('o'); SHA256=(Get-FileHash $EpssCsvPath -Algorithm SHA256).Hash; Count=$EpssByCve.Count }
    Nvd = [ordered]@{ ApiBase=$NvdBaseUri; Skipped=[bool]$SkipNvd; ApiKeyUsed=-not [string]::IsNullOrWhiteSpace($NvdApiKey); Notice='This product uses data from the NVD API but is not endorsed or certified by the NVD.' }
    Input = [ordered]@{ Path=(Resolve-Path -LiteralPath $InputPath).Path; SHA256=$InputSha256; HashStatus=$(if ($null -ne $InputSha256) { 'Available' } else { 'Unavailable_FileLocked' }); ValidUniqueCves=$Cves.Count; InvalidLines=$InvalidLines.Count }
}
$FeedManifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ManifestPath -Encoding utf8

Ensure-Module -Name 'ImportExcel'
$Summary = @(
    [pscustomobject]@{ Metric='ScriptVersion'; Value=$ScriptVersion; Interpretation='Assessment version' },
    [pscustomobject]@{ Metric='GeneratedUtc'; Value=[datetime]::UtcNow.ToString('o'); Interpretation='Evidence generation time' },
    [pscustomobject]@{ Metric='InputCves'; Value=$Cves.Count; Interpretation='Valid unique CVE identifiers assessed' },
    [pscustomobject]@{ Metric='CisaKevMatches'; Value=@($ResultArray | Where-Object CisaKev).Count; Interpretation='Confirmed inclusion in the current CISA KEV catalog' },
    [pscustomobject]@{ Metric='EpssMatches'; Value=@($ResultArray | Where-Object { $null -ne $_.EpssScore }).Count; Interpretation='CVEs with a current FIRST EPSS score' },
    [pscustomobject]@{ Metric='NvdMatches'; Value=@($ResultArray | Where-Object NvdStatus -ne 'NotReturned').Count; Interpretation='CVEs returned by the NVD API' },
    [pscustomobject]@{ Metric='ConfirmedApplicability'; Value=@($ResultArray | Where-Object ApplicabilityDisposition -eq 'Confirmed').Count; Interpretation='Requires operator-supplied context and evidence' },
    [pscustomobject]@{ Metric='CollectionErrors'; Value=$Errors.Count; Interpretation='Feed or NVD request errors' }
)

if (Test-Path -LiteralPath $XlsxPath) { Remove-Item -LiteralPath $XlsxPath -Force }
$Summary | Export-Excel -Path $XlsxPath -WorksheetName 'Summary' -TableName 'SummaryTable' -TableStyle Medium2 -AutoSize -FreezeTopRow -BoldTopRow
$ResultArray | Export-Excel -Path $XlsxPath -WorksheetName 'Assessment' -TableName 'AssessmentTable' -TableStyle Medium2 -AutoSize -FreezeTopRow -BoldTopRow -Append
if ($InvalidLines.Count -gt 0) { $InvalidLines.ToArray() | Export-Excel -Path $XlsxPath -WorksheetName 'Invalid Input' -TableName 'InvalidInputTable' -TableStyle Medium2 -AutoSize -FreezeTopRow -BoldTopRow -Append }
if ($Errors.Count -gt 0) { $Errors.ToArray() | Export-Excel -Path $XlsxPath -WorksheetName 'Errors' -TableName 'ErrorsTable' -TableStyle Medium2 -AutoSize -FreezeTopRow -BoldTopRow -Append }

$Excel = Open-ExcelPackage -Path $XlsxPath
try {
    foreach ($Worksheet in $Excel.Workbook.Worksheets) {
        $Worksheet.View.ShowGridLines = $false
        if ($Worksheet.Dimension) {
            $Worksheet.Row(1).Height = 24
            $Worksheet.Cells[1,1,1,$Worksheet.Dimension.End.Column].Style.Font.Bold = $true
            $Worksheet.Cells[1,1,1,$Worksheet.Dimension.End.Column].Style.Font.Color.SetColor([System.Drawing.Color]::White)
            $Worksheet.Cells[1,1,1,$Worksheet.Dimension.End.Column].Style.Fill.PatternType = 'Solid'
            $Worksheet.Cells[1,1,1,$Worksheet.Dimension.End.Column].Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(31,78,121))
            for ($ColumnIndex=1; $ColumnIndex -le $Worksheet.Dimension.End.Column; $ColumnIndex++) {
                $Column = $Worksheet.Column($ColumnIndex)
                if ($Column.Width -gt 60) { $Column.Width = 60 }
                if ($Column.Width -lt 12) { $Column.Width = 12 }
            }
        }
    }
}
finally { if ($null -ne $Excel) { Close-ExcelPackage $Excel } }

$CompletedUtc = [datetime]::UtcNow
Write-Host ''
Write-Pass 'CVE assessment completed.'
Write-Pass "CSV: $CsvPath"
Write-Pass "JSON: $JsonPath"
Write-Pass "Excel: $XlsxPath"
Write-Pass "Feed manifest: $ManifestPath"
Write-Pass "Excel SHA-256: $((Get-FileHash $XlsxPath -Algorithm SHA256).Hash)"
Write-Pass ('Duration: {0:n1} minutes' -f (($CompletedUtc - $StartedUtc).TotalMinutes))
Write-Host ''

$ResultArray | Select-Object `
    CVE,
    CisaKev,
    @{ Name='EPSS %'; Expression={ if ($null -ne $_.EpssProbabilityPercent) { '{0:N2}' -f $_.EpssProbabilityPercent } else { 'N/A' } } },
    @{ Name='EPSS Percentile %'; Expression={ if ($null -ne $_.EpssPercentilePercent) { '{0:N2}' -f $_.EpssPercentilePercent } else { 'N/A' } } },
    CvssBaseScore,
    CvssSeverity,
    Asset,
    AssetExposure,
    @{ Name='ContextualRiskScore'; Expression={ $_.ContextualRiskScoreDisplay } },
    ApplicabilityDisposition,
    ContextualPriority |
    Format-Table -AutoSize
