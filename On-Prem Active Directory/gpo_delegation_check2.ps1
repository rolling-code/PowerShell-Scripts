#requires -Version 7.0

<#
.SYNOPSIS
Inventories and reviews Group Policy Object delegation across an Active Directory domain.

.DESCRIPTION
Runs the Windows-only GroupPolicy module inside a native Windows PowerShell 5.1 child process,
then returns strongly serialized data to PowerShell 7. This avoids WinPSCompatSession trustee
serialization defects while keeping PowerShell 7 as the required user-facing shell.

The original no-argument usage is preserved:

    .\gpo_delegation_check2.ps1

The script writes three CSV files beside itself by default:

    gpo_delegation_check2-results.csv
    gpo_delegation_check2-review.csv
    gpo_delegation_check2-coverage.csv

The complete results file contains one de-duplicated row per GPO, trustee, and permission. The
review file contains GpoEdit, GpoEditDeleteModifySecurity, and GpoCustom entries with a review
classification. The coverage file records one status row per GPO.

This script is read-only. Generated evidence can contain sensitive directory information and
should not be committed to source control.

Version: 3.0.0
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $Domain,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $Server,

    [Parameter()]
    [ValidateSet('GpoRead', 'GpoApply', 'GpoEdit', 'GpoEditDeleteModifySecurity', 'GpoCustom')]
    [string[]] $Permission = @(
        'GpoRead',
        'GpoApply',
        'GpoEdit',
        'GpoEditDeleteModifySecurity',
        'GpoCustom'
    ),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $OutputPath = (Join-Path $PSScriptRoot 'gpo_delegation_check2-results.csv'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $ReviewOutputPath = (Join-Path $PSScriptRoot 'gpo_delegation_check2-review.csv'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $CoverageOutputPath = (Join-Path $PSScriptRoot 'gpo_delegation_check2-coverage.csv'),

    [Parameter()]
    [switch] $PassThru
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Write-Status {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Info', 'Success', 'Warning')]
        [string] $Level,
        [Parameter(Mandatory)]
        [string] $Message
    )

    $color = switch ($Level) {
        Info { 'Cyan' }
        Success { 'Green' }
        Warning { 'Yellow' }
    }
    $prefix = switch ($Level) {
        Info { '[*]' }
        Success { '[+]' }
        Warning { '[!]' }
    }
    Write-Host "$prefix $Message" -ForegroundColor $color
}

function Write-CsvFile {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Data,
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][string[]] $Headers
    )

    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $directory = Split-Path -Parent $resolvedPath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    if ($Data.Count -gt 0) {
        $Data | Export-Csv -LiteralPath $resolvedPath -NoTypeInformation -Encoding utf8NoBOM
    }
    else {
        $line = '"' + ($Headers -join '","') + '"' + [Environment]::NewLine
        [IO.File]::WriteAllText($resolvedPath, $line, [Text.UTF8Encoding]::new($false))
    }
    $resolvedPath
}

function Resolve-TrusteeSid {
    param(
        [string] $DomainName,
        [string] $TrusteeName,
        [string] $ReturnedSid
    )

    if ($ReturnedSid -match '^S-1-\d+(?:-\d+)+$') {
        return $ReturnedSid
    }
    if ([string]::IsNullOrWhiteSpace($TrusteeName)) {
        return $null
    }

    $account = if ($TrusteeName -match '\\' -or [string]::IsNullOrWhiteSpace($DomainName)) {
        $TrusteeName
    }
    else {
        "$DomainName\$TrusteeName"
    }

    try {
        ([Security.Principal.NTAccount] $account).Translate(
            [Security.Principal.SecurityIdentifier]
        ).Value
    }
    catch {
        $null
    }
}

function Get-ReviewClassification {
    param(
        [string] $PermissionName,
        [string] $TrusteeName,
        [string] $TrusteeSid,
        [string] $Owner
    )

    $wellKnownAdministrativeSids = @(
        'S-1-5-18',
        'S-1-5-32-544'
    )
    $normalizedName = $TrusteeName.Trim()

    if ($PermissionName -eq 'GpoCustom') {
        return [PSCustomObject]@{
            Classification = 'ReviewCustomPermission'
            Rationale = 'Custom permission does not map to a standard GPMC delegation level and requires ACL-level review.'
        }
    }

    if ($TrusteeSid -in $wellKnownAdministrativeSids -or
        $normalizedName -match '(?i)(^|\\)(SYSTEM|Domain Admins|Enterprise Admins|Administrators)$') {
        return [PSCustomObject]@{
            Classification = 'ExpectedPrivilegedPrincipal'
            Rationale = 'Write-capable delegation is assigned to a standard privileged administrative principal.'
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($Owner) -and
        $Owner.EndsWith("\$normalizedName", [StringComparison]::OrdinalIgnoreCase)) {
        return [PSCustomObject]@{
            Classification = 'OwnerWithWriteDelegation'
            Rationale = 'The trustee is also reported as the GPO owner; validate that ownership remains appropriate.'
        }
    }

    [PSCustomObject]@{
        Classification = 'ReviewNonstandardWritePrincipal'
        Rationale = 'Write-capable GPO delegation is assigned to a nonstandard principal and should be recertified.'
    }
}

try {
    Write-Status Info 'Checking prerequisites'
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf)) {
        throw 'Windows PowerShell 5.1 is required as the native GroupPolicy module host.'
    }

    $tempDirectory = Join-Path ([IO.Path]::GetTempPath()) ("gpo-delegation-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDirectory -Force | Out-Null
    $collectorPath = Join-Path $tempDirectory 'Collect-GpoDelegation.ps1'
    $jsonPath = Join-Path $tempDirectory 'gpo-delegation.json'
    $errorPath = Join-Path $tempDirectory 'collector-error.txt'

    $collector = @'
param(
    [string] $Domain,
    [string] $Server,
    [string] $JsonPath,
    [string] $ErrorPath
)

$ErrorActionPreference = 'Stop'
try {
    Import-Module GroupPolicy -ErrorAction Stop
    $common = @{}
    if ($Domain) { $common.Domain = $Domain }
    if ($Server) { $common.Server = $Server }

    $output = New-Object System.Collections.Generic.List[object]
    $gpos = @(Get-GPO -All @common -ErrorAction Stop | Sort-Object DisplayName, Id)
    foreach ($gpo in $gpos) {
        try {
            $permissionParameters = @{
                Guid = $gpo.Id
                All = $true
                ErrorAction = 'Stop'
            }
            if ($Domain) { $permissionParameters.Domain = $Domain }
            if ($Server) { $permissionParameters.Server = $Server }

            $permissions = @(Get-GPPermission @permissionParameters)
            foreach ($entry in $permissions) {
                $trustee = $entry.Trustee
                $trusteeName = $null
                $trusteeDomain = $null
                $trusteeSid = $null
                $trusteeType = $null

                if ($null -ne $trustee) {
                    if ($trustee.PSObject.Properties['Name']) { $trusteeName = [string] $trustee.Name }
                    if ($trustee.PSObject.Properties['Domain']) { $trusteeDomain = [string] $trustee.Domain }
                    if ($trustee.PSObject.Properties['Sid']) { $trusteeSid = [string] $trustee.Sid }
                    if ($trustee.PSObject.Properties['SidType']) { $trusteeType = [string] $trustee.SidType }
                }

                $output.Add([PSCustomObject]@{
                    RecordType = 'Permission'
                    GpoDisplayName = [string] $gpo.DisplayName
                    GpoId = $gpo.Id.ToString()
                    GpoStatus = [string] $gpo.GpoStatus
                    CreationTime = $gpo.CreationTime
                    ModificationTime = $gpo.ModificationTime
                    Owner = [string] $gpo.Owner
                    TrusteeName = $trusteeName
                    TrusteeDomain = $trusteeDomain
                    TrusteeSid = $trusteeSid
                    TrusteeType = $trusteeType
                    Permission = [string] $entry.Permission
                    Inherited = [bool] $entry.Inherited
                    Status = 'Success'
                    Error = $null
                })
            }
            $output.Add([PSCustomObject]@{
                RecordType = 'Coverage'
                GpoDisplayName = [string] $gpo.DisplayName
                GpoId = $gpo.Id.ToString()
                PermissionCount = $permissions.Count
                Status = 'Success'
                Error = $null
            })
        }
        catch {
            $output.Add([PSCustomObject]@{
                RecordType = 'Coverage'
                GpoDisplayName = [string] $gpo.DisplayName
                GpoId = $gpo.Id.ToString()
                PermissionCount = 0
                Status = 'QueryFailed'
                Error = $_.Exception.Message
            })
        }
    }

    $output | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath $JsonPath -Encoding UTF8
}
catch {
    $_ | Out-String | Set-Content -LiteralPath $ErrorPath -Encoding UTF8
    exit 1
}
'@

    [IO.File]::WriteAllText($collectorPath, $collector, [Text.UnicodeEncoding]::new($false, $true))

    Write-Status Info 'Collecting native GroupPolicy data through Windows PowerShell 5.1'
    $processArguments = @(
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy', 'Bypass',
        '-File', $collectorPath,
        '-Domain', $(if ($Domain) { $Domain } else { '' }),
        '-Server', $(if ($Server) { $Server } else { '' }),
        '-JsonPath', $jsonPath,
        '-ErrorPath', $errorPath
    )
    & $windowsPowerShell @processArguments
    if ($LASTEXITCODE -ne 0) {
        $collectorError = if (Test-Path -LiteralPath $errorPath) {
            Get-Content -LiteralPath $errorPath -Raw
        }
        else {
            'No collector error detail was returned.'
        }
        throw "Native GroupPolicy collection failed: $collectorError"
    }
    if (-not (Test-Path -LiteralPath $jsonPath -PathType Leaf)) {
        throw 'Native GroupPolicy collection completed without producing its JSON result.'
    }

    $raw = @(Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json -Depth 10)
    $permissionRows = @($raw | Where-Object RecordType -eq 'Permission')
    $coverageRecords = @($raw | Where-Object RecordType -eq 'Coverage')
    $gpoCount = @($coverageRecords | Select-Object GpoId -Unique).Count
    Write-Status Success "Collected delegation for $gpoCount GPO(s)"

    $normalized = [Collections.Generic.List[object]]::new()
    foreach ($row in $permissionRows) {
        if ([string] $row.Permission -notin $Permission) {
            continue
        }

        $trusteeName = [string] $row.TrusteeName
        $trusteeDomain = [string] $row.TrusteeDomain
        $trusteeSid = Resolve-TrusteeSid `
            -DomainName $trusteeDomain `
            -TrusteeName $trusteeName `
            -ReturnedSid ([string] $row.TrusteeSid)

        $identityStatus = if (-not [string]::IsNullOrWhiteSpace($trusteeName) -and $trusteeSid) {
            'Resolved'
        }
        elseif (-not [string]::IsNullOrWhiteSpace($trusteeName)) {
            'NameOnly'
        }
        else {
            'Unresolved'
        }

        $normalized.Add([PSCustomObject][ordered]@{
            GpoDisplayName = [string] $row.GpoDisplayName
            GpoId = [string] $row.GpoId
            GpoStatus = [string] $row.GpoStatus
            CreationTime = [datetime] $row.CreationTime
            ModificationTime = [datetime] $row.ModificationTime
            Owner = [string] $row.Owner
            TrusteeName = $trusteeName
            TrusteeDomain = $trusteeDomain
            TrusteeSid = $trusteeSid
            TrusteeType = [string] $row.TrusteeType
            IdentityResolutionStatus = $identityStatus
            Permission = [string] $row.Permission
            Inherited = [bool] $row.Inherited
        })
    }

    $deduplicated = @(
        $normalized |
            Group-Object {
                @(
                    $_.GpoId,
                    $_.TrusteeSid,
                    $_.TrusteeDomain,
                    $_.TrusteeName,
                    $_.Permission,
                    $_.Inherited
                ) -join '|'
            } |
            ForEach-Object { $_.Group | Select-Object -First 1 } |
            Sort-Object GpoDisplayName, Permission, TrusteeDomain, TrusteeName, TrusteeSid
    )

    $reviewRows = [Collections.Generic.List[object]]::new()
    foreach ($row in @($deduplicated | Where-Object Permission -in @('GpoEdit', 'GpoEditDeleteModifySecurity', 'GpoCustom'))) {
        $classification = Get-ReviewClassification `
            -PermissionName $row.Permission `
            -TrusteeName $row.TrusteeName `
            -TrusteeSid $row.TrusteeSid `
            -Owner $row.Owner

        $reviewRows.Add([PSCustomObject][ordered]@{
            ReviewClassification = $classification.Classification
            ReviewRationale = $classification.Rationale
            GpoDisplayName = $row.GpoDisplayName
            GpoId = $row.GpoId
            GpoStatus = $row.GpoStatus
            Owner = $row.Owner
            TrusteeName = $row.TrusteeName
            TrusteeDomain = $row.TrusteeDomain
            TrusteeSid = $row.TrusteeSid
            TrusteeType = $row.TrusteeType
            IdentityResolutionStatus = $row.IdentityResolutionStatus
            Permission = $row.Permission
            Inherited = $row.Inherited
        })
    }

    $coverageRows = @(
        $coverageRecords |
            ForEach-Object {
                $gpoId = [string] $_.GpoId
                [PSCustomObject][ordered]@{
                    GpoDisplayName = [string] $_.GpoDisplayName
                    GpoId = $gpoId
                    Status = [string] $_.Status
                    PermissionsReturned = [int] $_.PermissionCount
                    UniquePermissionsExported = @($deduplicated | Where-Object GpoId -eq $gpoId).Count
                    UnresolvedTrustees = @($deduplicated | Where-Object {
                        $_.GpoId -eq $gpoId -and $_.IdentityResolutionStatus -eq 'Unresolved'
                    }).Count
                    Error = [string] $_.Error
                }
            } |
            Sort-Object GpoDisplayName, GpoId
    )

    $resultHeaders = @(
        'GpoDisplayName','GpoId','GpoStatus','CreationTime','ModificationTime','Owner',
        'TrusteeName','TrusteeDomain','TrusteeSid','TrusteeType','IdentityResolutionStatus',
        'Permission','Inherited'
    )
    $reviewHeaders = @(
        'ReviewClassification','ReviewRationale','GpoDisplayName','GpoId','GpoStatus','Owner',
        'TrusteeName','TrusteeDomain','TrusteeSid','TrusteeType','IdentityResolutionStatus',
        'Permission','Inherited'
    )
    $coverageHeaders = @(
        'GpoDisplayName','GpoId','Status','PermissionsReturned','UniquePermissionsExported',
        'UnresolvedTrustees','Error'
    )

    $resolvedOutputPath = Write-CsvFile -Data $deduplicated -Path $OutputPath -Headers $resultHeaders
    $resolvedReviewPath = Write-CsvFile -Data @($reviewRows | Sort-Object ReviewClassification, GpoDisplayName, TrusteeName) -Path $ReviewOutputPath -Headers $reviewHeaders
    $resolvedCoveragePath = Write-CsvFile -Data $coverageRows -Path $CoverageOutputPath -Headers $coverageHeaders

    $queryFailures = @($coverageRows | Where-Object Status -eq 'QueryFailed').Count
    $unresolvedTrustees = @($deduplicated | Where-Object IdentityResolutionStatus -eq 'Unresolved').Count
    Write-Status Success "Exported $($deduplicated.Count) unique delegation row(s) to $resolvedOutputPath"
    Write-Status Success "Exported $($reviewRows.Count) write/custom review row(s) to $resolvedReviewPath"
    Write-Status Success "Exported coverage for $($coverageRows.Count) GPO(s) to $resolvedCoveragePath"
    Write-Status Success "Completed: GPOs=$gpoCount; unique delegation rows=$($deduplicated.Count); review rows=$($reviewRows.Count); unresolved trustees=$unresolvedTrustees; query failures=$queryFailures"

    $summary = @(
        $reviewRows |
            Group-Object ReviewClassification |
            Sort-Object Name |
            ForEach-Object {
                [PSCustomObject]@{
                    ReviewClassification = $_.Name
                    Rows = $_.Count
                    UniqueGpos = @($_.Group | Select-Object GpoId -Unique).Count
                    UniqueTrustees = @($_.Group | Select-Object TrusteeSid, TrusteeDomain, TrusteeName -Unique).Count
                }
            }
    )

    if ($PassThru) { $deduplicated } else { $summary }
}
catch {
    Write-Error $_
    exit 1
}
finally {
    if ($tempDirectory -and (Test-Path -LiteralPath $tempDirectory)) {
        Remove-Item -LiteralPath $tempDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}
