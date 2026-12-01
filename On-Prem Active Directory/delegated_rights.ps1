<#
.SYNOPSIS
Finds Active Directory objects whose DACLs grant or deny rights to a principal.

.DESCRIPTION
Enumerates an Active Directory naming context and reports matching ACEs for a user,
group, computer, managed service account, or SID. The original positional usage is preserved:

    .\delegated_rights.ps1 'CONTOSO\analyst' 'DC=contoso,DC=com'

When -OutputPath is supplied, the script writes three evidence files:
- The complete ACE inventory at -OutputPath.
- A summary CSV containing explicit ACEs only, which suppresses inherited duplicates.
- A coverage CSV listing every object for which no DACL was returned or parsing failed.
NoDaclReturned means unevaluated, not that delegated rights are absent.

Object-specific and control-access GUIDs are resolved from the AD schema and Extended-Rights
container. Group Policy container GUIDs are resolved to their display names from AD.

Version: 3.1.0

The script is read-only. It uses DirectorySearcher with SecurityMasks=Dacl.
Generated CSV evidence can contain sensitive directory data and should not be committed to source control.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string] $Username,

    [Parameter(Mandatory, Position = 1)]
    [ValidateNotNullOrEmpty()]
    [string] $Domain,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $Server,

    [Parameter()]
    [ValidateRange(1, 10000)]
    [int] $ResultPageSize = 500,

    [Parameter()]
    [switch] $IncludeAuthorizationGroups,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $OutputPath,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $SummaryOutputPath,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $CoverageOutputPath
)

#requires -Version 7.0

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

function Resolve-TargetPrincipal {
    param(
        [Parameter(Mandatory)][string] $Identity,
        [Parameter()][string] $DirectoryServer
    )

    if ($Identity -match '^S-1-\d+(?:-\d+)+$') {
        return [PSCustomObject]@{
            SID = $Identity
            Name = $Identity
            SamAccountName = $null
            DistinguishedName = $null
            ObjectClass = 'securityPrincipal'
        }
    }

    $common = @{ ErrorAction = 'Stop' }
    if ($DirectoryServer) { $common.Server = $DirectoryServer }
    $sam = if ($Identity -match '\\') { ($Identity -split '\\', 2)[1] } else { $Identity }
    $resolved = $null

    foreach ($command in @('Get-ADUser', 'Get-ADGroup', 'Get-ADComputer', 'Get-ADServiceAccount')) {
        try {
            $resolved = & $command -Identity $sam -Properties SID, SamAccountName, DistinguishedName @common
            if ($resolved) { break }
        }
        catch {
            Write-Verbose "$command did not resolve '$Identity': $($_.Exception.Message)"
        }
    }

    if (-not $resolved) {
        try {
            $sid = ([Security.Principal.NTAccount] $Identity).Translate(
                [Security.Principal.SecurityIdentifier]
            ).Value
            return [PSCustomObject]@{
                SID = $sid
                Name = $Identity
                SamAccountName = $sam
                DistinguishedName = $null
                ObjectClass = 'securityPrincipal'
            }
        }
        catch {
            throw "Unable to resolve '$Identity' to an Active Directory principal or SID."
        }
    }

    [PSCustomObject]@{
        SID = $resolved.SID.Value
        Name = [string] $resolved.Name
        SamAccountName = [string] $resolved.SamAccountName
        DistinguishedName = [string] $resolved.DistinguishedName
        ObjectClass = [string] $resolved.ObjectClass
    }
}

function ConvertTo-LdapFilterValue {
    param([Parameter(Mandatory)][string] $Value)
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
}

function ConvertTo-GuidString {
    param([Parameter(Mandatory)][object] $Value)

    if ($Value -is [Guid]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [byte[]]) { return ([Guid]::new($Value)).ToString().ToLowerInvariant() }
    try { return ([Guid] [string] $Value).ToString().ToLowerInvariant() }
    catch { return $null }
}

function Get-GuidNameMap {
    param(
        [Parameter(Mandatory)][string] $ConfigurationNamingContext,
        [Parameter(Mandatory)][string] $SchemaNamingContext,
        [Parameter()][string] $DirectoryServer,
        [Parameter()][int] $PageSize = 500
    )

    $map = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    $map['00000000-0000-0000-0000-000000000000'] = 'Not object-specific'

    $prefix = if ($DirectoryServer) { "LDAP://$DirectoryServer/" } else { 'LDAP://' }
    $queries = @(
        [PSCustomObject]@{
            Path = "$prefix$SchemaNamingContext"
            Filter = '(|(objectClass=classSchema)(objectClass=attributeSchema))'
            GuidProperty = 'schemaIDGUID'
            NameProperties = @('lDAPDisplayName', 'name')
        },
        [PSCustomObject]@{
            Path = "${prefix}CN=Extended-Rights,$ConfigurationNamingContext"
            Filter = '(objectClass=controlAccessRight)'
            GuidProperty = 'rightsGuid'
            NameProperties = @('displayName', 'name')
        }
    )

    foreach ($query in $queries) {
        $entry = [DirectoryServices.DirectoryEntry]::new($query.Path)
        $searcher = [DirectoryServices.DirectorySearcher]::new($entry)
        $searcher.Filter = $query.Filter
        $searcher.PageSize = $PageSize
        [void] $searcher.PropertiesToLoad.Add($query.GuidProperty)
        foreach ($nameProperty in $query.NameProperties) {
            [void] $searcher.PropertiesToLoad.Add($nameProperty)
        }
        $found = $null
        try {
            $found = $searcher.FindAll()
            foreach ($item in $found) {
                $guidValues = $item.Properties[$query.GuidProperty.ToLowerInvariant()]
                if (-not $guidValues.Count) { continue }
                $guid = ConvertTo-GuidString -Value $guidValues[0]
                if (-not $guid) { continue }

                $friendlyName = $null
                foreach ($nameProperty in $query.NameProperties) {
                    $values = $item.Properties[$nameProperty.ToLowerInvariant()]
                    if ($values.Count) {
                        $friendlyName = [string] $values[0]
                        break
                    }
                }
                if ($friendlyName) { $map[$guid] = $friendlyName }
            }
        }
        finally {
            if ($found) { $found.Dispose() }
            $searcher.Dispose()
            $entry.Dispose()
        }
    }

    $map
}

function Write-CsvFile {
    param(
        [Parameter(Mandatory)][object[]] $Data,
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][string[]] $Headers
    )

    $directory = Split-Path -Parent $Path
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    if ($Data.Count) {
        $Data | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
    }
    else {
        $line = '"' + ($Headers -join '","') + '"' + [Environment]::NewLine
        [IO.File]::WriteAllText($Path, $line, [Text.UTF8Encoding]::new($false))
    }
}

try {
    Write-Status Info 'Checking prerequisites'
    if (-not (Get-Module -ListAvailable ActiveDirectory)) {
        throw 'The ActiveDirectory module is unavailable. Install the RSAT Active Directory PowerShell feature.'
    }
    Import-Module ActiveDirectory -ErrorAction Stop
    Add-Type -AssemblyName System.DirectoryServices

    $adParameters = @{}
    if ($Server) { $adParameters.Server = $Server }

    Write-Status Info "Validating search base: $Domain"
    $searchBase = Get-ADObject -Identity $Domain @adParameters -ErrorAction Stop
    $rootDse = Get-ADRootDSE @adParameters -ErrorAction Stop

    Write-Status Info 'Resolving schema and control-access GUID names'
    $guidNameMap = Get-GuidNameMap `
        -ConfigurationNamingContext $rootDse.ConfigurationNamingContext `
        -SchemaNamingContext $rootDse.SchemaNamingContext `
        -DirectoryServer $Server `
        -PageSize $ResultPageSize
    Write-Status Success "Loaded $($guidNameMap.Count) GUID name mappings"

    Write-Status Info "Resolving principal: $Username"
    $principal = Resolve-TargetPrincipal -Identity $Username -DirectoryServer $Server
    Write-Status Success "Resolved principal SID: $($principal.SID)"

    $targetSids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [void] $targetSids.Add($principal.SID)
    $principalNames = @{
        $principal.SID = if ($principal.SamAccountName) { $principal.SamAccountName } else { $principal.Name }
    }

    if ($IncludeAuthorizationGroups) {
        if (-not $principal.DistinguishedName) {
            Write-Status Warning 'The principal resolved only to a SID; authorization groups cannot be expanded.'
        }
        else {
            Write-Status Info 'Resolving recursive AD group membership through LDAP'
            $escapedPrincipalDn = ConvertTo-LdapFilterValue -Value $principal.DistinguishedName
            $groupParameters = @{
                LDAPFilter = "(member:1.2.840.113556.1.4.1941:=$escapedPrincipalDn)"
                SearchBase = $searchBase.DistinguishedName
                Properties = @('SID', 'SamAccountName', 'DisplayName', 'DistinguishedName')
                ResultPageSize = $ResultPageSize
                ResultSetSize = $null
                ErrorAction = 'Stop'
            }
            if ($Server) { $groupParameters.Server = $Server }
            $groups = @(Get-ADGroup @groupParameters)

            foreach ($group in $groups) {
                if ($group.SID) {
                    [void] $targetSids.Add($group.SID.Value)
                    $principalNames[$group.SID.Value] = if ($group.DisplayName) {
                        [string] $group.DisplayName
                    }
                    else {
                        [string] $group.SamAccountName
                    }
                }
            }
            Write-Status Success "Matching direct principal plus $($groups.Count) nested authorization group(s)"
        }
    }

    $ldapPath = if ($Server) {
        "LDAP://$Server/$($searchBase.DistinguishedName)"
    }
    else {
        "LDAP://$($searchBase.DistinguishedName)"
    }

    Write-Status Info "Enumerating DACLs through $ldapPath"
    $entry = [DirectoryServices.DirectoryEntry]::new($ldapPath)
    $searcher = [DirectoryServices.DirectorySearcher]::new($entry)
    $searcher.Filter = '(objectClass=*)'
    $searcher.SearchScope = [DirectoryServices.SearchScope]::Subtree
    $searcher.PageSize = $ResultPageSize
    $searcher.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl
    foreach ($propertyName in @('distinguishedName', 'name', 'displayName', 'objectClass', 'nTSecurityDescriptor')) {
        [void] $searcher.PropertiesToLoad.Add($propertyName)
    }

    $results = [Collections.Generic.List[object]]::new()
    $coverage = [Collections.Generic.List[object]]::new()
    $objectsExamined = 0
    $objectsWithoutDescriptor = 0
    $descriptorErrors = 0
    $searchResults = $null

    try {
        $searchResults = $searcher.FindAll()
        foreach ($searchResult in $searchResults) {
            $objectsExamined++
            $properties = $searchResult.Properties
            $dn = if ($properties['distinguishedname'].Count) { [string] $properties['distinguishedname'][0] } else { [string] $searchResult.Path }
            $objectName = if ($properties['name'].Count) { [string] $properties['name'][0] } else { $null }
            $displayName = if ($properties['displayname'].Count) { [string] $properties['displayname'][0] } else { $null }
            $objectClasses = @($properties['objectclass'] | ForEach-Object { [string] $_ })
            $objectClass = if ($objectClasses.Count) { $objectClasses[-1] } else { $null }

            if (($objectsExamined % 1000) -eq 0) {
                Write-Progress `
                    -Activity 'Enumerating Active Directory DACLs' `
                    -Status "Objects: $objectsExamined | Matches: $($results.Count) | Coverage exceptions: $($coverage.Count)" `
                    -CurrentOperation $dn
                Write-Verbose "Objects examined=$objectsExamined; matches=$($results.Count); coverage exceptions=$($coverage.Count)"
            }

            if (-not $properties['ntsecuritydescriptor'].Count) {
                $objectsWithoutDescriptor++
                $coverage.Add([PSCustomObject][ordered]@{
                    ObjectName = $objectName
                    ObjectClass = $objectClass
                    ObjectDN = $dn
                    Status = 'NoDaclReturned'
                    Error = 'nTSecurityDescriptor was not returned by the LDAP query.'
                })
                continue
            }

            try {
                $binaryDescriptor = [byte[]] $properties['ntsecuritydescriptor'][0]
                $securityDescriptor = [DirectoryServices.ActiveDirectorySecurity]::new()
                $securityDescriptor.SetSecurityDescriptorBinaryForm(
                    $binaryDescriptor,
                    [Security.AccessControl.AccessControlSections]::Access
                )
                $accessRules = $securityDescriptor.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])

                $gpoGuid = $null
                $gpoDisplayName = $null
                if ($dn -match 'CN=\{(?<Guid>[0-9A-Fa-f-]{36})\},CN=Policies,CN=System,') {
                    $gpoGuid = ([Guid] $Matches.Guid).ToString().ToLowerInvariant()
                    if ($objectClass -eq 'groupPolicyContainer' -and $displayName) {
                        $gpoDisplayName = $displayName
                    }
                    else {
                        $gpoDn = "CN={$($Matches.Guid)},CN=Policies,CN=System,$($searchBase.DistinguishedName)"
                        try {
                            $gpoObject = Get-ADObject -Identity $gpoDn -Properties displayName @adParameters -ErrorAction Stop
                            $gpoDisplayName = [string] $gpoObject.displayName
                        }
                        catch {
                            $gpoDisplayName = $null
                        }
                    }
                }

                foreach ($ace in $accessRules) {
                    $aceSid = $ace.IdentityReference.Value
                    if (-not $targetSids.Contains($aceSid)) { continue }

                    $objectType = ConvertTo-GuidString -Value $ace.ObjectType
                    $inheritedObjectType = ConvertTo-GuidString -Value $ace.InheritedObjectType
                    $results.Add([PSCustomObject][ordered]@{
                        ObjectName = $objectName
                        ObjectClass = $objectClass
                        ObjectDN = $dn
                        GpoGuid = $gpoGuid
                        GpoDisplayName = $gpoDisplayName
                        Trustee = [string] $ace.IdentityReference
                        TrusteeSID = $aceSid
                        MatchedPrincipal = [string] $principalNames[$aceSid]
                        AppliesThrough = if ($aceSid -eq $principal.SID) { 'Direct' } else { 'AuthorizationGroup' }
                        AccessControlType = [string] $ace.AccessControlType
                        ActiveDirectoryRights = [string] $ace.ActiveDirectoryRights
                        IsInherited = [bool] $ace.IsInherited
                        InheritanceType = [string] $ace.InheritanceType
                        InheritanceFlags = [string] $ace.InheritanceFlags
                        PropagationFlags = [string] $ace.PropagationFlags
                        ObjectType = $objectType
                        ObjectTypeName = if ($guidNameMap.ContainsKey($objectType)) { $guidNameMap[$objectType] } else { 'Unresolved GUID' }
                        InheritedObjectType = $inheritedObjectType
                        InheritedObjectTypeName = if ($guidNameMap.ContainsKey($inheritedObjectType)) { $guidNameMap[$inheritedObjectType] } else { 'Unresolved GUID' }
                    })
                }
            }
            catch {
                $descriptorErrors++
                $coverage.Add([PSCustomObject][ordered]@{
                    ObjectName = $objectName
                    ObjectClass = $objectClass
                    ObjectDN = $dn
                    Status = 'DaclParseError'
                    Error = $_.Exception.Message
                })
            }
        }
    }
    finally {
        if ($searchResults) { $searchResults.Dispose() }
        $searcher.Dispose()
        $entry.Dispose()
    }

    Write-Progress -Activity 'Enumerating Active Directory DACLs' -Completed

    $orderedResults = @($results | Sort-Object ObjectDN, IsInherited, AccessControlType, ActiveDirectoryRights, TrusteeSID)
    $summaryResults = @(
        $orderedResults |
            Where-Object { -not $_.IsInherited } |
            Sort-Object GpoDisplayName, ObjectDN, MatchedPrincipal, ActiveDirectoryRights, ObjectTypeName
    )
    $coverageResults = @($coverage | Sort-Object Status, ObjectDN)

    if ($OutputPath) {
        $resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        $baseDirectory = Split-Path -Parent $resolvedOutputPath
        $baseName = [IO.Path]::GetFileNameWithoutExtension($resolvedOutputPath)
        if (-not $SummaryOutputPath) { $SummaryOutputPath = Join-Path $baseDirectory "$baseName-summary.csv" }
        if (-not $CoverageOutputPath) { $CoverageOutputPath = Join-Path $baseDirectory "$baseName-coverage.csv" }
        $resolvedSummaryPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SummaryOutputPath)
        $resolvedCoveragePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CoverageOutputPath)

        $detailHeaders = @('ObjectName','ObjectClass','ObjectDN','GpoGuid','GpoDisplayName','Trustee','TrusteeSID','MatchedPrincipal','AppliesThrough','AccessControlType','ActiveDirectoryRights','IsInherited','InheritanceType','InheritanceFlags','PropagationFlags','ObjectType','ObjectTypeName','InheritedObjectType','InheritedObjectTypeName')
        $coverageHeaders = @('ObjectName','ObjectClass','ObjectDN','Status','Error')
        Write-CsvFile -Data $orderedResults -Path $resolvedOutputPath -Headers $detailHeaders
        Write-CsvFile -Data $summaryResults -Path $resolvedSummaryPath -Headers $detailHeaders
        Write-CsvFile -Data $coverageResults -Path $resolvedCoveragePath -Headers $coverageHeaders

        Write-Status Success "Exported $($orderedResults.Count) detailed ACE(s) to $resolvedOutputPath"
        Write-Status Success "Exported $($summaryResults.Count) explicit summary ACE(s) to $resolvedSummaryPath"
        Write-Status Success "Exported $($coverageResults.Count) coverage exception(s) to $resolvedCoveragePath"
    }

    Write-Status Success "Completed: objects examined=$objectsExamined; detailed ACEs=$($orderedResults.Count); explicit summary ACEs=$($summaryResults.Count); no DACL returned=$objectsWithoutDescriptor; parse errors=$descriptorErrors"
    $summaryResults
}
catch {
    Write-Error $_
    exit 1
}
