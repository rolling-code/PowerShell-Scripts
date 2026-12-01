#requires -Version 7.0
#requires -Modules ActiveDirectory

<#
.SYNOPSIS
Inventories SMB shares and share-level permissions across Windows Server computers in Active Directory.

.DESCRIPTION
Queries Active Directory for enabled Windows Server computer accounts, validates TCP/5985 or
TCP/5986 reachability, and performs one PowerShell remoting operation per reachable server.
For each non-special SMB share, the script first attempts full inventory and share ACL collection through WinRM. If WinRM fails, it falls back to the Windows NetShareEnum API over SMB/TCP 445 to inventory share names, types, and comments without claiming permission coverage.

The original no-argument usage is preserved:

    .\servers_get_smb.ps1

By default, results are written beside the script:

    servers_get_smb-results.csv
    servers_get_smb-coverage.csv

The results CSV contains one row per share ACE. A share with no returned ACE still produces one
inventory row. The coverage CSV records every target and its disposition, including unreachable,
remoting, query, and partial-access conditions.

This script is read-only. It does not modify shares, permissions, Active Directory, or firewalls.
Generated CSV evidence may contain sensitive infrastructure data and should not be committed to
source control.

Version: 2.2.3
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $SearchBase,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $Server,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $OutputPath = (Join-Path $PSScriptRoot 'servers_get_smb-results.csv'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string] $CoverageOutputPath = (Join-Path $PSScriptRoot 'servers_get_smb-coverage.csv'),

    [Parameter()]
    [ValidateRange(1, 128)]
    [int] $ThrottleLimit = 12,

    [Parameter()]
    [ValidateRange(1, 120)]
    [int] $ConnectionTimeoutSeconds = 5,

    [Parameter()]
    [ValidateRange(10, 1800)]
    [int] $OperationTimeoutSeconds = 120,

    [Parameter()]
    [PSCredential] $Credential,

    [Parameter()]
    [switch] $IncludeSpecialShares,

    [Parameter()]
    [switch] $UseSsl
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
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Data,

        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [string[]] $Headers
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

try {
    Write-Status Info 'Checking prerequisites'
    Import-Module ActiveDirectory -ErrorAction Stop

    Write-Status Info 'Discovering an LDAP directory endpoint'
    $directoryServers = [Collections.Generic.List[string]]::new()
    if ($Server) {
        $directoryServers.Add($Server)
    }
    else {
        try {
            $rootDse = [DirectoryServices.DirectoryEntry]::new('LDAP://RootDSE')
            $dnsHostName = [string] $rootDse.Properties['dnsHostName'].Value
            $rootDse.Dispose()
            if ($dnsHostName) {
                $directoryServers.Add($dnsHostName)
            }
        }
        catch {
            Write-Status Warning "Default LDAP endpoint discovery failed: $($_.Exception.Message)"
        }

        try {
            $discovered = Get-ADDomainController -Filter * -ErrorAction Stop |
                Where-Object { $_.Enabled -and -not $_.IsReadOnly } |
                Sort-Object HostName
            foreach ($domainController in $discovered) {
                if ($domainController.HostName -and -not $directoryServers.Contains([string] $domainController.HostName)) {
                    $directoryServers.Add([string] $domainController.HostName)
                }
            }
        }
        catch {
            Write-Status Warning "Domain controller discovery failed: $($_.Exception.Message)"
        }
    }

    if ($directoryServers.Count -eq 0) {
        throw 'No writable LDAP directory endpoint was available. Specify one explicitly with -Server.'
    }

    Write-Status Info 'Querying Active Directory for enabled Windows Server computers through LDAP'
    $computers = @()
    $inventoryDirectoryServer = $null
    $directoryErrors = [Collections.Generic.List[string]]::new()

    foreach ($directoryServer in $directoryServers) {
        $directoryEntry = $null
        $directorySearcher = $null
        $searchResults = $null
        try {
            Write-Status Info "Trying LDAP directory server: $directoryServer"
            $basePath = if ($SearchBase) {
                "LDAP://$directoryServer/$SearchBase"
            }
            else {
                $serverRootDse = [DirectoryServices.DirectoryEntry]::new("LDAP://$directoryServer/RootDSE")
                try {
                    $defaultNamingContext = [string] $serverRootDse.Properties['defaultNamingContext'].Value
                }
                finally {
                    $serverRootDse.Dispose()
                }
                if (-not $defaultNamingContext) {
                    throw 'The server did not return defaultNamingContext.'
                }
                "LDAP://$directoryServer/$defaultNamingContext"
            }

            $directoryEntry = [DirectoryServices.DirectoryEntry]::new($basePath)
            $directorySearcher = [DirectoryServices.DirectorySearcher]::new($directoryEntry)
            $directorySearcher.Filter = '(&(objectCategory=computer)(objectClass=computer)(operatingSystem=*Windows Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
            $directorySearcher.SearchScope = [DirectoryServices.SearchScope]::Subtree
            $directorySearcher.PageSize = 100
            foreach ($propertyName in @('name', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'lastLogonTimestamp')) {
                [void] $directorySearcher.PropertiesToLoad.Add($propertyName)
            }

            $searchResults = $directorySearcher.FindAll()
            $computerRows = [Collections.Generic.List[object]]::new()
            foreach ($searchResult in $searchResults) {
                $properties = $searchResult.Properties
                if (-not $properties['dnshostname'].Count) {
                    continue
                }

                $lastLogonDate = $null
                if ($properties['lastlogontimestamp'].Count) {
                    try {
                        $lastLogonDate = [DateTime]::FromFileTimeUtc([Int64] $properties['lastlogontimestamp'][0]).ToLocalTime()
                    }
                    catch {
                        $lastLogonDate = $null
                    }
                }

                $computerRows.Add([PSCustomObject]@{
                    Name = if ($properties['name'].Count) { [string] $properties['name'][0] } else { $null }
                    DNSHostName = [string] $properties['dnshostname'][0]
                    OperatingSystem = if ($properties['operatingsystem'].Count) { [string] $properties['operatingsystem'][0] } else { $null }
                    OperatingSystemVersion = if ($properties['operatingsystemversion'].Count) { [string] $properties['operatingsystemversion'][0] } else { $null }
                    IPv4Address = $null
                    LastLogonDate = $lastLogonDate
                })
            }

            $computers = @($computerRows | Sort-Object DNSHostName)
            if ($computers.Count -gt 0) {
                $inventoryDirectoryServer = $directoryServer
                break
            }
            $directoryErrors.Add("${directoryServer}: returned no matching server computers.")
        }
        catch {
            $directoryErrors.Add("${directoryServer}: $($_.Exception.Message)")
            Write-Status Warning "LDAP inventory failed on $directoryServer; trying the next available controller"
        }
        finally {
            if ($searchResults) { $searchResults.Dispose() }
            if ($directorySearcher) { $directorySearcher.Dispose() }
            if ($directoryEntry) { $directoryEntry.Dispose() }
        }
    }

    if ($computers.Count -eq 0) {
        throw "No enabled Windows Server computers with DNS host names were returned. LDAP attempts: $($directoryErrors -join ' | ')"
    }

    Write-Status Success "LDAP inventory completed through $inventoryDirectoryServer"

    Write-Status Success "Discovered $($computers.Count) candidate server(s)"

    $inventory = [Collections.Concurrent.ConcurrentBag[object]]::new()
    $coverage = [Collections.Concurrent.ConcurrentBag[object]]::new()
    $remotePort = if ($UseSsl) { 5986 } else { 5985 }

    $computers | ForEach-Object -Parallel {
        $computer = $_
        $inventoryBag = $using:inventory
        $coverageBag = $using:coverage
        $port = $using:remotePort
        $connectTimeout = $using:ConnectionTimeoutSeconds
        $operationTimeout = $using:OperationTimeoutSeconds
        $includeSpecial = [bool] $using:IncludeSpecialShares
        $ssl = [bool] $using:UseSsl
        $credentialValue = $using:Credential
        $target = [string] $computer.DNSHostName
        $started = Get-Date

        try {
            $tcpClient = [Net.Sockets.TcpClient]::new()
            try {
                $connectTask = $tcpClient.ConnectAsync($target, $port)
                if (-not $connectTask.Wait([TimeSpan]::FromSeconds($connectTimeout))) {
                    throw "TCP/$port connection timed out after $connectTimeout second(s)."
                }
                if (-not $tcpClient.Connected) {
                    throw "TCP/$port is not reachable."
                }
            }
            finally {
                $tcpClient.Dispose()
            }

            $invokeParameters = @{
                ComputerName = $target
                ScriptBlock = {
                    param([bool] $IncludeSpecial)

                    $shareRows = [Collections.Generic.List[object]]::new()
                    $queryErrors = [Collections.Generic.List[string]]::new()
                    $shares = @(Get-SmbShare -ErrorAction Stop)

                    if (-not $IncludeSpecial) {
                        $shares = @($shares | Where-Object { -not $_.Special })
                    }

                    foreach ($share in $shares) {
                        try {
                            $accessRules = @(Get-SmbShareAccess -Name $share.Name -ErrorAction Stop)
                            if ($accessRules.Count -eq 0) {
                                $shareRows.Add([PSCustomObject]@{
                                    ShareName = [string] $share.Name
                                    Path = [string] $share.Path
                                    Description = [string] $share.Description
                                    ScopeName = [string] $share.ScopeName
                                    ShareState = [string] $share.ShareState
                                    ShareType = [string] $share.ShareType
                                    Special = [bool] $share.Special
                                    FolderEnumerationMode = [string] $share.FolderEnumerationMode
                                    CachingMode = [string] $share.CachingMode
                                    ConcurrentUserLimit = [uint32] $share.ConcurrentUserLimit
                                    ContinuouslyAvailable = [bool] $share.ContinuouslyAvailable
                                    EncryptData = [bool] $share.EncryptData
                                    AccountName = $null
                                    AccessControlType = $null
                                    AccessRight = $null
                                })
                            }
                            else {
                                foreach ($rule in $accessRules) {
                                    $shareRows.Add([PSCustomObject]@{
                                        ShareName = [string] $share.Name
                                        Path = [string] $share.Path
                                        Description = [string] $share.Description
                                        ScopeName = [string] $share.ScopeName
                                        ShareState = [string] $share.ShareState
                                        ShareType = [string] $share.ShareType
                                        Special = [bool] $share.Special
                                        FolderEnumerationMode = [string] $share.FolderEnumerationMode
                                        CachingMode = [string] $share.CachingMode
                                        ConcurrentUserLimit = [uint32] $share.ConcurrentUserLimit
                                        ContinuouslyAvailable = [bool] $share.ContinuouslyAvailable
                                        EncryptData = [bool] $share.EncryptData
                                        AccountName = [string] $rule.AccountName
                                        AccessControlType = [string] $rule.AccessControlType
                                        AccessRight = [string] $rule.AccessRight
                                    })
                                }
                            }
                        }
                        catch {
                            $queryErrors.Add("Share '$($share.Name)': $($_.Exception.Message)")
                        }
                    }

                    [PSCustomObject]@{
                        ComputerName = $env:COMPUTERNAME
                        Shares = @($shareRows)
                        ShareCount = $shares.Count
                        QueryErrors = @($queryErrors)
                    }
                }
                ArgumentList = @($includeSpecial)
                SessionOption = New-PSSessionOption -OpenTimeout ($connectTimeout * 1000) -OperationTimeout ($operationTimeout * 1000)
                ErrorAction = 'Stop'
            }
            if ($ssl) { $invokeParameters.UseSSL = $true }
            if ($credentialValue) { $invokeParameters.Credential = $credentialValue }

            $remoteResult = Invoke-Command @invokeParameters
            foreach ($row in @($remoteResult.Shares)) {
                $inventoryBag.Add([PSCustomObject][ordered]@{
                    Server = $target
                    CollectionMethod = 'WinRM/Get-SmbShare'
                    PermissionCoverage = 'Share ACL collected'
                    ADComputerName = [string] $computer.Name
                    OperatingSystem = [string] $computer.OperatingSystem
                    OperatingSystemVersion = [string] $computer.OperatingSystemVersion
                    IPv4Address = [string] $computer.IPv4Address
                    LastLogonDate = $computer.LastLogonDate
                    ShareName = $row.ShareName
                    Path = $row.Path
                    Description = $row.Description
                    ScopeName = $row.ScopeName
                    ShareState = $row.ShareState
                    ShareType = $row.ShareType
                    Special = $row.Special
                    FolderEnumerationMode = $row.FolderEnumerationMode
                    CachingMode = $row.CachingMode
                    ConcurrentUserLimit = $row.ConcurrentUserLimit
                    ContinuouslyAvailable = $row.ContinuouslyAvailable
                    EncryptData = $row.EncryptData
                    AccountName = $row.AccountName
                    AccessControlType = $row.AccessControlType
                    AccessRight = $row.AccessRight
                })
            }

            $queryErrors = @($remoteResult.QueryErrors)
            $status = if ($queryErrors.Count -gt 0) { 'PartialSuccess' } else { 'Success' }
            $coverageBag.Add([PSCustomObject][ordered]@{
                Server = $target
                ADComputerName = [string] $computer.Name
                OperatingSystem = [string] $computer.OperatingSystem
                OperatingSystemVersion = [string] $computer.OperatingSystemVersion
                IPv4Address = [string] $computer.IPv4Address
                LastLogonDate = $computer.LastLogonDate
                Port = $port
                Status = $status
                ShareCount = [int] $remoteResult.ShareCount
                ResultRowCount = @($remoteResult.Shares).Count
                DurationSeconds = [math]::Round(((Get-Date) - $started).TotalSeconds, 2)
                Error = $queryErrors -join ' | '
            })
        }
        catch {
            $winRmError = $_.Exception.Message
            $fallbackShares = [Collections.Generic.List[object]]::new()
            $fallbackError = $null
            $smbReachable = $false

            try {
                $smbClient = [Net.Sockets.TcpClient]::new()
                try {
                    $smbTask = $smbClient.ConnectAsync($target, 445)
                    if (-not $smbTask.Wait([TimeSpan]::FromSeconds($connectTimeout))) {
                        throw "TCP/445 connection timed out after $connectTimeout second(s)."
                    }
                    if (-not $smbClient.Connected) {
                        throw 'TCP/445 is not reachable.'
                    }
                    $smbReachable = $true
                }
                finally {
                    $smbClient.Dispose()
                }

                try {
                    [void] [SmbInventory.NativeMethods]
                }
                catch {
                    $nativeSource = @'
using System;
using System.Runtime.InteropServices;

namespace SmbInventory {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHARE_INFO_1 {
        [MarshalAs(UnmanagedType.LPWStr)] public string shi1_netname;
        public uint shi1_type;
        [MarshalAs(UnmanagedType.LPWStr)] public string shi1_remark;
    }

    public static class NativeMethods {
        [DllImport("Netapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int NetShareEnum(
            string servername,
            int level,
            out IntPtr bufptr,
            int prefmaxlen,
            out int entriesread,
            out int totalentries,
            ref int resume_handle);

        [DllImport("Netapi32.dll", SetLastError = true)]
        public static extern int NetApiBufferFree(IntPtr buffer);
    }
}
'@
                    try {
                        Add-Type -TypeDefinition $nativeSource -ErrorAction Stop
                    }
                    catch {
                        [void] [SmbInventory.NativeMethods]
                    }
                }

                $resumeHandle = 0
                $moreData = $true
                while ($moreData) {
                    $buffer = [IntPtr]::Zero
                    $entriesRead = 0
                    $totalEntries = 0
                    $resultCode = [SmbInventory.NativeMethods]::NetShareEnum(
                        "\\$target",
                        1,
                        [ref] $buffer,
                        -1,
                        [ref] $entriesRead,
                        [ref] $totalEntries,
                        [ref] $resumeHandle
                    )

                    try {
                        if ($resultCode -notin @(0, 234)) {
                            throw "NetShareEnum failed with Win32 error ${resultCode}: $([ComponentModel.Win32Exception]::new($resultCode).Message)"
                        }

                        $structureSize = [Runtime.InteropServices.Marshal]::SizeOf[SmbInventory.SHARE_INFO_1]()
                        for ($index = 0; $index -lt $entriesRead; $index++) {
                            $itemPointer = [IntPtr]::Add($buffer, $index * $structureSize)
                            $share = [Runtime.InteropServices.Marshal]::PtrToStructure[SmbInventory.SHARE_INFO_1]($itemPointer)
                            $special = (($share.shi1_type -band 0x80000000) -ne 0)
                            if (-not $includeSpecial -and $special) {
                                continue
                            }

                            $typeCode = ($share.shi1_type -band 0x000000FF)
                            $typeName = switch ($typeCode) {
                                0 { 'Disk' }
                                1 { 'PrintQueue' }
                                2 { 'Device' }
                                3 { 'IPC' }
                                default { "Unknown ($typeCode)" }
                            }

                            $fallbackShares.Add([PSCustomObject]@{
                                ShareName = [string] $share.shi1_netname
                                Description = [string] $share.shi1_remark
                                ShareType = $typeName
                                Special = $special
                            })
                        }
                    }
                    finally {
                        if ($buffer -ne [IntPtr]::Zero) {
                            [void] [SmbInventory.NativeMethods]::NetApiBufferFree($buffer)
                        }
                    }

                    $moreData = ($resultCode -eq 234)
                }

                foreach ($share in $fallbackShares) {
                    $inventoryBag.Add([PSCustomObject][ordered]@{
                        Server = $target
                        CollectionMethod = 'SMB/NetShareEnum'
                        PermissionCoverage = 'Not collected; share inventory only'
                        ADComputerName = [string] $computer.Name
                        OperatingSystem = [string] $computer.OperatingSystem
                        OperatingSystemVersion = [string] $computer.OperatingSystemVersion
                        IPv4Address = [string] $computer.IPv4Address
                        LastLogonDate = $computer.LastLogonDate
                        ShareName = $share.ShareName
                        Path = $null
                        Description = $share.Description
                        ScopeName = $null
                        ShareState = $null
                        ShareType = $share.ShareType
                        Special = $share.Special
                        FolderEnumerationMode = $null
                        CachingMode = $null
                        ConcurrentUserLimit = $null
                        ContinuouslyAvailable = $null
                        EncryptData = $null
                        AccountName = $null
                        AccessControlType = $null
                        AccessRight = $null
                    })
                }
            }
            catch {
                $fallbackError = $_.Exception.Message
            }

            $status = if ($fallbackError -eq $null) {
                'ShareInventoryOnly'
            }
            elseif (-not $smbReachable) {
                'SmbUnreachable'
            }
            elseif ($fallbackError -match 'error 5:|Access is denied') {
                'SmbAccessDenied'
            }
            elseif ($winRmError -match 'Access is denied') {
                'WinRmAccessDeniedAndSmbFallbackFailed'
            }
            elseif ($winRmError -match '0x80090322') {
                'WinRmKerberosFailureAndSmbFallbackFailed'
            }
            else {
                'AllCollectionMethodsFailed'
            }

            $coverageBag.Add([PSCustomObject][ordered]@{
                Server = $target
                ADComputerName = [string] $computer.Name
                OperatingSystem = [string] $computer.OperatingSystem
                OperatingSystemVersion = [string] $computer.OperatingSystemVersion
                IPv4Address = [string] $computer.IPv4Address
                LastLogonDate = $computer.LastLogonDate
                Port = if ($fallbackError -eq $null -or $smbReachable) { 445 } else { $port }
                Status = $status
                ShareCount = $fallbackShares.Count
                ResultRowCount = $fallbackShares.Count
                DurationSeconds = [math]::Round(((Get-Date) - $started).TotalSeconds, 2)
                Error = "WinRM: $winRmError | SMB fallback: $fallbackError"
            })
        }
    } -ThrottleLimit $ThrottleLimit

    $inventoryRows = @($inventory | Sort-Object Server, ShareName, AccountName, AccessControlType, AccessRight)
    $coverageRows = @($coverage | Sort-Object Server)

    $inventoryHeaders = @(
        'Server', 'CollectionMethod', 'PermissionCoverage', 'ADComputerName', 'OperatingSystem', 'OperatingSystemVersion', 'IPv4Address',
        'LastLogonDate', 'ShareName', 'Path', 'Description', 'ScopeName', 'ShareState',
        'ShareType', 'Special', 'FolderEnumerationMode', 'CachingMode', 'ConcurrentUserLimit',
        'ContinuouslyAvailable', 'EncryptData', 'AccountName', 'AccessControlType', 'AccessRight'
    )
    $coverageHeaders = @(
        'Server', 'ADComputerName', 'OperatingSystem', 'OperatingSystemVersion', 'IPv4Address',
        'LastLogonDate', 'Port', 'Status', 'ShareCount', 'ResultRowCount', 'DurationSeconds', 'Error'
    )

    $resolvedOutputPath = Write-CsvFile -Data $inventoryRows -Path $OutputPath -Headers $inventoryHeaders
    $resolvedCoveragePath = Write-CsvFile -Data $coverageRows -Path $CoverageOutputPath -Headers $coverageHeaders

    $successfulServers = @($coverageRows | Where-Object Status -in @('Success', 'PartialSuccess', 'ShareInventoryOnly')).Count
    $failedServers = $coverageRows.Count - $successfulServers
    $uniqueShares = @($inventoryRows | Select-Object Server, ShareName -Unique).Count

    Write-Status Success "Exported $($inventoryRows.Count) share inventory/access row(s) covering $uniqueShares share(s) to $resolvedOutputPath"
    Write-Status Success "Exported coverage for $($coverageRows.Count) server(s) to $resolvedCoveragePath"
    Write-Status Success "Completed: discovered=$($computers.Count); queried=$successfulServers; failed=$failedServers; shares=$uniqueShares; access rows=$($inventoryRows.Count)"

    $coverageRows |
        Group-Object Status |
        Sort-Object Name |
        ForEach-Object {
            [PSCustomObject]@{
                Status = $_.Name
                ServerCount = $_.Count
            }
        }
}
catch {
    Write-Error $_
    exit 1
}
