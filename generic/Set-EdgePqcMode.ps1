#requires -Version 7.0
<#
.SYNOPSIS
Creates and manages an isolated Microsoft Edge TLS 1.3 / hybrid-PQC test profile.

.DESCRIPTION
Set-EdgePqcMode.ps1 creates a dedicated Edge launcher that:
  * requires TLS 1.3 by passing Chromium's --ssl-version-min=tls1.3 switch;
  * uses an isolated user-data directory;
  * relies on modern Edge's built-in post-quantum key-agreement offering;
  * permits normal classical X25519 fallback when the server does not support hybrid PQC;
  * can disable QUIC for easier TCP/TLS validation;
  * can collect an Edge NetLog for protocol evidence.

This script does NOT claim to enforce X25519MLKEM768-only negotiation. Current Edge does
not expose a supported enterprise policy for strict hybrid-only key agreement. A successful
TLS 1.3 connection has forward secrecy against later compromise of the server certificate's
RSA private key, but only a connection that actually negotiates hybrid ML-KEM adds protection
against a future quantum attack on classical ECDHE.

.PARAMETER Enable
Create/update the isolated test profile launcher and optionally launch it.

.PARAMETER Disable
Remove the launcher and state file. Optionally remove the isolated profile and NetLog.

.PARAMETER Status
Report the current configuration without changing it.

.PARAMETER DisableQuic
With -Enable, adds --disable-quic so traffic uses TCP/TLS rather than HTTP/3 over QUIC.
Recommended for deterministic testing.

.PARAMETER Launch
With -Enable, launches the isolated Edge profile after creating the launcher.

.PARAMETER StartUrl
Initial HTTPS URL opened by the isolated test profile.

.PARAMETER CleanupTestProfile
With -Disable, removes the isolated Edge user-data directory and NetLog after confirmation
unless -Force is also supplied.

.PARAMETER Force
Suppresses confirmation for profile cleanup and overwrites a previous test shortcut.

.EXAMPLE
.\Set-EdgePqcMode.ps1 -Enable -DisableQuic -Launch

.EXAMPLE
.\Set-EdgePqcMode.ps1 -Status

.EXAMPLE
.\Set-EdgePqcMode.ps1 -Disable -CleanupTestProfile -Force
#>

[CmdletBinding(DefaultParameterSetName = 'Status', SupportsShouldProcess)]
param(
    [Parameter(Mandatory, ParameterSetName = 'Enable')]
    [switch]$Enable,

    [Parameter(Mandatory, ParameterSetName = 'Disable')]
    [switch]$Disable,

    [Parameter(Mandatory, ParameterSetName = 'Status')]
    [switch]$Status,

    [Parameter(ParameterSetName = 'Enable')]
    [switch]$DisableQuic,

    [Parameter(ParameterSetName = 'Enable')]
    [switch]$Launch,

    [Parameter(ParameterSetName = 'Enable')]
    [ValidatePattern('^https://')]
    [string]$StartUrl = 'https://www.cloudflare.com/ssl/encrypted-sni/',

    [Parameter(ParameterSetName = 'Disable')]
    [switch]$CleanupTestProfile,

    [Parameter(ParameterSetName = 'Enable')]
    [Parameter(ParameterSetName = 'Disable')]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptVersion = '1.0.1'
# v1.0.1: Force Edge candidate discovery to an array under StrictMode.
$AppRoot = Join-Path $env:LOCALAPPDATA 'EdgePqcMode'
$ProfileRoot = Join-Path $AppRoot 'EdgeProfile'
$NetLogPath = Join-Path $AppRoot 'edge-netlog.json'
$StatePath = Join-Path $AppRoot 'state.json'
$DesktopPath = [Environment]::GetFolderPath('Desktop')
$ShortcutPath = Join-Path $DesktopPath 'Microsoft Edge - TLS 1.3 Safe.lnk'

function Write-Step {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Cyan
}

function Write-Good {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Get-EdgeExecutable {
    $Candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }

    # Force array semantics under StrictMode when exactly one Edge path is found.
    $Candidates = @($Candidates)

    if ($Candidates.Count -eq 0) {
        throw 'Microsoft Edge was not found in the standard installation locations.'
    }

    return $Candidates[0]
}

function Get-FileVersionSafe {
    param([Parameter(Mandatory)][string]$Path)
    try {
        return [version](Get-Item -LiteralPath $Path).VersionInfo.ProductVersion
    }
    catch {
        return $null
    }
}

function Get-PqPolicyState {
    $PolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    $Value = $null
    try {
        $Value = (Get-ItemProperty -LiteralPath $PolicyPath -Name 'PostQuantumKeyAgreementEnabled' -ErrorAction Stop).PostQuantumKeyAgreementEnabled
    }
    catch {
        $Value = $null
    }

    [pscustomobject]@{
        RegistryPath = $PolicyPath
        Value = $Value
        Present = $null -ne $Value
    }
}

function New-EdgeShortcut {
    param(
        [Parameter(Mandatory)][string]$EdgePath,
        [Parameter(Mandatory)][string]$Arguments
    )

    $Shell = New-Object -ComObject WScript.Shell
    $Shortcut = $Shell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $EdgePath
    $Shortcut.Arguments = $Arguments
    $Shortcut.WorkingDirectory = Split-Path -Parent $EdgePath
    $Shortcut.IconLocation = "$EdgePath,0"
    $Shortcut.Description = 'Isolated Edge test profile: TLS 1.3 required, hybrid PQ offered when supported'
    $Shortcut.Save()
}

function Read-State {
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        return $null
    }

    try {
        return Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    }
    catch {
        Write-Warn "State file exists but could not be parsed: $StatePath"
        return $null
    }
}

function Show-Status {
    $EdgePath = Get-EdgeExecutable
    $EdgeVersion = Get-FileVersionSafe -Path $EdgePath
    $State = Read-State
    $PqPolicy = Get-PqPolicyState

    Write-Host ''
    Write-Host "Set-EdgePqcMode.ps1 v$ScriptVersion" -ForegroundColor White
    Write-Host 'Edge TLS 1.3 / hybrid-PQC test profile status' -ForegroundColor White
    Write-Host ('-' * 62)

    [pscustomobject]@{
        EdgePath = $EdgePath
        EdgeVersion = if ($EdgeVersion) { $EdgeVersion.ToString() } else { 'Unknown' }
        Enabled = [bool]($State -and (Test-Path -LiteralPath $ShortcutPath))
        ShortcutPath = $ShortcutPath
        ShortcutExists = Test-Path -LiteralPath $ShortcutPath
        ProfilePath = $ProfileRoot
        ProfileExists = Test-Path -LiteralPath $ProfileRoot
        NetLogPath = $NetLogPath
        NetLogExists = Test-Path -LiteralPath $NetLogPath
        QuicDisabled = if ($State) { [bool]$State.DisableQuic } else { $false }
        TlsMinimum = if ($State) { [string]$State.TlsMinimum } else { 'Not configured by this tool' }
        PqEdgePolicyPresent = $PqPolicy.Present
        PqEdgePolicyValue = if ($PqPolicy.Present) { $PqPolicy.Value } else { 'Not configured' }
    } | Format-List

    if ($EdgeVersion -and $EdgeVersion.Major -ge 147) {
        Write-Good 'Edge 147 or later: post-quantum key agreement is built in and the old PQ policy is obsolete.'
    }
    elseif ($EdgeVersion -and $EdgeVersion.Major -ge 120) {
        if ($PqPolicy.Present -and [int]$PqPolicy.Value -eq 0) {
            Write-Warn 'The Edge PostQuantumKeyAgreementEnabled policy is explicitly disabled.'
        }
        else {
            Write-Good 'Edge 120-146: PQ key agreement should be offered unless explicitly disabled by policy.'
        }
    }
    else {
        Write-Warn 'This Edge version predates documented PQ key-agreement support. Upgrade Edge before testing.'
    }

    Write-Warn 'Status proves launcher configuration, not the key-exchange group negotiated by any particular site.'
    Write-Host 'Use edge://net-export in the isolated profile, or inspect the generated NetLog, for connection-level evidence.' -ForegroundColor Gray
}

function Enable-Mode {
    $EdgePath = Get-EdgeExecutable
    $EdgeVersion = Get-FileVersionSafe -Path $EdgePath
    $PqPolicy = Get-PqPolicyState

    if ($EdgeVersion -and $EdgeVersion.Major -lt 120) {
        throw "Edge $EdgeVersion is too old for the documented PQ key-agreement feature. Upgrade Edge first."
    }

    if ($EdgeVersion -and $EdgeVersion.Major -lt 147 -and $PqPolicy.Present -and [int]$PqPolicy.Value -eq 0) {
        throw 'PostQuantumKeyAgreementEnabled is disabled by machine policy. This script will not override corporate policy.'
    }

    if ((Test-Path -LiteralPath $ShortcutPath) -and -not $Force) {
        throw "The test shortcut already exists. Use -Status, -Disable, or rerun -Enable with -Force: $ShortcutPath"
    }

    New-Item -ItemType Directory -Path $AppRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $ProfileRoot -Force | Out-Null

    $ArgumentList = [System.Collections.Generic.List[string]]::new()
    $ArgumentList.Add('--ssl-version-min=tls1.3')
    $ArgumentList.Add('--ssl-version-max=tls1.3')
    $ArgumentList.Add("--user-data-dir=`"$ProfileRoot`"")
    $ArgumentList.Add('--no-first-run')
    $ArgumentList.Add('--no-default-browser-check')
    $ArgumentList.Add("--log-net-log=`"$NetLogPath`"")
    $ArgumentList.Add('--net-log-capture-mode=IncludeSensitive')

    if ($DisableQuic) {
        $ArgumentList.Add('--disable-quic')
    }

    $ArgumentList.Add($StartUrl)
    $Arguments = $ArgumentList -join ' '

    if ($PSCmdlet.ShouldProcess($ShortcutPath, 'Create isolated Edge TLS 1.3 test launcher')) {
        New-EdgeShortcut -EdgePath $EdgePath -Arguments $Arguments

        $State = [ordered]@{
            ScriptVersion = $ScriptVersion
            EnabledUtc = [DateTime]::UtcNow.ToString('o')
            EdgePath = $EdgePath
            EdgeVersion = if ($EdgeVersion) { $EdgeVersion.ToString() } else { $null }
            ShortcutPath = $ShortcutPath
            ProfilePath = $ProfileRoot
            NetLogPath = $NetLogPath
            TlsMinimum = 'TLS 1.3'
            TlsMaximum = 'TLS 1.3'
            DisableQuic = [bool]$DisableQuic
            StartUrl = $StartUrl
            Arguments = $Arguments
            StrictHybridOnly = $false
            PqBehavior = 'Edge offers hybrid post-quantum key agreement when supported; classical fallback remains allowed.'
        }
        $State | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $StatePath -Encoding utf8

        Write-Good "Created test launcher: $ShortcutPath"
        Write-Good "Isolated profile: $ProfileRoot"
        Write-Good 'TLS protocol floor and ceiling are both set to TLS 1.3 for this launcher.'
        if ($DisableQuic) {
            Write-Good 'QUIC is disabled for this launcher; tests use TCP/TLS.'
        }
        else {
            Write-Warn 'QUIC remains allowed. Use -DisableQuic on a future -Enable run for easier TCP/TLS validation.'
        }
        Write-Warn "NetLog may contain sensitive URLs and headers: $NetLogPath"
        Write-Warn 'Hybrid PQ is preferred/offered by modern Edge, but classical X25519 fallback is intentionally allowed.'
        Write-Warn 'The launcher configuration alone does not prove that a specific site negotiated X25519MLKEM768.'
    }

    if ($Launch) {
        Write-Step 'Launching the isolated Microsoft Edge test profile.'
        Start-Process -FilePath $EdgePath -ArgumentList $Arguments
    }
}

function Disable-Mode {
    $State = Read-State

    if ($PSCmdlet.ShouldProcess($ShortcutPath, 'Remove isolated Edge TLS 1.3 test launcher')) {
        if (Test-Path -LiteralPath $ShortcutPath) {
            Remove-Item -LiteralPath $ShortcutPath -Force
            Write-Good "Removed test launcher: $ShortcutPath"
        }
        else {
            Write-Warn 'Test launcher was not present.'
        }

        if (Test-Path -LiteralPath $StatePath) {
            Remove-Item -LiteralPath $StatePath -Force
            Write-Good "Removed state file: $StatePath"
        }
    }

    if ($CleanupTestProfile) {
        $Proceed = $Force
        if (-not $Proceed) {
            $Choice = Read-Host "Delete isolated profile and NetLog under '$AppRoot'? Type DELETE to continue"
            $Proceed = $Choice -ceq 'DELETE'
        }

        if ($Proceed) {
            $UsingProfile = Get-CimInstance Win32_Process -Filter "Name = 'msedge.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and $_.CommandLine.Contains($ProfileRoot, [StringComparison]::OrdinalIgnoreCase) }

            if ($UsingProfile) {
                throw 'The isolated Edge profile is still running. Close its Edge windows and retry cleanup.'
            }

            if ($PSCmdlet.ShouldProcess($AppRoot, 'Delete isolated Edge profile and evidence files')) {
                Remove-Item -LiteralPath $AppRoot -Recurse -Force -ErrorAction SilentlyContinue
                Write-Good "Removed isolated profile and NetLog: $AppRoot"
            }
        }
        else {
            Write-Warn 'Profile cleanup cancelled. The launcher is disabled, but test data remains locally.'
        }
    }
    elseif (Test-Path -LiteralPath $ProfileRoot) {
        Write-Warn "The isolated profile remains for reuse: $ProfileRoot"
        Write-Host 'Run -Disable -CleanupTestProfile when you want to delete it.' -ForegroundColor Gray
    }

    if ($State) {
        Write-Good 'Normal Edge and Windows-wide Schannel settings were not changed by this tool.'
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Enable'  { Enable-Mode }
    'Disable' { Disable-Mode }
    'Status'  { Show-Status }
    default   { throw 'Unexpected parameter set.' }
}
