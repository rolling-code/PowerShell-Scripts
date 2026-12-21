<#
.SYNOPSIS
ARTEX REST API assessment automation, version 3.1.0 (PowerShell 7+).
.DESCRIPTION
-PreflightOnly validates local API and authentication without creating a task.
-Start creates a task (ARTEX launches asynchronously), monitors it and exports evidence.
-Status monitors an existing task ID and exports evidence. -TaskId is required.
No passwords or JWTs are written to disk. Approval bypass (Turbo) is explicitly off.
Task target gate is explicitly on. Native scope/egress policy still applies.
Requires an operator's ARTEX password, requested securely at runtime.
.EXAMPLE
.\Start-ArtexAssessment.ps1 -PreflightOnly
.EXAMPLE
.\Start-ArtexAssessment.ps1 -Start -Domain 'https://example.org' -PromptFilepath 'C:\Tests\web.txt' -CampaignOutputFolder 'C:\Tests\Campaigns'
.EXAMPLE
.\Start-ArtexAssessment.ps1 -Status -TaskId 123 -CampaignOutputFolder 'C:\Tests\Campaigns'
#>
[CmdletBinding(DefaultParameterSetName='Preflight')]
param(
    [Parameter(ParameterSetName='Preflight')][switch]$PreflightOnly,
    [Parameter(Mandatory,ParameterSetName='Start')][switch]$Start,
    [Parameter(Mandatory,ParameterSetName='Status')][switch]$Status,
    [Parameter(Mandatory,ParameterSetName='Start')][Alias('Target')][string]$Domain,
    [Parameter(Mandatory,ParameterSetName='Start')][string]$PromptFilepath,
    [Parameter(Mandatory,ParameterSetName='Status')][ValidateRange(1,2147483647)][int]$TaskId,
    [string]$RepositoryPath='C:\Tools\ARTEX',
    [string]$ArtexUrl='http://127.0.0.1:8787',
    [Alias('CampaignRoot')][string]$CampaignOutputFolder='C:\Tools\ARTEX-Campaigns',
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9_-]{0,49}$')][string]$Profile='Custom',
    [ValidateRange(10,3600)][int]$PollSeconds=15,
    [ValidateRange(1,720)][int]$MaxMonitorMinutes=30,
    [ValidateRange(600,86400)][int]$TaskTimeoutSeconds=1800,
    [string]$Username='ARTEX',
    [switch]$NoMonitor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Say([string]$m,[string]$c='Cyan') { Write-Host $m -ForegroundColor $c }
function Save-Json([object]$obj,[string]$path) {
    $json=ConvertTo-Json -InputObject $obj -Depth 30
    [IO.File]::WriteAllText($path,$json,[Text.UTF8Encoding]::new($false))
}
function Api([string]$method,[string]$path,[object]$body=$null) {
    $uri=$script:BaseUrl+$path
    $params=@{Uri=$uri;Method=$method;TimeoutSec=25;Headers=@{Authorization="Bearer $script:Jwt"};MaximumRedirection=0;ErrorAction='Stop'}
    if ($null -ne $body) { $params.ContentType='application/json';$params.Body=(ConvertTo-Json -InputObject $body -Depth 20 -Compress) }
    return Invoke-RestMethod @params
}
function Optional-Export([string]$route,[string]$filename,[string]$folder) {
    try {
        $data=Api 'GET' $route
        Save-Json $data (Join-Path $folder $filename)
        Say "[+] Exported $filename" Green
    } catch {
        Say "[!] $filename unavailable: $($_.Exception.Message)" Yellow
    }
}
function Field([object]$item,[string]$name,[object]$fallback=$null) {
    if ($null -ne $item -and $null -ne $item.PSObject.Properties[$name]) {
        $value=$item.PSObject.Properties[$name].Value
        if ($null -ne $value) { return $value }
    }
    return $fallback
}
function Task-Metrics([object]$t) {
    $tok=Field $t 'tokens'
    $find=Field $t 'findings'
    $planning=Field $t 'planning'
    $parts=@(
        "status=$(Field $t 'status' 'unknown')",
        "goals=$(Field $t 'goals_met' '?')/$(Field $t 'goals_total' '?')",
        "workers=$(Field $t 'in_flight' '?')",
        "tokens_in=$(Field $tok 'input_tokens' '?')",
        "tokens_out=$(Field $tok 'output_tokens' '?')"
    )
    if ($null -ne $planning) { $parts += "planning=$((ConvertTo-Json -InputObject $planning -Depth 4 -Compress))" }
    if ($null -ne $find) { $parts += "findings=$((ConvertTo-Json -InputObject $find -Depth 4 -Compress))" }
    return ($parts -join ' | ')
}
function Export-Evidence([string]$id,[string]$folder) {
    $exports = @(
        @{Route="/api/tasks/$id";Name='task.json'},
        @{Route="/api/tasks/$id/outcome";Name='outcome.json'},
        @{Route="/api/tasks/$id/coverage";Name='coverage.json'},
        @{Route="/api/tasks/$id/coverage/frontier";Name='frontier.json'},
        @{Route="/api/tasks/$id/egress";Name='egress.json'},
        @{Route="/api/tasks/$id/goals";Name='goals.json'},
        @{Route="/api/tasks/$id/scope";Name='scope.json'}
    )
    foreach ($entry in $exports) { Optional-Export $entry.Route $entry.Name $folder }
    Say '[!] Task-scoped findings/report/export routes need separate contract validation; no claim of full evidence export.' Yellow
}

Say 'ARTEX autonomous assessment launcher v3.1.0' White
if (-not (Test-Path -LiteralPath $RepositoryPath -PathType Container)) { throw "ARTEX source directory missing: $RepositoryPath" }
$uri=$null
if (-not [Uri]::TryCreate($ArtexUrl,[UriKind]::Absolute,[ref]$uri) -or $uri.Host -notin @('localhost','127.0.0.1','::1') -or $uri.Scheme -ne 'http') {
    throw 'This version supports only the local HTTP ARTEX endpoint (127.0.0.1 or localhost).'
}
$script:BaseUrl=$ArtexUrl.TrimEnd('/')
Say '[*] Checking ARTEX health'
$health=Invoke-RestMethod -Uri ($script:BaseUrl+'/api/health') -TimeoutSec 12
if ($null -ne $health -and $health.PSObject.Properties['ok'] -and -not $health.ok) { throw 'ARTEX health returned ok=false' }
Say '[+] ARTEX health endpoint reachable' Green

Say '[*] Authenticating to ARTEX locally (password not stored)'
$secure=Read-Host "ARTEX password for $Username" -AsSecureString
$plain=[System.Net.NetworkCredential]::new('', $secure).Password
try {
    $loginBody=@{username=$Username;password=$plain}|ConvertTo-Json -Compress
    $login=Invoke-RestMethod -Uri ($script:BaseUrl+'/api/auth/login') -Method Post -Body $loginBody -ContentType 'application/json' -TimeoutSec 20
} finally { $plain=$null;$loginBody=$null;$secure=$null }
if ([string]::IsNullOrWhiteSpace([string]$login.token)) { throw 'ARTEX login did not return a JWT.' }
$script:Jwt=[string]$login.token
$login=$null
try {
    $list=Api 'GET' '/api/tasks'
    Say '[+] Authentication and read-only tasks API passed' Green
    if ($PSCmdlet.ParameterSetName -eq 'Preflight') {
        Say '[+] Preflight complete. No task was created.' Green
        return
    }
    $stamp=(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
    if ($PSCmdlet.ParameterSetName -eq 'Start') {
        $source=(Resolve-Path -LiteralPath $PromptFilepath).ProviderPath
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Prompt must be a file.' }
        $prompt=[IO.File]::ReadAllText($source)
        if ([string]::IsNullOrWhiteSpace($prompt) -or $prompt.Length -gt 100000) { throw 'Prompt empty or too large.' }
        $target=$Domain.Trim()
        if ($target -match '\s' -or $target -match '@' -or $target -match '#') { throw 'Invalid target. Do not include credentials or fragments.' }
        $targetUri=$null
        if ($target.Contains('://')) {
            if (-not [Uri]::TryCreate($target,[UriKind]::Absolute,[ref]$targetUri) -or -not $targetUri.Host) { throw 'Invalid target URI.' }
            $hostname=$targetUri.DnsSafeHost
        } elseif ($target -match '^[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]{1,5})?$') {
            $hostname=($target -split ':')[0]
        } else { throw 'Invalid hostname or target URI.' }
        if ($prompt -notmatch [regex]::Escape($hostname)) { throw "Prompt does not explicitly contain target hostname '$hostname'. Refusing task creation." }
        $safe=($hostname -replace '[^a-zA-Z0-9.-]','_')
        $folder=Join-Path $CampaignOutputFolder "$stamp-$safe-$Profile"
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Copy-Item -LiteralPath $source -Destination (Join-Path $folder 'prompt.txt')
        $sha=(Get-FileHash -LiteralPath (Join-Path $folder 'prompt.txt') -Algorithm SHA256).Hash
        $body=@{
            name="CLI $Profile $hostname $stamp"
            description="Authorized controlled assessment: $target"
            goal=$prompt
            timeout_seconds=$TaskTimeoutSeconds
            target_gate=$true
            turbo=$false
            seed_first_intent=$false
            task_mode='goal'
        }
        Save-Json @{CreatedAtUtc=(Get-Date).ToUniversalTime().ToString('o');Target=$target;Profile=$Profile;PromptSha256=$sha;TaskCreated=$false;ApprovalBypass=$false} (Join-Path $folder 'campaign.json')
        Say '[*] Creating task; ARTEX automatically launches its asynchronous planner'
        $created=Api 'POST' '/api/tasks' $body
        if ([string]::IsNullOrWhiteSpace([string]$created.id)) { throw 'Task creation returned no ID. Inspect ARTEX server logs.' }
        $id=[string]$created.id
        Save-Json $created (Join-Path $folder 'task-created.json')
        Save-Json @{CreatedAtUtc=(Get-Date).ToUniversalTime().ToString('o');Target=$target;Profile=$Profile;PromptSha256=$sha;TaskCreated=$true;TaskId=$id;ApprovalBypass=$false} (Join-Path $folder 'campaign.json')
        Say "[+] Created task $id; target gate ON; Turbo OFF" Green
    } else {
        $id=[string]$TaskId
        $folder=Join-Path $CampaignOutputFolder "task-$id-$stamp"
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Say "[*] Monitoring existing task $id"
    }
    $until=[datetime]::MaxValue
    $terminal=$false
    $lastState=''
    $lastMetrics=''
    $pollFailures=0
    $events=Join-Path $folder 'task-progress.jsonl'
    if (-not $NoMonitor) {
        $until=(Get-Date).AddMinutes($MaxMonitorMinutes)
        while ((Get-Date) -lt $until) {
            try {
                $t=Api 'GET' ("/api/tasks/$id")
                $state=[string](Field $t 'status' 'unknown')
                $metric=Task-Metrics $t
                $now=(Get-Date).ToUniversalTime().ToString('o')
                $row=[ordered]@{utc=$now;task_id=$id;status=$state;metrics=$metric}
                [IO.File]::AppendAllText($events,((ConvertTo-Json -InputObject $row -Compress)+"`n"),[Text.UTF8Encoding]::new($false))
                if ($state -ne $lastState -or $metric -ne $lastMetrics) {
                    $color=if ($state -in @('failed','timeout','timed_out')) {'Red'} elseif ($state -in @('done','completed')) {'Green'} else {'Cyan'}
                    Say "[*] $now | Task $id | $metric" $color
                    $lastState=$state
                    $lastMetrics=$metric
                }
                $pollFailures=0
                if ($state -in @('done','completed','failed','timeout','timed_out','cancelled','canceled','stopped')) {
                    $terminal=$true
                    break
                }
            } catch {
                $pollFailures++
                Say "[!] Task polling error ($pollFailures): $($_.Exception.Message)" Yellow
                if ($pollFailures -ge 5) { Say '[!] Five consecutive polling errors; stopping monitor, not ARTEX task.' Yellow; break }
            }
            Start-Sleep -Seconds $PollSeconds
        }
        if (-not $terminal) { Say '[!] Monitoring ended without confirmed terminal status. Task may still be running.' Yellow }
    } else { Say '[!] -NoMonitor requested: task was created or selected, but execution is not awaited.' Yellow }
    Say '[*] Exporting available task evidence'
    Export-Evidence $id $folder
    $finalTask=$null
    $finalOutcome=$null
    try { $finalTask=Api 'GET' ("/api/tasks/$id") } catch { Say "[!] Final task read failed: $($_.Exception.Message)" Yellow }
    try { $finalOutcome=Api 'GET' ("/api/tasks/$id/outcome") } catch { Say "[!] Outcome read failed: $($_.Exception.Message)" Yellow }
    $finalState=[string](Field $finalTask 'status' 'unknown')
    $finalMetric=Task-Metrics $finalTask
    $outcomeStatus=[string](Field $finalOutcome 'status' 'unknown')
    $summary=[ordered]@{
        TaskId=$id
        TaskStatus=$finalState
        OutcomeStatus=$outcomeStatus
        MonitorTerminal=$terminal
        MonitorTimedOut=((-not $terminal) -and (-not $NoMonitor) -and ((Get-Date) -ge $until))
        MonitorStoppedWithoutTerminal=((-not $terminal) -and (-not $NoMonitor))
        Metrics=$finalMetric
        ToolCalls=(Field $finalOutcome 'tool_calls' $null)
        ResultInterpretation='Task status only; no independent target-traffic or SOC confirmation'
        ExportedAtUtc=(Get-Date).ToUniversalTime().ToString('o')
    }
    Save-Json $summary (Join-Path $folder 'execution-summary.json')
    if ($finalState -eq 'failed') { Say "[-] Task $id FAILED. Review task Sessions/Planner trace; model or worker error may be recorded there." Red }
    elseif ($finalState -in @('done','completed')) { Say "[+] Task $id reached terminal state $finalState. Validate actual tool calls and target traffic independently." Green }
    else { Say "[!] Task $id currently $finalState; no completion claim." Yellow }
    Say "[+] Local results: $folder" Green
    [pscustomobject]@{TaskId=$id;TaskStatus=$finalState;OutputFolder=$folder;MonitorTimedOut=$summary.MonitorTimedOut}
} finally {
    $script:Jwt=$null
}
