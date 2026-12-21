<#
.SYNOPSIS
Checks and starts local ARTEX on Docker Desktop with Ollama.
.DESCRIPTION
Version 1.4.2. Preserves existing .env and PostgreSQL data. Generates missing
secrets, validates TCP authentication (not trusted localhost authentication),
uses the Docker Desktop isolation overlay, builds all four required images,
reconciles Compose containers, and verifies /api/health. The optional
-ResetPostgresPassword rotates the database role password only when explicitly
requested, and synchronizes .env after successful TCP verification.
.EXAMPLE
.\Check-ArtexSetup.ps1 -RepositoryPath C:\Tools\ARTEX -SkipGitUpdate -SkipBuild -OpenBrowser
.EXAMPLE
.\Check-ArtexSetup.ps1 -ResetPostgresPassword -SkipBuild -SkipGitUpdate -ForceRecreate
#>
[CmdletBinding()]
param(
 [string]$RepositoryPath='C:\Tools\ARTEX',
 [string]$RepositoryUrl='https://github.com/BaaRai/ARTEX.git',
 [string]$Branch='main',
 [string]$OllamaModel='hf.co/unsloth/Qwen3.5-9B-GGUF:Q4_K_M',
 [string]$OllamaHostUrl='http://127.0.0.1:11434',
 [string]$OllamaContainerBaseUrl='http://host.docker.internal:11434/v1',
 [string]$ArtexUrl='http://127.0.0.1:8787',
 [switch]$SkipGitUpdate,
 [switch]$SkipBuild,
 [switch]$OpenBrowser,
 [switch]$ConfirmClone,
 [switch]$ForceRecreate,
 [switch]$ResetPostgresPassword
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Step([string]$m){Write-Host "[*] $m" -ForegroundColor Cyan}
function Pass([string]$m){Write-Host "[+] $m" -ForegroundColor Green}
function Secret {
 $b=New-Object byte[] 32
 $r=[Security.Cryptography.RandomNumberGenerator]::Create()
 try{$r.GetBytes($b)}finally{$r.Dispose()}
 return [BitConverter]::ToString($b).Replace('-','').ToLowerInvariant()
}
function Native([string[]]$a) {
 & docker @a
 if($LASTEXITCODE -ne 0){throw "Docker command failed (exit $LASTEXITCODE): $($a -join ' ')"}
}
function EnvGet([string]$key){
 foreach($line in $script:envLines){if($line -match ('^\s*'+[regex]::Escape($key)+'\s*=')){
  return (($line -split '=',2)[1]).Trim().Trim('"',"'")
 }}
 return ''
}
function EnvSet([string]$key,[string]$value){
 $found=$false
 for($i=0;$i -lt $script:envLines.Count;$i++){
  if($script:envLines[$i] -match ('^\s*'+[regex]::Escape($key)+'\s*=')){
   if(-not $found){$script:envLines[$i]="$key=$value";$found=$true}
   else{$script:envLines.RemoveAt($i);$i--}
  }
 }
 if(-not $found){$script:envLines.Add("$key=$value")}
}
function DbIp {
 $ip=(& docker inspect artex-postgres-1 --format '{{with index .NetworkSettings.Networks "artex_default"}}{{.IPAddress}}{{end}}' 2>$null | Out-String).Trim()
 if($LASTEXITCODE -ne 0 -or $ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$'){throw 'Cannot determine PostgreSQL Docker-network IPv4 address.'}
 return $ip
}
function DbCheck([string]$password) {
 $ip=DbIp
 # Match the independently verified psql command, including the Docker-network
 # address. Do not mistake trusted loopback authentication for a password check.
 # Docker -e passes the secret to a short-lived process; no value is printed.
 $out=@(& docker exec -e "PGPASSWORD=$password" artex-postgres-1 psql -X -w -h $ip -p 5432 -U artex -d artex -tAc 'SELECT current_user;' 2>&1)
 $code=$LASTEXITCODE
 if($code -ne 0){
  $message=($out -join ' ')
  if($message -match 'password authentication failed') { Write-Host '[!] PostgreSQL rejected the supplied password over TCP.' -ForegroundColor Yellow }
  else { Write-Host '[!] PostgreSQL TCP check failed for a reason other than confirmed password rejection.' -ForegroundColor Yellow }
  return $false
 }
 return (($out -join '').Trim() -eq 'artex')
}

Write-Host 'ARTEX local setup and readiness check v1.4.2' -ForegroundColor White
Step 'Checking Docker, Git and Ollama prerequisites'
foreach($cmd in @('docker','git','ollama')){if(-not(Get-Command $cmd -ErrorAction SilentlyContinue)){throw "Missing prerequisite: $cmd"}}
Native @('version','--format','{{.Server.Version}}')
$context=(& docker context show | Out-String).Trim()
$tags=Invoke-RestMethod -Uri ($OllamaHostUrl.TrimEnd('/')+'/api/tags') -TimeoutSec 15
if($OllamaModel -notin @($tags.models | ForEach-Object {$_.name})){throw "Ollama model not installed: $OllamaModel"}
Pass "Ollama model ready: $OllamaModel"
if(-not(Test-Path -LiteralPath $RepositoryPath -PathType Container)){
 if(-not $ConfirmClone){throw "ARTEX checkout missing: $RepositoryPath. Re-run with -ConfirmClone to clone."}
 Step 'Cloning ARTEX'
 & git clone --branch $Branch --single-branch $RepositoryUrl $RepositoryPath
 if($LASTEXITCODE -ne 0){throw 'Git clone failed'}
}
Push-Location $RepositoryPath
$previousPassword=[Environment]::GetEnvironmentVariable('POSTGRES_PASSWORD','Process')
$previousToken=[Environment]::GetEnvironmentVariable('ARTEX_RUNNER_TOKEN','Process')
try {
 if(-not(Test-Path '.git') -or -not(Test-Path 'docker-compose.yml')){throw 'Invalid ARTEX checkout'}
 $origin=(& git remote get-url origin | Out-String).Trim()
 $current=(& git branch --show-current | Out-String).Trim()
 if($origin -ne $RepositoryUrl -or $current -ne $Branch){throw 'Unexpected repository origin or branch'}
 if(-not $SkipGitUpdate){
  $dirty=@(& git status --porcelain)
  if($dirty.Count -eq 0){& git pull --ff-only origin $Branch;if($LASTEXITCODE -ne 0){throw 'Git update failed'}}
  else{Step 'Local repository changes detected; skipping Git update'}
 }
 $commit=(& git rev-parse --short HEAD | Out-String).Trim()
 Pass "Repository ready: $commit"
 $envPath=Join-Path $RepositoryPath '.env'
 $oldText=if(Test-Path -LiteralPath $envPath){[IO.File]::ReadAllText($envPath)}else{''}
 $script:envLines=[Collections.Generic.List[string]]::new()
 if($oldText){foreach($line in ($oldText -split '\r?\n')){$script:envLines.Add($line)}}
 $password=EnvGet 'POSTGRES_PASSWORD'
 if([string]::IsNullOrWhiteSpace($password) -or $password -eq 'change-me-please'){$password=Secret;EnvSet 'POSTGRES_PASSWORD' $password;Pass 'Generated PostgreSQL password for new configuration'}
 $token=EnvGet 'ARTEX_RUNNER_TOKEN'
 if([string]::IsNullOrWhiteSpace($token)){$token=Secret;EnvSet 'ARTEX_RUNNER_TOKEN' $token;Pass 'Generated runner token'}
 EnvSet 'ARTEX_BIND_ADDR' '127.0.0.1'
 EnvSet 'ARTEX_LLM_PROVIDER' 'ollama'
 EnvSet 'ARTEX_LLM_MODEL' $OllamaModel
 EnvSet 'ARTEX_LLM_BASE_URL' $OllamaContainerBaseUrl
 EnvSet 'ARTEX_UNTRUSTED_BOUNDARY' '1'
 EnvSet 'ARTEX_UPDATE_CHECK' '0'
 if($ResetPostgresPassword){
  Step 'Explicit PostgreSQL password reset requested'
  $running=(& docker inspect artex-postgres-1 --format '{{.State.Running}}' 2>$null | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or $running -ne 'true'){throw 'PostgreSQL container must be running to rotate password'}
  $newPassword=Secret
  $sql="ALTER ROLE artex WITH PASSWORD '$newPassword';"
  $null=@($sql | & docker exec -i artex-postgres-1 psql -X -q -v ON_ERROR_STOP=1 -U artex -d artex 2>&1)
  if($LASTEXITCODE -ne 0){throw 'Database password rotation failed; .env not changed'}
  if(-not(DbCheck $newPassword)){throw 'Password changed but TCP verification failed. Use local psql to recover.'}
  $password=$newPassword
  EnvSet 'POSTGRES_PASSWORD' $password
  Pass 'Database password rotated and verified over TCP'
 }
 $newText=($script:envLines -join "`n").TrimEnd([char[]]"`r`n")+"`n"
 if($newText -ne ($oldText -replace "`r`n","`n")){[IO.File]::WriteAllText($envPath,$newText,[Text.UTF8Encoding]::new($false));Pass '.env updated (secrets hidden)'}
 $env:POSTGRES_PASSWORD=$password
 $env:ARTEX_RUNNER_TOKEN=$token
 $args=@('compose','--env-file',$envPath,'-f','docker-compose.yml')
 if($context -eq 'desktop-linux'){
  if(-not(Test-Path 'docker-compose.desktop.yml')){throw 'Missing Docker Desktop isolation overlay'}
  $args+=@('-f','docker-compose.desktop.yml')
  Pass 'Docker Desktop isolation overlay enabled'
 }
 Step 'Validating Compose configuration'
 Native ($args+@('config','--quiet'))
 $dbRunning=(& docker inspect artex-postgres-1 --format '{{.State.Running}}' 2>$null | Out-String).Trim()
 if($LASTEXITCODE -eq 0 -and $dbRunning -eq 'true'){
  Step 'Verifying PostgreSQL credentials over Docker TCP network'
  if(-not(DbCheck $password)){throw 'PostgreSQL TCP validation failed. Confirm the credential independently before considering -ResetPostgresPassword.'}
  Pass 'PostgreSQL TCP authentication succeeded'
 }
 if(-not $SkipBuild){
  Step 'Building ARTEX and runner images'
  Native ($args+@('build','artex','artex-runner'))
  Step 'Building worker and egress proxy images'
  Native ($args+@('--profile','build-only','build','artex-worker','artex-egress-proxy'))
 }else{
  foreach($image in @('artex:local','artex-runner:local','artex-worker:local','artex-egress-proxy:local')){
   $null=& docker image inspect $image --format '{{.Id}}' 2>$null
   if($LASTEXITCODE -ne 0){throw "Missing image $image; rerun without -SkipBuild"}
  }
 }
 Step 'Starting or reconciling containers'
 $up=$args+@('up','-d')
 if($ForceRecreate){$up+='--force-recreate'}
 Native $up
 Native ($args+@('ps','-a'))
 Step 'Checking ARTEX application health'
 $healthy=$false
 for($i=0;$i -lt 24;$i++){
  try{
   $response=Invoke-RestMethod -Uri ($ArtexUrl.TrimEnd('/')+'/api/health') -TimeoutSec 5
   if($response.ok -eq $true){$healthy=$true;break}
  }catch{}
  Start-Sleep -Seconds 5
 }
 if(-not $healthy){
  $logs=@(& docker logs --tail 40 artex-artex-1 2>&1)
  $text=($logs -join "`n")
  if($text -match 'password authentication failed|SQLSTATE 28P01'){throw 'ARTEX database authentication failed. No database data was deleted.'}
  if($text -match 'isolation self-test failed'){throw 'ARTEX isolation failed; do not disable isolation.'}
  throw 'ARTEX /api/health did not become ready; inspect docker logs artex-artex-1'
 }
 Pass "ARTEX healthy at $ArtexUrl"
 Pass 'PostgreSQL credential, Docker isolation and HTTP health validated'
 if($OpenBrowser){Start-Process $ArtexUrl}
}
finally{
 [Environment]::SetEnvironmentVariable('POSTGRES_PASSWORD',$previousPassword,'Process')
 [Environment]::SetEnvironmentVariable('ARTEX_RUNNER_TOKEN',$previousToken,'Process')
 Pop-Location
}
