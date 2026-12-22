#requires -Version 7.2
<#
.SYNOPSIS
 EASE v0.12.6 - Evidence-first risk prioritization External Attack Surface Risk Engine, CSV-only inventory baseline.
.DESCRIPTION
 Imports IONIX organization asset CSV exports with fixed, validated column names; generates candidate
 service-port relationships and an evidence-qualified full-inventory ranking.
 Optional bounded TCP probes and passive banners are supported; NVD CPE/CVE
 enrichment requires -EnrichBanners. Candidate matches never prove exploitability.
 Optional -EnrichCvesCsv accepts independently verified Asset,CPE records and uses
 the shared NVD/KEV/EPSS module. Candidate intelligence does not establish confirmed vulnerability severity.
.EXAMPLE
 .\easy.ps1 -AssetsCsv 'C:\Data\assets.csv' -OutputFolder 'C:\SecurityTesting\EASE'
#>
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$AssetsCsv,
 [string]$ApplicabilityEvidenceCsv,
 [string]$OutputFolder=(Join-Path $PWD 'EASE-Output'),
 [string]$EnrichCvesCsv,
 [string]$NvdApiKey=$env:NVD_API_KEY,
 [switch]$ForceFeedRefresh,
 [switch]$ResolveDns,
 [switch]$ValidateTcp,
 [switch]$IdentifyServices,
 [switch]$EnrichBanners,
 [switch]$WebCoverage=$true,
 [ValidateRange(2,60)][int]$HttpTimeoutSeconds=8,
 [ValidateRange(0,1000000)][int]$MaxNvdProductLookups=0,
 [ValidateRange(0,1000000)][int]$MaxBannerChecks=0,
 [ValidateRange(100,10000)][int]$TcpTimeoutMilliseconds=1500,
 [ValidateRange(0,1000000)][int]$MaxTcpChecks=0,
 [ValidateRange(0,60000)][int]$DelayMilliseconds=100
)
Set-StrictMode -Version 3.0
$ErrorActionPreference='Stop'
$easeVersion='0.12.6'
if ($EnrichBanners -and -not $IdentifyServices) { throw '-EnrichBanners requires -IdentifyServices.' }
if ($IdentifyServices -and -not $ValidateTcp) { throw '-IdentifyServices requires -ValidateTcp.' }
function Test-EaseTcp {
 param([string]$Target,[int]$Port,[int]$TimeoutMs)
 $client=[Net.Sockets.TcpClient]::new()
 try {
  $task=$client.ConnectAsync($Target,$Port)
  if (-not $task.Wait($TimeoutMs)) { return 'Inconclusive - timeout or filtered' }
  if ($client.Connected) { return 'Reachable' }
  return 'Inconclusive'
 } catch [AggregateException] {
  $inner=$_.Exception.GetBaseException()
  if ($inner -is [Net.Sockets.SocketException] -and $inner.SocketErrorCode -eq [Net.Sockets.SocketError]::ConnectionRefused) { return 'NotReachable - refused' }
  return 'Inconclusive - connection error'
 } catch {
  if ($_.Exception -is [Net.Sockets.SocketException] -and $_.Exception.SocketErrorCode -eq [Net.Sockets.SocketError]::ConnectionRefused) { return 'NotReachable - refused' }
  return 'Inconclusive - connection error'
 } finally { $client.Dispose() }
}
$module=Join-Path $PSScriptRoot 'AssetAttributionEngine.psm1'
if (-not (Test-Path -LiteralPath $module)) { throw "Required shared module missing: $module" }
Import-Module -Name $module -Force -ErrorAction Stop
if (-not (Test-Path -LiteralPath $AssetsCsv)) { throw "Asset CSV not found: $AssetsCsv" }
New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
# On unexpected termination, persist a diagnostic with the failing source line.
trap {
 $failure=$_
 try {
  $diagnostic=[pscustomobject]@{
   TimestampUtc=[datetime]::UtcNow.ToString('o')
   Stage='Unexpected failure'
   Message=[string]$failure.Exception.Message
   ScriptLine=[string]$failure.InvocationInfo.ScriptLineNumber
   Line=[string]$failure.InvocationInfo.Line
   Position=[string]$failure.InvocationInfo.PositionMessage
   Stack=[string]$failure.ScriptStackTrace
  }
  $diagnostic | Export-Csv -LiteralPath (Join-Path $OutputFolder 'EASE-LastFailure.csv') -NoTypeInformation -Encoding utf8
  Write-Warning "EASE stopped unexpectedly. Diagnostic: $(Join-Path $OutputFolder 'EASE-LastFailure.csv')"
 } catch { Write-Warning "Unable to save failure diagnostic: $($_.Exception.Message)" }
 throw $failure
}

$rawRows=@(Import-Csv -LiteralPath $AssetsCsv)
if($rawRows.Count -eq 0){throw 'Asset CSV is empty.'}
# Fixed input contract: IONIX organization asset export column names, exact spelling.
# Abort before network activity if the export schema differs. No mapping parameters or JSON.
$requiredColumns=@('Asset Name','Service','Risk Score','Importance','Tags','Hosting Provider','Asset Type')
$headers=@($rawRows[0].PSObject.Properties.Name)
$missing=@($requiredColumns | Where-Object { $_ -cnotin $headers })
if($missing.Count -gt 0){
 throw "Invalid asset CSV schema. Missing required column(s): $($missing -join ', '). Expected exact headers: $($requiredColumns -join ', '). No assessment was started."
}
$rows=[Collections.Generic.List[object]]::new()
foreach($raw in $rawRows){
 $rows.Add([pscustomobject]@{
  Asset=[string]$raw.'Asset Name'
  Services=[string]$raw.'Service'
  RiskScore=[string]$raw.'Risk Score'
  Importance=[string]$raw.'Importance'
  Tags=[string]$raw.'Tags'
  HostingProvider=[string]$raw.'Hosting Provider'
  AssetType=[string]$raw.'Asset Type'
 })
}
$map=@{
 'DNS'=@('TCP/53','UDP/53');'FTP'=@('TCP/21','TCP/990');
 'Mail'=@('TCP/25','TCP/465','TCP/587','TCP/993');
 'DB'=@('TCP/1433','TCP/3306','TCP/5432');
 'Remote connection'=@('TCP/22','TCP/3389','TCP/5900');
 'VPN'=@('UDP/500','UDP/4500','TCP/443')
}
$weights=@{'Remote connection'=5;'VPN'=5;'DB'=4;'FTP'=3;'Mail'=2;'DNS'=1}
$assets=[Collections.Generic.List[object]]::new()
$services=[Collections.Generic.List[object]]::new()
$edges=[Collections.Generic.List[object]]::new()
$errors=[Collections.Generic.List[object]]::new()
$index=0
foreach($row in $rows) {
 $index++
 $assetHost=([string]$row.Asset).Trim().ToLowerInvariant()
 if (-not $assetHost) { continue }
 $score=0.0
 if (-not [double]::TryParse(([string]$row.RiskScore),[ref]$score)) { $score=0 }
 $labels=@(([string]$row.Services -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique))
 $tagText=[string]$row.Tags
 $exploited=($tagText -match '(?i)CISA exploited')
 $eol=($tagText -match '(?i)End of life')
 $vulnerable=($tagText -match '(?i)Vulnerable component')
 $svcPoints=0
 $candidateCount=0
 foreach($label in $labels) {
  $svcPoints += if ($weights.ContainsKey($label)) { $weights[$label] } else { 0 }
  $ports=@(if ($map.ContainsKey($label)) { $map[$label] } elseif($label -match '^(?i)(TCP|UDP)[/:](\d{1,5})$') {
   $explicitPort=[int]$Matches[2]
   if($explicitPort -ge 1 -and $explicitPort -le 65535){ "$($Matches[1].ToUpperInvariant())/$explicitPort" }
  })
  if (@($ports).Count -eq 0) {
   $services.Add([pscustomobject]@{Asset=$assetHost;Service=$label;CandidatePort='';PortStatus='Unknown';Product='Unknown';Version='Unknown';Evidence='Source-reported service classification only'})
  }
  $candidateCount += @($ports).Count
  foreach($port in $ports) {
   $services.Add([pscustomobject]@{Asset=$assetHost;Service=$label;CandidatePort=$port;PortStatus='NotTested';Product='Unknown';Version='Unknown';Evidence='Candidate mapping only; not a verified open port'})
  }
  $edges.Add([pscustomobject]@{Source=$assetHost;Relationship='SOURCE_REPORTS_SERVICE';Target=$label;Evidence='Source CSV';Confidence='Unverified'})
 }
 $triage=0 # Source scores, labels, and tags are context only, never risk points
 $assets.Add([pscustomobject]@{
  Asset=$assetHost;SourceRiskScore=$score;SourceServices=($labels -join ';');SourceCisaExploitedTag=$exploited;SourceEndOfLifeTag=$eol;SourceVulnerableComponentTag=$vulnerable;
  CandidateServicePortCount=$candidateCount;
  InvestigationScore=$triage;ScoreMeaning='Relative triage only, not a vulnerability severity';
  Reachability='NotTested';OperationalManagement='Unknown';CloudflarePublicPath='NotTested';
  ConfirmedApplicableCves=0;CveAssessment='NotAssessed';EvidenceConfidence='Low';Source='Source snapshot'
 })
 if ($index % 100 -eq 0) { Write-Host "[*] Normalized $index / $($rows.Count) assets" -ForegroundColor Cyan }
}
$assetList=@($assets.ToArray())
# Group only explicit www aliases. Shared IPs are recorded as correlation evidence,
# never automatically merged: shared hosting/CDNs can contain unrelated tenants.
$groups=@{}
foreach($asset in $assetList) {
 $key=($asset.Asset -replace '^(?i)www\.','')
 if (-not $groups.ContainsKey($key)) { $groups[$key]=[Collections.Generic.List[object]]::new() }
 $groups[$key].Add($asset)
}
$groupRows=[Collections.Generic.List[object]]::new()
foreach($key in @($groups.Keys)) {
 $members=@($groups[$key].ToArray())
 $representative=@($members | Sort-Object -Property Asset)[0]
 $groupRows.Add([pscustomobject]@{
  AssetGroup=$key;Representative=$representative.Asset;Aliases=(@($members.Asset | Sort-Object -Unique) -join ';');AliasCount=$members.Count;
  InvestigationScore=$representative.InvestigationScore;SourceRiskScore=$representative.SourceRiskScore;
  Services=(@($members.SourceServices | Where-Object { $_ } | Sort-Object -Unique) -join ';');
  Correlation='Explicit www/base hostname alias only';Confidence='Medium - naming only';
  ResolvedAddresses='NotTested';DnsStatus='NotTested';ReachableTcpCount=0;TcpValidation='NotTested';
  ConfirmedApplicableCves=0;CveAssessment='NotAssessed';OperationalManagement='Unknown';
  RiskStatus='Provisional investigation priority; not confirmed severity'
 })
 foreach($member in $members) {
  if($member.Asset -ne $key) {
   $edges.Add([pscustomobject]@{Source=$member.Asset;Relationship='WWW_ALIAS_OF';Target=$key;Evidence='Hostname normalization';Confidence='Medium'})
  }
 }
}
$ranked=@($groupRows.ToArray() | Sort-Object -Property AssetGroup)
# Rank all groups; validation remains bounded by -MaxTcpChecks.
$top=@($ranked)
# Build candidate queues from the entire normalized inventory, not a fixed Top N.
$servicePortsByAsset=@{}
foreach($service in $services){
 if($service.CandidatePort -notmatch '^TCP/\d+$'){continue}
 if(-not $servicePortsByAsset.ContainsKey($service.Asset)){$servicePortsByAsset[$service.Asset]=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)}
 [void]$servicePortsByAsset[$service.Asset].Add([string]$service.CandidatePort)
}
$portPriority=@{22=100;3389=98;445=96;1433=94;3306=94;5432=94;5900=90;21=80;990=76;25=65;587=64;465=63;993=60;53=30;443=20}
$allQueues=@{}
$eligibleGroups=[Collections.Generic.List[object]]::new()
foreach($group in $ranked){
 $portSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($alias in @($group.Aliases -split ';')){
  if($servicePortsByAsset.ContainsKey($alias)){foreach($candidate in $servicePortsByAsset[$alias]){[void]$portSet.Add($candidate)}}
 }
 # Opt-in hostname-aware web coverage for inventory entries with no mapped services.
 if($WebCoverage -and $portSet.Count -eq 0 -and $group.Representative -match '^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$' -and $group.Representative -notmatch '^\d+\.\d+\.\d+\.\d+$'){
  [void]$portSet.Add('TCP/80');[void]$portSet.Add('TCP/443')
 }
 if($portSet.Count -eq 0){continue}
 $ordered=@($portSet | Sort-Object -Property @{Expression={ $p=[int]($_ -replace '^TCP/','');if($portPriority.ContainsKey($p)){$portPriority[$p]}else{10} };Descending=$true},@{Expression={ [int]($_ -replace '^TCP/','') };Descending=$false})
 $allQueues[$group.AssetGroup]=$ordered
 $eligibleGroups.Add($group)
}
# Prefer one representative per DNS suffix before returning to another hostname in that suffix.
# This is a scheduling heuristic, not proof of infrastructure ownership.
$firstByZone=[Collections.Generic.List[object]]::new()
$restByZone=[Collections.Generic.List[object]]::new()
$seenZones=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($group in $eligibleGroups){
 $parts=@(([string]$group.AssetGroup) -split '\.')
 $zone=if($parts.Count -ge 2){($parts[($parts.Count-2)..($parts.Count-1)] -join '.')}else{[string]$group.AssetGroup}
 if($seenZones.Add($zone)){$firstByZone.Add($group)}else{$restByZone.Add($group)}
}
# Stage 1: assess every input group; zero means unlimited, never silently sample.
$validationCohort=@($firstByZone.ToArray() + $restByZone.ToArray())
$validationQueueRows=[Collections.Generic.List[object]]::new()
foreach($group in $ranked){
 $candidateTotal=if($allQueues.ContainsKey($group.AssetGroup)){@($allQueues[$group.AssetGroup]).Count}else{0}
 $selected=$allQueues.ContainsKey($group.AssetGroup)
 $validationQueueRows.Add([pscustomobject]@{AssetGroup=$group.AssetGroup;CandidateTcpPorts=$candidateTotal;SelectedForValidation=$selected;SelectionStatus=if($candidateTotal -eq 0){'No mapped TCP candidates'}elseif($selected){'Selected for full candidate validation'}else{'Not selected within validation cohort'};Evidence='Inventory-derived candidate ports only; not independently observed'})
}
$dnsRows=[Collections.Generic.List[object]]::new()
$validationRows=[Collections.Generic.List[object]]::new()
# Console progress: bounded updates while traversing the DNS inventory.
$dnsTotal=@($top | ForEach-Object { @($_.Aliases -split ';') }).Count
$dnsDone=0
$spinFrames=@('|','/','-','\')
if($ResolveDns -or $ValidateTcp){Write-Host "[*] DNS resolution starting: $dnsTotal hostnames" -ForegroundColor Cyan}
# Resolve all supplied assets; DNS/IP coincidence is not ownership proof.
$checks=0
$dnsCache=@{}
foreach($group in $top) {
 if (-not ($ResolveDns -or $ValidateTcp)) { continue }
 $ipSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($name in @($group.Aliases -split ';')) {
  $dnsDone++
  if($dnsDone -eq 1 -or $dnsDone % 5 -eq 0 -or $dnsDone -eq $dnsTotal){
   $frame=$spinFrames[$dnsDone % $spinFrames.Count]
   Write-Host "`r[$frame] DNS $dnsDone/$dnsTotal : $name                    " -NoNewline -ForegroundColor DarkCyan
   if($dnsDone % 100 -eq 0 -or $dnsDone -eq $dnsTotal){Write-Host ''}
  }
  try {
   $addresses=@([Net.Dns]::GetHostAddresses($name) | ForEach-Object { $_.IPAddressToString })
   foreach($ip in $addresses) { [void]$ipSet.Add($ip) }
   $dnsRows.Add([pscustomobject]@{AssetGroup=$group.AssetGroup;Hostname=$name;Addresses=($addresses -join ';');Status='Resolved';TimestampUtc=[datetime]::UtcNow.ToString('o')})
  } catch {
   $dnsRows.Add([pscustomobject]@{AssetGroup=$group.AssetGroup;Hostname=$name;Addresses='';Status='Inconclusive - DNS resolution failed';TimestampUtc=[datetime]::UtcNow.ToString('o')})
  }
 }
 $group.ResolvedAddresses=(@($ipSet | Sort-Object) -join ';')
 $group.DnsStatus=if($ipSet.Count -gt 0){'Resolved'}else{'Inconclusive'}
}
# Round-robin: one candidate TCP port per group per pass until the global budget is spent.
$queues=@{}
$offsets=@{}
foreach($group in $validationCohort) {
 $queues[$group.AssetGroup]=@($allQueues[$group.AssetGroup])
 $offsets[$group.AssetGroup]=0
}
# Precompute the actual TCP connection workload after DNS resolution.
# This mirrors the connection-reuse rule used by the live validation loop.
# Candidate checks reused through a shared IP/port are not counted as new connections.
$plannedConnections=0
$plannedCandidateChecks=0
$plannedReuse=0
$plannedKeys=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($group in $validationCohort){
 $groupKey=[string]$group.AssetGroup
 $resolvedIps=@(([string]$group.ResolvedAddresses -split ';') | Where-Object { $_ -and $_ -ne 'NotTested' })
 foreach($portSpec in @($allQueues[$groupKey])){
  $plannedCandidateChecks++
  $plannedPort=[int]($portSpec -replace '^TCP/','')
  $canReuse=(@($resolvedIps).Count -eq 1 -and $plannedPort -notin @(80,443,8080,8443,2053,2083,2087,2096))
  if($canReuse){
   $dedupKey="$($resolvedIps[0])|TCP/$plannedPort"
   if(-not $plannedKeys.Add($dedupKey)){$plannedReuse++;continue}
  }
  $plannedConnections++
 }
}
$tcpWorkTotal=if($MaxTcpChecks -gt 0){[math]::Min($plannedConnections,$MaxTcpChecks)}else{$plannedConnections}
if($ValidateTcp){
 Write-Host "[*] TCP plan: $tcpWorkTotal connections; $plannedCandidateChecks candidate checks; $plannedReuse reusable endpoint checks" -ForegroundColor Cyan
 if($MaxTcpChecks -gt 0 -and $plannedConnections -gt $MaxTcpChecks){
  Write-Warning "TCP safety limit will stop after $MaxTcpChecks of $plannedConnections planned connections; coverage will be partial."
 }
}
$validationIndex=@{}
$infrastructureRows=[Collections.Generic.List[object]]::new()
$endpointCache=@{}
$bannerRows=[Collections.Generic.List[object]]::new()
$bannerChecks=0
function Get-EasePassiveBanner {
 param([string]$Target,[int]$Port,[int]$TimeoutMs)
 $client=[Net.Sockets.TcpClient]::new()
 try {
  $task=$client.ConnectAsync($Target,$Port)
  if(-not $task.Wait($TimeoutMs) -or -not $client.Connected){return [pscustomobject]@{Status='Inconclusive';Banner='';Product='Unknown'}}
  $stream=$client.GetStream()
  $stream.ReadTimeout=[math]::Min($TimeoutMs,1500)
  $bytes=New-Object byte[] 256
  try { $read=$stream.Read($bytes,0,$bytes.Length) } catch { $read=0 }
  if($read -le 0){return [pscustomobject]@{Status='No passive banner';Banner='';Product='Unknown'}}
  $text=[Text.Encoding]::ASCII.GetString($bytes,0,$read) -replace '[^\x20-\x7e]',' '
  $product=if($text -match '^SSH-'){ 'SSH protocol banner' }elseif($text -match '^220[ -]'){ 'SMTP/FTP-style greeting; unverified' }else{'Unknown'}
  return [pscustomobject]@{Status='Passive banner observed';Banner=$text.Trim();Product=$product}
 } catch { return [pscustomobject]@{Status='Inconclusive';Banner='';Product='Unknown'} }
 finally { $client.Dispose() }
}

if($ValidateTcp) {
 $pending=$true
 while($pending -and ($MaxTcpChecks -eq 0 -or $checks -lt $MaxTcpChecks)) {
  $pending=$false
  foreach($group in $validationCohort) {
   $key=[string]$group.AssetGroup
   $ports=@($queues[$key] | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
   $position=[int]$offsets[$key]
   if($position -ge @($ports).Count) { continue }
   $pending=$true
   if(($MaxTcpChecks -gt 0 -and $checks -ge $MaxTcpChecks)) { break }
   $candidate=[string]$ports[$position]
   $offsets[$key]=$position+1
   $port=[int]($candidate -replace '^TCP/','')
   # Only reuse evidence for a matching single-IP, same-domain, non-web endpoint.
   # Never infer hostname-specific HTTP/TLS application equivalence from an IP.
   $ips=@(([string]$group.ResolvedAddresses -split ';') | Where-Object { $_ -and $_ -ne 'NotTested' })
   $parts=@($key -split '\.')
   $zone=if($parts.Count -ge 2){($parts[($parts.Count-2)..($parts.Count-1)] -join '.')}else{$key}
   $eligible=(@($ips).Count -eq 1 -and $port -notin @(80,443,8080,8443,2053,2083,2087,2096))
   $endpointKey=if($eligible){"$($ips[0])|TCP/$port"}else{''}
   $reused=($eligible -and $endpointCache.ContainsKey($endpointKey))
   if($reused) {
    $state='Correlated - shared IP/port (not independently tested)'
    $infrastructureRows.Add([pscustomobject]@{AssetGroup=$key;Hostname=$group.Representative;SharedEndpoint=$endpointKey;CorrelatedWith=$endpointCache[$endpointKey].Hostname;Evidence='Same single resolved IP and TCP port; application identity not inferred';Confidence='Candidate only';Action='No duplicate connection'})
   } else {
    $checks++
    $tcpPct=if($tcpWorkTotal -gt 0){[math]::Round(100.0*$checks/$tcpWorkTotal,1)}else{100}
     $tcpFrame=@('|','/','-','\')[($checks-1) % 4]
     Write-Host "[$tcpFrame] TCP $checks/$tcpWorkTotal ($tcpPct%) $($group.Representative):$port" -ForegroundColor Cyan
    if($DelayMilliseconds -gt 0){Start-Sleep -Milliseconds $DelayMilliseconds}
    $state=Test-EaseTcp -Target $group.Representative -Port $port -TimeoutMs $TcpTimeoutMilliseconds
    if($eligible){$endpointCache[$endpointKey]=[pscustomobject]@{Hostname=$group.Representative;Status=$state}}
   }
   if($IdentifyServices -and -not $reused -and $state -eq 'Reachable' -and $port -in @(21,22,25,587) -and ($MaxBannerChecks -eq 0 -or $bannerChecks -lt $MaxBannerChecks)) {
    $bannerChecks++
    $banner=Get-EasePassiveBanner -Target $group.Representative -Port $port -TimeoutMs $TcpTimeoutMilliseconds
    $bannerRows.Add([pscustomobject]@{Hostname=$group.Representative;Port=$port;Status=$banner.Status;Banner=$banner.Banner;ProtocolHint=$banner.Product;ProductVersion='Unverified';TimestampUtc=[datetime]::UtcNow.ToString('o')})
   }
   $validationRows.Add([pscustomobject]@{AssetGroup=$key;Hostname=$group.Representative;Protocol='TCP';Port=$port;Status=$state;TimestampUtc=[datetime]::UtcNow.ToString('o');Method='TcpClient connect only';Limitations='No authentication or product/version verification'})
   $validationIndex["$key|TCP/$port"]=$state
   if($state -eq 'Reachable') { $group.ReachableTcpCount++ }
  }
 }
}
# Durable Stage 1 checkpoint before optional NVD/KEV/EPSS enrichment.
# This ensures completed network evidence survives downstream failures.
$checkpointStamp=Get-Date -Format 'yyyyMMdd-HHmmss'
try {
 $validationRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-TcpValidation-Checkpoint-$checkpointStamp.csv") -NoTypeInformation -Encoding utf8
 $dnsRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-DnsEvidence-Checkpoint-$checkpointStamp.csv") -NoTypeInformation -Encoding utf8
 $bannerRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-ServiceBanners-Checkpoint-$checkpointStamp.csv") -NoTypeInformation -Encoding utf8
 Write-Host "[+] Stage 1 checkpoint saved before vulnerability enrichment: $OutputFolder" -ForegroundColor Green
} catch { Write-Warning "Stage 1 checkpoint export failed: $($_.Exception.Message)" }
$coverage=[Collections.Generic.List[object]]::new()
foreach($group in $top) {
 $key=[string]$group.AssetGroup
 $total=if($queues.ContainsKey($key)){@($queues[$key] | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count}else{0}
 $tested=if($offsets.ContainsKey($key)){[int]$offsets[$key]}else{0}
 $group.TcpValidation=if(-not $ValidateTcp){'NotTested'}elseif($total -eq 0){'No mapped TCP candidates - no TCP check possible'}elseif($tested -eq 0){'NotTested - budget exhausted'}elseif($tested -lt $total){'Partial - budget exhausted'}else{'All mapped TCP checks attempted (not all conclusive)'}
 $coverage.Add([pscustomobject]@{AssetGroup=$key;CandidateTcpPorts=$total;TestedTcpPorts=$tested;UntestedTcpPorts=($total-$tested);ReachableTcpPorts=$group.ReachableTcpCount;CoverageStatus=$group.TcpValidation;EvidenceConfidence=if($tested -eq 0){'Low - not tested'}elseif($tested -lt $total){'Partial - incomplete checks'}else{'Checks attempted - consult individual statuses'}})
}
# Propagate observations to all aliases in the same explicit hostname group.
$groupForAsset=@{}
foreach($group in $validationCohort) { foreach($alias in @($group.Aliases -split ';')) { $groupForAsset[$alias]=$group.AssetGroup } }
foreach($service in $services) {
 if(-not $groupForAsset.ContainsKey($service.Asset)) { continue }
 $key="$($groupForAsset[$service.Asset])|$($service.CandidatePort)"
 if($validationIndex.ContainsKey($key)) {
  $representative=@($top | Where-Object { $_.AssetGroup -eq $groupForAsset[$service.Asset] } | Select-Object -First 1)[0].Representative
  if($service.Asset -eq $representative) {
   $service.PortStatus=$validationIndex[$key]
   $service.Evidence='TCP connection result on exact representative hostname'
  } else {
   $service.Evidence='Related representative hostname was tested; this alias remains NotTested'
  }
 }
}
# Exposure evidence increases investigation priority but never confirms a CVE.
# Separate baseline score from observed exposure evidence to avoid conflating uncertainty and severity.
$highConcernPorts=@(22,21,1433,3306,5432,3389,5900,445,2375,6379,9200)
foreach($group in $top) {
 $key=[string]$group.AssetGroup
 $confirmed=@($validationRows.ToArray() | Where-Object { $_.AssetGroup -eq $key -and $_.Status -eq 'Reachable' })
 $sensitive=@($confirmed | Where-Object { $_.Port -in $highConcernPorts })
 $group | Add-Member -NotePropertyName ObservedExposurePoints -NotePropertyValue ([math]::Min(12,(@($sensitive).Count*3)+(@($confirmed).Count-@($sensitive).Count))) -Force
 $group | Add-Member -NotePropertyName ValidatedInvestigationScore -NotePropertyValue ($group.InvestigationScore+$group.ObservedExposurePoints) -Force
 $group | Add-Member -NotePropertyName ThreatLikelihood -NotePropertyValue 'Unknown - no applicable KEV/EPSS assessment' -Force
 $group | Add-Member -NotePropertyName ExposureRisk -NotePropertyValue $(if(@($confirmed).Count -gt 0){'Observed TCP reachability; service identity unverified'}else{'Unknown or untested'}) -Force
 $group | Add-Member -NotePropertyName BusinessImpact -NotePropertyValue 'Unknown - no verified operational criticality' -Force
 $group | Add-Member -NotePropertyName EvidenceConfidence -NotePropertyValue $(if(@($confirmed).Count -gt 0){'Moderate for TCP reachability only'}else{'Low'}) -Force
 $group | Add-Member -NotePropertyName RankingQualification -NotePropertyValue 'Provisional: reachability and service identity are distinct; untested is not safe' -Force
}
# Normalize observed passive banners into candidate product identities.
# Banner claims are not authoritative software inventory or patch-level evidence.
$productCandidates=[Collections.Generic.List[object]]::new()
$bannerCveCandidates=[Collections.Generic.List[object]]::new()
$intelErrors=[Collections.Generic.List[object]]::new()
$lookups=0
$feedSnapshot=$null
foreach($entry in $bannerRows) {
 $vendor='Unknown';$product='Unknown';$advertisedVersion='Unknown';$confidence='Low';$searchTerm=''
 $text=[string]$entry.Banner
 if($text -match 'SSH-\d+\.\d+-OpenSSH[_-]([0-9]+(?:\.[0-9]+)+)') {
  $vendor='OpenBSD';$product='OpenSSH';$advertisedVersion=$Matches[1];$confidence='Medium - self-reported banner';$searchTerm="OpenSSH $advertisedVersion"
 } elseif($text -match '(?i)Pure-FTPd') {
  $product='Pure-FTPd';$confidence='Low - product family only'
 } elseif($text -match '(?i)ProFTPD') {
  $product='ProFTPD';$confidence='Low - product family only'
 }
 $candidate=[pscustomobject]@{Hostname=$entry.Hostname;Port=$entry.Port;Vendor=$vendor;Product=$product;AdvertisedVersion=$advertisedVersion;IdentityConfidence=$confidence;CPE='';CpeStatus='NotResolved';CveStatus='NotAssessed';Source='Passive banner; not installed-version proof'}
 $productCandidates.Add($candidate)
 if(-not $EnrichBanners -or -not $searchTerm) { continue }
 if($MaxNvdProductLookups -gt 0 -and $lookups -ge $MaxNvdProductLookups) { $candidate.CpeStatus='Skipped - NVD lookup limit';continue }
 $lookups++
 try {
  Write-Host "[*] NVD lookup $lookups : $($entry.Hostname) $product $advertisedVersion" -ForegroundColor Cyan
  $cpeResults=@(Get-SharedNvdCpes -Keyword $searchTerm -ApiKey $NvdApiKey -CacheDirectory (Join-Path $OutputFolder 'NvdCache') | Where-Object { $null -ne $_ -and $null -ne $_.cpe })
  $exact=@($cpeResults | Where-Object { $_.cpe.cpeName -match '^cpe:2\.3:a:[^:]+:openssh:' -and ($_.cpe.cpeName.Split(':')[5] -eq $advertisedVersion) -and -not $_.cpe.deprecated } | Select-Object -First 1)
  if(@($exact).Count -eq 0) { $candidate.CpeStatus='No version-family CPE match';continue }
  $candidate.CPE=[string]$exact[0].cpe.cpeName
  $candidate.CpeStatus='Version-family CPE candidate (patch/release not confirmed)'
  $candidate.CveStatus='Candidate only - not validated against vendor backports or configuration'
  if($null -eq $feedSnapshot) { $feedSnapshot=Get-SharedThreatIntelligence -CacheDirectory (Join-Path $OutputFolder 'FeedCache') -ForceRefresh:$ForceFeedRefresh }
  foreach($cve in @(Get-SharedNvdProductCves -CpeName $candidate.CPE -ApiKey $NvdApiKey -CacheDirectory (Join-Path $OutputFolder 'NvdCache'))) {
   if($null -eq $cve -or [string]::IsNullOrWhiteSpace([string]$cve.id)){continue}
   $intel=Get-SharedCveIntelligence -Cve $cve.id -Feeds $feedSnapshot
   $cvss=Get-SharedNvdCvss -Metrics $cve.metrics
   $bannerCveCandidates.Add([pscustomobject]@{Asset=$entry.Hostname;Port=$entry.Port;Product=$product;AdvertisedVersion=$advertisedVersion;CPE=$candidate.CPE;CVE=$cve.id;CVSS=$cvss.BaseScore;CisaKev=$intel.CisaKev;VulnCheckKev=$intel.VulnCheckKev;KevClassification=$intel.KevClassification;EpssProbabilityPercent=$intel.EpssProbabilityPercent;FeedStatus=$intel.ThreatIntelligenceStatus;Applicability='Unconfirmed - banner/CPE candidate; vendor patch and configuration unknown';EvidenceConfidence='Low';Source='Passive banner + NVD CPE candidate'})
   $edges.Add([pscustomobject]@{Source=$entry.Hostname;Relationship='CANDIDATE_CVE';Target=$cve.id;Evidence=$candidate.CPE;Confidence='Low'})
  }
 } catch {
  $candidate.CpeStatus='NVD lookup failed';$candidate.CveStatus='Unknown'
  $intelErrors.Add([pscustomobject]@{Hostname=$entry.Hostname;Stage='NVD banner enrichment';Error=$_.Exception.Message})
 }
}
# Evidence joins: exact tested host:port is direct; shared DNS IP is correlation only.
# Never promote a correlated CVE into a confirmed vulnerability or a direct finding.
$cveCorrelations=[Collections.Generic.List[object]]::new()
$allBannerCves=@($bannerCveCandidates.ToArray())
foreach($group in $top) {
 $names=@($group.Aliases -split ';')
 $direct=@($allBannerCves | Where-Object { $_.Asset -in $names })
 $related=[Collections.Generic.List[object]]::new()
 $addresses=@(([string]$group.ResolvedAddresses) -split ';|,' | Where-Object { $_ -and $_.Trim() })
 foreach($item in $allBannerCves) {
  if($item.Asset -in $names) { continue }
  if($item.Asset -in $addresses) { $related.Add($item) }
 }
 foreach($item in $direct) {
  $cveCorrelations.Add([pscustomobject]@{AssetGroup=$group.AssetGroup;ObservedHost=$item.Asset;Port=$item.Port;CVE=$item.CVE;Relationship='Direct banner on representative or explicit alias';EvidenceStatus='Candidate - direct endpoint';CisaKev=$item.CisaKev;VulnCheckKev=$item.VulnCheckKev;EpssProbabilityPercent=$item.EpssProbabilityPercent;Applicability=$item.Applicability})
 }
 foreach($item in $related) {
  $cveCorrelations.Add([pscustomobject]@{AssetGroup=$group.AssetGroup;ObservedHost=$item.Asset;Port=$item.Port;CVE=$item.CVE;Relationship='Shared resolved IP; hostname-specific applicability not established';EvidenceStatus='Correlated only - not a finding on this hostname';CisaKev=$item.CisaKev;VulnCheckKev=$item.VulnCheckKev;EpssProbabilityPercent=$item.EpssProbabilityPercent;Applicability='Unknown for correlated hostname'})
 }
 $directKev=@($direct | Where-Object { $_.CisaKev -eq $true -or $_.VulnCheckKev -eq $true })
 $directCisa=@($direct | Where-Object { $_.CisaKev -eq $true })
 $maxEpss=0.0
 foreach($item in $direct) {
  $parsed=0.0
  if([double]::TryParse(([string]$item.EpssProbabilityPercent),[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$parsed)) { $maxEpss=[math]::Max($maxEpss,$parsed) }
 }
 # Bounded triage signal, NOT vulnerability severity. No multiplicative CVE-count inflation.
 $signal=0
 if(@($directCisa).Count -gt 0){$signal=8}
 elseif(@($directKev).Count -gt 0){$signal=5}
 elseif($maxEpss -ge 50){$signal=3}
 elseif($maxEpss -ge 10){$signal=1}
 $group | Add-Member -NotePropertyName CandidateCveCount -NotePropertyValue @($direct).Count -Force
 $group | Add-Member -NotePropertyName CandidateKevCount -NotePropertyValue @($directKev).Count -Force
 $group | Add-Member -NotePropertyName CorrelatedCveCount -NotePropertyValue @($related).Count -Force
 $group | Add-Member -NotePropertyName CandidateCisaKevCount -NotePropertyValue @($directCisa).Count -Force
 $group | Add-Member -NotePropertyName MaxCandidateEpssPercent -NotePropertyValue $maxEpss -Force
 $group | Add-Member -NotePropertyName CandidateThreatSignalPoints -NotePropertyValue $signal -Force
 $group | Add-Member -NotePropertyName ThreatInformedInvestigationScore -NotePropertyValue ([int]$group.ValidatedInvestigationScore + $signal) -Force
 $group | Add-Member -NotePropertyName ThreatLikelihood -NotePropertyValue $(if(@($direct).Count -gt 0){'Threat intelligence on direct banner/CPE candidates; applicability unconfirmed'}elseif(@($related).Count -gt 0){'Correlated infrastructure intelligence only; not applicable to hostname without validation'}else{'Unknown - no confirmed applicable CVE evidence'}) -Force
 $group | Add-Member -NotePropertyName RiskPriorityBasis -NotePropertyValue 'Source triage + observed TCP exposure + bounded direct candidate threat signal; business impact unknown; no confirmed CVEs' -Force
}
# Stage 3: independently observed exposure dominates unverified intelligence.
# All scores are investigation priorities, never vulnerability severity.
# HTTP response evidence is hostname-specific. Do not reuse across virtual hosts.
$httpRows=[Collections.Generic.List[object]]::new()
$httpByGroup=@{}
if($ValidateTcp){
 $httpEligible=@($validationRows | Where-Object { $_.Status -eq 'Reachable' -and $_.Port -in @(80,443,8080,8443,9443,2083,2087,8880) })
 $httpIndex=0
 foreach($item in $httpEligible){
  $httpIndex++
  $groupKey=[string]$item.AssetGroup
  $matching=@($ranked | Where-Object { $_.AssetGroup -eq $groupKey })
  if($matching.Count -eq 0){continue}
  $hostname=[string]$matching[0].Representative
  if($hostname -match '^\d+\.\d+\.\d+\.\d+$'){continue}
  $port=[int]$item.Port
  $scheme=if($port -in @(443,8443,9443,2083,2087)){'https'}else{'http'}
  $uri='{0}://{1}:{2}/' -f $scheme,$hostname,$port
  Write-Host "[*] HTTP $httpIndex/$($httpEligible.Count): $uri" -ForegroundColor Cyan
  $status='Inconclusive';$statusCode='';$cf='Unknown';$indicators='';$err='';$hostingProvider='Unknown';$hostingModel='Unknown';$hostingConfidence='Low';$hostingEvidence='';$patchResponsibility='Unknown';$hostingDiscountEligible=$false
  try{
   # HTTPS: use PowerShell's proxy-aware web stack (validated in v0.12.2).
   # HTTP: use a no-redirect HttpClient to capture 301/302/401/403 without redirect errors.
   # The two stacks preserve the original hostname in the request and TLS SNI.
   if($scheme -eq 'https') {
    $response=Invoke-WebRequest -Uri $uri -Method Head -MaximumRedirection 0 -SkipHttpErrorCheck -SkipCertificateCheck -TimeoutSec $HttpTimeoutSeconds -ErrorAction Stop
    if([int]$response.StatusCode -in @(405,501)) {
     $response=Invoke-WebRequest -Uri $uri -Method Get -MaximumRedirection 0 -SkipHttpErrorCheck -SkipCertificateCheck -TimeoutSec $HttpTimeoutSeconds -ErrorAction Stop
    }
    $status='ObservedHttpResponse';$statusCode=[int]$response.StatusCode
    $headers=@{}
    foreach($name in $response.Headers.Keys){$headers[[string]$name]=(@($response.Headers[$name]) -join ', ')}
   } else {
   # HttpClient avoids Invoke-WebRequest -MaximumRedirection 0 errors on HTTP redirects.
   # Never follow redirects: a port-80 redirect to HTTPS does not prove port 80 traverses Cloudflare.
   $handler=[System.Net.Http.HttpClientHandler]::new()
   $handler.AllowAutoRedirect=$false
   $handler.ServerCertificateCustomValidationCallback={ param($message,$certificate,$chain,$errors) return $true }
   $client=[System.Net.Http.HttpClient]::new($handler)
   $client.Timeout=[TimeSpan]::FromSeconds($HttpTimeoutSeconds)
   try {
    $request=[System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Head,$uri)
    try { $response=$client.SendAsync($request).GetAwaiter().GetResult() }
    finally { $request.Dispose() }
    if([int]$response.StatusCode -in @(405,501)) {
     $response.Dispose()
     $request=[System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get,$uri)
     try { $response=$client.SendAsync($request,[System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult() }
     finally { $request.Dispose() }
    }
    try {
     $status='ObservedHttpResponse';$statusCode=[int]$response.StatusCode
     $headers=@{}
     foreach($header in $response.Headers){$headers[[string]$header.Key]=(@($header.Value) -join ', ')}
     foreach($header in $response.Content.Headers){$headers[[string]$header.Key]=(@($header.Value) -join ', ')}
    } finally { $response.Dispose() }
   } finally { $client.Dispose();$handler.Dispose() }
   }
   $evidence=Get-SharedCloudflareEvidence -Headers $headers
   if($evidence.PublicPathThroughCloudflare){$cf='Confirmed'}else{$cf='NotDetected'}
   $indicators=(@($evidence.Indicators) -join ';')
   # Hosting attribution and patch responsibility are delegated to the shared module.
   # CDN association or IP ownership alone never establishes managed application patching.
   try{
    $provider=Get-AssetProviderAttribution -Target $uri -Headers $headers -CloudflareDetected ([bool]$evidence.PublicPathThroughCloudflare) -CloudflareIndicators $indicators
    $hostingProvider=[string]$provider.HostingProvider
    $hostingModel=[string]$provider.HostingServiceType
    $hostingConfidence=[string]$provider.HostingConfidence
    $hostingEvidence=[string]$provider.HostingEvidence
    $patchResponsibility=[string]$provider.OrganizationPatchResponsibility
    # Require strong provider evidence AND a platform model covering the exposed web service.
    $managedModel=$hostingModel -match '^(Managed WordPress|Managed Website SaaS|Managed Commerce SaaS|Managed Web Platform)$'
    $strongConfidence=$hostingConfidence -in @('High','Confirmed')
    $strongEvidence= -not [string]::IsNullOrWhiteSpace($hostingEvidence)
    # Managed-platform evidence supports a small triage adjustment, not a claim of patched software.
    $hostingDiscountEligible=($managedModel -and $strongConfidence -and $strongEvidence)
   }catch{$hostingEvidence='Attribution unavailable: '+$_.Exception.Message}

  }catch{$err=$_.Exception.Message}
  $httpRows.Add([pscustomobject]@{AssetGroup=$groupKey;Hostname=$hostname;Port=$port;Url=$uri;Status=$status;HttpStatus=$statusCode;CloudflarePublicPath=$cf;CloudflareIndicators=$indicators;HostingProvider=$hostingProvider;HostingServiceType=$hostingModel;HostingConfidence=$hostingConfidence;HostingEvidence=$hostingEvidence;OrganizationPatchResponsibility=$patchResponsibility;HostingDiscountEligible=$hostingDiscountEligible;WafEnforcement='NotVerified';OriginProtected='NotVerified';Error=$err})
  if(-not $httpByGroup.ContainsKey($groupKey)){$httpByGroup[$groupKey]=[Collections.Generic.List[object]]::new()}
  $httpByGroup[$groupKey].Add($httpRows[$httpRows.Count-1])
 }
}
$portWeights=@{
  3389=10;1433=10;3306=10;5432=10;445=10;5985=9;5986=9;2375=10;
  6379=10;9200=9;135=8;5900=8;2222=7;22=7;21=6;5357=5;
  443=3;80=2;25=2;465=2;587=2;993=2;53=2
}
foreach($group in $top){
 $observations=@($validationRows.ToArray() | Where-Object { $_.AssetGroup -eq $group.AssetGroup })
 $reachable=@($observations | Where-Object { $_.Status -eq 'Reachable' })
 $inconclusive=@($observations | Where-Object { $_.Status -like 'Inconclusive*' })
 $sensitive=@($reachable | Where-Object { $_.Port -in @(21,22,135,445,1433,2222,2375,3306,3389,5432,5357,5900,5985,5986,6379,9200) })
 $weight=0
 foreach($item in $reachable){
  $p=[int]$item.Port
  if($portWeights.ContainsKey($p)){$weight=[math]::Max($weight,[int]$portWeights[$p])}else{$weight=[math]::Max($weight,2)}
 }
 $tier=0;$tierName='NotTested';$reason='No TCP checks performed; unknown risk'
 if($observations.Count -gt 0){
  $tier=1;$tierName='TestedInconclusive';$reason='TCP checks attempted; reachability not established'
 }
 if($reachable.Count -gt 0){
  $tier=2;$tierName='ObservedReachability';$reason='TCP reachable; protocol identity and security controls unverified'
 }
 if($sensitive.Count -gt 0){
  $tier=3;$tierName='SensitiveEndpointReachable'
  $reason='TCP reachable on sensitive candidate port(s): '+(($sensitive | ForEach-Object {$_.Port} | Sort-Object -Unique) -join ',')+'; no exploitability inferred'
 }
 # KEV/EPSS is candidate-only and may break ties, but never crosses evidence tiers.
 # Counts of candidate CVEs contribute zero points. Input risk scores contribute zero.
 $candidateSignal=[math]::Min(4,[double]$group.CandidateThreatSignalPoints)
 $distinctSensitive=@($sensitive | ForEach-Object {$_.Port} | Sort-Object -Unique).Count
 $score=[math]::Round(100*$tier + $weight*2 + [math]::Min(8,2*$distinctSensitive) + $candidateSignal,2)
 $webDiscount=0
 $webEvidence=@()
 if($httpByGroup.ContainsKey([string]$group.AssetGroup)){ $webEvidence=@($httpByGroup[[string]$group.AssetGroup].ToArray()) }
 $confirmedWeb=@($webEvidence | Where-Object {$_.CloudflarePublicPath -eq 'Confirmed' -and $_.Status -eq 'ObservedHttpResponse'})
 $observedWeb=@($webEvidence | Where-Object {$_.Status -eq 'ObservedHttpResponse'})
 $nonCfWeb=@($observedWeb | Where-Object {$_.CloudflarePublicPath -ne 'Confirmed'})
 $inconclusiveWeb=@($webEvidence | Where-Object {$_.Status -ne 'ObservedHttpResponse'})
 $reachableNonWeb=@($reachable | Where-Object {$_.Port -notin @(80,443,8080,8443,9443,2083,2087,8880)})
 # Web-only group: confirmed HTTP paths may be discounted despite unrelated inconclusive
 # HTTP attempts. A known non-Cloudflare HTTP path blocks the group-level discount.
 $webOnly=($reachable.Count -gt 0 -and $reachableNonWeb.Count -eq 0)
 $allObservedCf=($observedWeb.Count -gt 0 -and $confirmedWeb.Count -eq $observedWeb.Count)
 if($webOnly -and $allObservedCf){$webDiscount=2;$score=[math]::Max(0,$score-$webDiscount)}
 $hostingDiscount=0
 $managedWeb=@($observedWeb | Where-Object { $_.HostingDiscountEligible -eq $true })
 # One high-confidence managed-platform signal is sufficient for web-only triage.
 # Other HTTP ports need not repeat a provider fingerprint; generic ASN/CDN matches
 # remain ineligible. This does not establish the patch state of plugins or custom code.
 $hasManagedPlatformEvidence=($managedWeb.Count -gt 0)
 if($webOnly -and $hasManagedPlatformEvidence){$hostingDiscount=2;$score=[math]::Max(0,$score-$hostingDiscount)}
 $identifiedProviders=@($observedWeb | Where-Object {$_.HostingProvider -and $_.HostingProvider -ne 'Unknown'} | ForEach-Object {$_.HostingProvider} | Sort-Object -Unique)
 $group | Add-Member -NotePropertyName HostingRiskDiscount -NotePropertyValue $hostingDiscount -Force
 $group | Add-Member -NotePropertyName HostingProvider -NotePropertyValue $(if($identifiedProviders.Count -gt 0){$identifiedProviders -join ';'}else{'UnknownOrUnverified'}) -Force
 $group | Add-Member -NotePropertyName HostingManagementEvidence -NotePropertyValue $(if($hostingDiscount -gt 0){'Strong managed web-platform attribution; individual patch status unverified'}elseif($managedWeb.Count -gt 0){'Managed platform observed on some HTTP paths; group discount withheld'}else{'No verified provider-managed web-service discount'}) -Force
 $group | Add-Member -NotePropertyName CloudflareHttpDiscount -NotePropertyValue $webDiscount -Force
 $group | Add-Member -NotePropertyName CloudflarePublicPath -NotePropertyValue $(if($confirmedWeb.Count -gt 0 -and $nonCfWeb.Count -gt 0){'MixedConfirmedAndNotDetected'}elseif($confirmedWeb.Count -gt 0 -and $inconclusiveWeb.Count -gt 0){'ConfirmedForObservedHttpPath;OtherPathsInconclusive'}elseif($confirmedWeb.Count -gt 0){'ConfirmedForObservedHttpPath'}elseif($webEvidence.Count -gt 0){'NotConfirmed'}else{'NotTested'}) -Force
 $group | Add-Member -NotePropertyName RiskPriorityTier -NotePropertyValue $tierName -Force
 $group | Add-Member -NotePropertyName RiskPriorityScore -NotePropertyValue $score -Force
 $group | Add-Member -NotePropertyName ObservedSensitivePorts -NotePropertyValue (($sensitive | ForEach-Object {$_.Port} | Sort-Object -Unique) -join ';') -Force
 $group | Add-Member -NotePropertyName PriorityReason -NotePropertyValue $reason -Force
 $group | Add-Member -NotePropertyName InconclusiveTcpCount -NotePropertyValue $inconclusive.Count -Force
 $group.RiskPriorityBasis='Observed TCP evidence tier + highest service-port context + bounded distinct exposure + candidate-only threat tie-break; source scores and CVE counts excluded; business impact unknown'
}

# Enrichment is strictly opt-in and requires independently verified product/version CPEs.
$cveRows=[Collections.Generic.List[object]]::new()
if ($EnrichCvesCsv) {
 $cpeRows=@(Import-Csv -LiteralPath $EnrichCvesCsv)
 if ($cpeRows.Count -gt 0) {
  foreach($field in @('Asset','CPE')) { if ($field -notin @($cpeRows[0].PSObject.Properties.Name)) { throw "CPE input missing $field" } }
  $feeds=Get-SharedThreatIntelligence -CacheDirectory (Join-Path $OutputFolder 'FeedCache') -ForceRefresh:$ForceFeedRefresh
  foreach($item in $cpeRows) {
   $assetHost=([string]$item.Asset).Trim().ToLowerInvariant();$cpe=([string]$item.CPE).Trim()
   if (-not $assetHost -or -not $cpe) { continue }
   try {
    Write-Host "[*] NVD CPE lookup: $assetHost" -ForegroundColor Cyan
    foreach($cve in @(Get-SharedNvdProductCves -CpeName $cpe -ApiKey $NvdApiKey -CacheDirectory (Join-Path $OutputFolder 'NvdCache'))) {
     $intel=Get-SharedCveIntelligence -Cve $cve.id -Feeds $feeds
     $cvss=Get-SharedNvdCvss -Metrics $cve.metrics
     $cveRows.Add([pscustomobject]@{Asset=$assetHost;CPE=$cpe;CVE=$cve.id;Cvss=$cvss.BaseScore;CisaKev=$intel.CisaKev;VulnCheckKev=$intel.VulnCheckKev;KevClassification=$intel.KevClassification;EpssProbabilityPercent=$intel.EpssProbabilityPercent;Applicability='Candidate - requires configuration and version validation';Evidence='Operator-supplied CPE; NVD CPE applicability match'})
     $edges.Add([pscustomobject]@{Source=$assetHost;Relationship='CANDIDATE_CVE';Target=$cve.id;Evidence=$cpe;Confidence='Unverified'})
    }
   } catch { $errors.Add([pscustomobject]@{Asset=$assetHost;Stage='NVD';Error=$_.Exception.Message}) }
  }
 }
}
if($intelErrors.Count -gt 0) { foreach($err in $intelErrors){ $errors.Add([pscustomobject]@{Asset=$err.Hostname;Stage=$err.Stage;Error=$err.Error}) } }
# Stage 2: classify every CVE candidate using independently supplied evidence where available.
# Evidence CSV columns: Asset,CVE,ProductPresent,VersionAffected,ConfigurationAffected,
# Reachable,VendorFixApplied,Reproduced,EvidenceReference. Values: True, False, Unknown.
$applicabilityIndex=@{}
if($ApplicabilityEvidenceCsv){
 if(-not(Test-Path -LiteralPath $ApplicabilityEvidenceCsv)){throw "Applicability evidence file not found: $ApplicabilityEvidenceCsv"}
 $evidenceRows=@(Import-Csv -LiteralPath $ApplicabilityEvidenceCsv)
 if($evidenceRows.Count -gt 0){
  foreach($required in @('Asset','CVE','ProductPresent','VersionAffected','ConfigurationAffected','Reachable','VendorFixApplied','Reproduced','EvidenceReference')){
   if($required -notin @($evidenceRows[0].PSObject.Properties.Name)){throw "Missing applicability evidence column: $required"}
  }
  foreach($item in $evidenceRows){
   $key="$(([string]$item.Asset).Trim().ToLowerInvariant())|$(([string]$item.CVE).Trim().ToUpperInvariant())"
   $applicabilityIndex[$key]=$item
  }
 }
}
$applicabilityRows=[Collections.Generic.List[object]]::new()
$allCandidateRows=@($bannerCveCandidates.ToArray()) + @($cveRows.ToArray())
foreach($item in $allCandidateRows){
 $asset=([string]$item.Asset).Trim().ToLowerInvariant()
 $id=([string]$item.CVE).Trim().ToUpperInvariant()
 $key="$asset|$id"
 $disposition='Inconclusive'
 $reason='NVD/CPE candidate only; installed version, vendor fixes, and prerequisites not verified'
 $reference=''
 if($applicabilityIndex.ContainsKey($key)){
  $ev=$applicabilityIndex[$key]
  $reference=[string]$ev.EvidenceReference
  $product=[string]$ev.ProductPresent
  $affected=[string]$ev.VersionAffected
  $configuration=[string]$ev.ConfigurationAffected
  $reachable=[string]$ev.Reachable
  $fixed=[string]$ev.VendorFixApplied
  $reproduced=[string]$ev.Reproduced
  if([string]::IsNullOrWhiteSpace($reference)){$reason='Evidence row supplied without reference; verification required'}
  elseif($product -eq 'False' -or $affected -eq 'False' -or $configuration -eq 'False' -or $fixed -eq 'True'){
   $disposition='NotApplicable';$reason='Supplied deterministic evidence indicates prerequisite absent or vendor fix applied'
  }elseif($product -eq 'True' -and $affected -eq 'True' -and $configuration -eq 'True' -and $reachable -eq 'True' -and $fixed -eq 'False' -and $reproduced -eq 'True'){
   $disposition='Likely';$reason='All prerequisites and reproduction are operator-reported; independent evidence review required before Confirmed'
  }elseif($product -eq 'True' -and $affected -eq 'True' -and $configuration -eq 'True' -and $reachable -eq 'True' -and $fixed -eq 'False'){
   $disposition='Likely';$reason='Affected prerequisites supported; exploitation not reproduced'
  }else{$reason='Partial or conflicting evidence; applicability remains inconclusive'}
 }
 $applicabilityRows.Add([pscustomobject]@{Asset=$asset;CVE=$id;Disposition=$disposition;Reason=$reason;EvidenceReference=$reference;CPE=$item.CPE;EvidenceConfidence=if($reference){'Operator-supplied - independent verification pending'}else{'Low - candidate only'};CisaKev=$item.CisaKev;VulnCheckKev=$item.VulnCheckKev;EpssProbabilityPercent=$item.EpssProbabilityPercent})
}
# Only independently confirmed applicability can promote an asset. The built-in evidence
# classifier currently emits Likely/Inconclusive/NotApplicable, never auto-Confirmed.
foreach($group in $top){
 $confirmed=@($applicabilityRows | Where-Object { $_.Disposition -eq 'Confirmed' -and $_.Asset -in @($group.Aliases -split ';') -and -not [string]::IsNullOrWhiteSpace($_.EvidenceReference) })
 if($confirmed.Count -gt 0){
  $group.RiskPriorityScore=[math]::Max([double]$group.RiskPriorityScore,400)
  $group.RiskPriorityTier='ConfirmedApplicableVulnerability'
  $group.PriorityReason='Confirmed applicable vulnerability supported by independent evidence reference'
 }
 $group | Add-Member -NotePropertyName ConfirmedApplicableCveCount -NotePropertyValue $confirmed.Count -Force
}
$top=@($top | Sort-Object -Property @{Expression='RiskPriorityScore';Descending=$true},@{Expression='AssetGroup';Descending=$false}) 
# Infrastructure correlation is a separate view, not an assumption that shared IP means shared app.
$clusterRows=[Collections.Generic.List[object]]::new()
$clusterMap=@{}
foreach($dns in $dnsRows){
 foreach($ip in @(([string]$dns.Addresses) -split ';' | Where-Object { $_ -and $_ -ne 'NotResolved' })){
  if(-not $clusterMap.ContainsKey($ip)){$clusterMap[$ip]=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)}
  [void]$clusterMap[$ip].Add([string]$dns.Hostname)
 }
}
foreach($ip in @($clusterMap.Keys | Sort-Object)){
 $hosts=@($clusterMap[$ip] | Sort-Object)
 $clusterRows.Add([pscustomobject]@{IPAddress=$ip;HostnameCount=$hosts.Count;Hostnames=($hosts -join ';');Grouping='SharedResolvedIP-CorrelationOnly';ApplicationIdentity='NotEstablished';Ownership='Unknown'})
}
$canonicalEndpoints=[Collections.Generic.List[object]]::new()
$validationByGroupPort=@{}
foreach($observation in $validationRows){$validationByGroupPort["$($observation.AssetGroup)|$($observation.Port)"]=$observation.Status}
$dnsByHost=@{}
foreach($entry in $dnsRows){$dnsByHost[$entry.Hostname]=[string]$entry.Addresses}
foreach($group in $top){
 $ports=if($allQueues.ContainsKey($group.AssetGroup)){@($allQueues[$group.AssetGroup])}else{@()}
 foreach($alias in @($group.Aliases -split ';')){
  $addresses=if($dnsByHost.ContainsKey($alias)){@(([string]$dnsByHost[$alias]) -split ';' | Where-Object { $_ })}else{@()}
  foreach($portSpec in $ports){
   $port=[int]($portSpec -replace '^TCP/','')
   $observationKey="$($group.AssetGroup)|$port"
   $status=if($validationByGroupPort.ContainsKey($observationKey) -and $alias -eq $group.Representative){$validationByGroupPort[$observationKey]}else{'NotTested - hostname-specific'}
   if(@($addresses).Count -eq 0){
    $canonicalEndpoints.Add([pscustomobject]@{Asset=$alias;AssetGroup=$group.AssetGroup;IPAddress='Unknown';Protocol='TCP';Port=$port;EndpointKey='Unknown';Reachability=$status;Evidence='Inventory candidate; DNS unavailable or not resolved';TimestampUtc=[datetime]::UtcNow.ToString('o')})
   }else{
    foreach($ip in $addresses){
     $canonicalEndpoints.Add([pscustomobject]@{Asset=$alias;AssetGroup=$group.AssetGroup;IPAddress=$ip;Protocol='TCP';Port=$port;EndpointKey="$ip|TCP/$port";Reachability=$status;Evidence='DNS mapping plus exact-host TCP observation when available';TimestampUtc=[datetime]::UtcNow.ToString('o')})
    }
   }
  }
 }
}
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
if($applicabilityRows.Count -gt 0){$applicabilityRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-VulnerabilityApplicability-$stamp.csv") -NoTypeInformation -Encoding utf8}
if($productCandidates.Count -gt 0) { $productCandidates.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-ProductCandidates-$stamp.csv") -NoTypeInformation -Encoding utf8 }
if($cveCorrelations.Count -gt 0) { $cveCorrelations.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-CveAssetCorrelations-$stamp.csv") -NoTypeInformation -Encoding utf8 }
if($bannerCveCandidates.Count -gt 0) { $bannerCveCandidates.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-BannerCveCandidates-$stamp.csv") -NoTypeInformation -Encoding utf8 }
$assetList | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-Assets-$stamp.csv") -NoTypeInformation -Encoding utf8
$services.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-Services-$stamp.csv") -NoTypeInformation -Encoding utf8
$edges.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-GraphEdges-$stamp.csv") -NoTypeInformation -Encoding utf8
$groupRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-AssetGroups-$stamp.csv") -NoTypeInformation -Encoding utf8
if($dnsRows.Count -gt 0) { $dnsRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-DnsEvidence-$stamp.csv") -NoTypeInformation -Encoding utf8 }
if($infrastructureRows.Count -gt 0) { $infrastructureRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-InfrastructureCorrelation-$stamp.csv") -NoTypeInformation -Encoding utf8 }
if($bannerRows.Count -gt 0) { $bannerRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-ServiceBanners-$stamp.csv") -NoTypeInformation -Encoding utf8 }
if($httpRows.Count -gt 0){$httpRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-HttpEvidence-$stamp.csv") -NoTypeInformation -Encoding utf8}
if($clusterRows.Count -gt 0){$clusterRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-InfrastructureClusters-$stamp.csv") -NoTypeInformation -Encoding utf8}
$coverage.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-ValidationCoverage-$stamp.csv") -NoTypeInformation -Encoding utf8
if($canonicalEndpoints.Count -gt 0){$canonicalEndpoints.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-Endpoints-$stamp.csv") -NoTypeInformation -Encoding utf8}
$validationQueueRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-ValidationQueue-$stamp.csv") -NoTypeInformation -Encoding utf8
if($validationRows.Count -gt 0) { $validationRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-TcpValidation-$stamp.csv") -NoTypeInformation -Encoding utf8 }
$rankPosition=0
foreach($group in $top){
 $rankPosition++
 $group | Add-Member -NotePropertyName Rank -NotePropertyValue $rankPosition -Force
 $group | Add-Member -NotePropertyName ValidationSelection -NotePropertyValue $(if($group.TcpValidation -eq 'NotTested - budget exhausted'){'Not validated within budget'}else{$group.TcpValidation}) -Force
}
$top | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-RankedAssets-$stamp.csv") -NoTypeInformation -Encoding utf8
$rankingEvidence=@($top | Select-Object Rank,AssetGroup,RiskPriorityTier,RiskPriorityScore,CloudflarePublicPath,CloudflareHttpDiscount,HostingProvider,HostingRiskDiscount,HostingManagementEvidence,ConfirmedApplicableCveCount,ObservedSensitivePorts,InconclusiveTcpCount,PriorityReason,InvestigationScore,ObservedExposurePoints,CandidateThreatSignalPoints,ThreatInformedInvestigationScore,ThreatLikelihood,ExposureRisk,BusinessImpact,EvidenceConfidence,TcpValidation,ValidationSelection,RiskPriorityBasis)
$rankingEvidence | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-RankingEvidence-$stamp.csv") -NoTypeInformation -Encoding utf8
if($cveRows.Count -gt 0) { $cveRows.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-CveCandidates-$stamp.csv") -NoTypeInformation -Encoding utf8 }
if($errors.Count -gt 0) { $errors.ToArray() | Export-Csv -LiteralPath (Join-Path $OutputFolder "EASE-Errors-$stamp.csv") -NoTypeInformation -Encoding utf8 }
Write-Host "[+] EASE v${easeVersion}: CSV exports saved to $OutputFolder" -ForegroundColor Green
Write-Host "[*] TCP connections: $checks/$tcpWorkTotal; configured limit (0=unlimited): $MaxTcpChecks; eligible groups: $($eligibleGroups.Count); groups with mapped TCP candidates: $($validationCohort.Count)" -ForegroundColor Cyan
Write-Warning 'Stage 1 covers all supplied assets and mapped TCP candidates when -ValidateTcp is enabled. UDP and unknown services remain untested; candidate CVEs are not confirmed.'
