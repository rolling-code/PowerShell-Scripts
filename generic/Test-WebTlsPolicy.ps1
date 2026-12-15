#requires -Version 7.0
<#
.SYNOPSIS
  Test-WebTlsPolicy v1.1.0 - TLS protocol and cipher-suite assessment for HTTPS endpoints.
.DESCRIPTION
  Uses Nmap's ssl-enum-ciphers NSE script to enumerate server-accepted TLS versions
  and cipher suites, not merely the client's preferred negotiated suite.
  FAIL if TLS 1.0/1.1 (or SSLv2/SSLv3) is accepted, or any TLS 1.2 suite is outside
  a deliberately strict AEAD forward-secret allowlist. PASS requires TLS 1.3
  and only approved TLS 1.2 suites (or no TLS 1.2). Unknown/incomplete = INCONCLUSIVE.
  Certificate trust, PQC negotiation, origin attribution, and WAF are not tested.
  Requires Nmap installed and in PATH (https://nmap.org/download.html).
  Performs multiple TLS handshakes per target; use only on systems in assessment scope.
.PARAMETER InputFile
  CSV with Hostname and optional Port, Testable, Notes, Source.
.PARAMETER Hostname
  Single DNS hostname for ad-hoc testing.
.PARAMETER TimeoutSeconds
  Per-target Nmap host timeout, default 90.
.PARAMETER DelayMilliseconds
  Delay between targets, default 250.
.PARAMETER OutputDirectory
  CSV/JSON result destination, default current directory.
.EXAMPLE
  .\Test-WebTlsPolicy.ps1 -InputFile '.\TLS-Hosts-Unified.csv'
.EXAMPLE
  .\Test-WebTlsPolicy.ps1 -Hostname 'example.org' -Port 443
#>
[CmdletBinding(DefaultParameterSetName='CSV')]
param(
  [Parameter(ParameterSetName='CSV',Mandatory)][string]$InputFile,
  [Parameter(ParameterSetName='Single',Mandatory)][string]$Hostname,
  [Parameter(ParameterSetName='Single')][ValidateRange(1,65535)][int]$Port=443,
  [ValidateRange(15,600)][int]$TimeoutSeconds=90,
  [ValidateRange(0,10000)][int]$DelayMilliseconds=250,
  [string]$OutputDirectory=(Get-Location).Path,
  [string]$AttributionModulePath=(Join-Path $PSScriptRoot 'AssetAttributionEngine.psm1'),
  [switch]$SkipAttribution
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ToolVersion='1.1.0'
function Say {param([string]$Message,[string]$Color='Cyan') Write-Host $Message -ForegroundColor $Color}
$banner=@'
  _______ _      _____    _____ _    _ _____ ______ _      _____
 |__   __| |    / ____|  / ____| |  | |_   _|  ____| |    |  __ \
    | |  | |   | (___   | |    | |__| | | | | |__  | |    | |__) |
    | |  | |    \___ \  | |    |  __  | | | |  __| | |    |  _  /
    | |  | |____ ____) | | |____| |  | |_| |_| |____| |____| | \ \
    |_|  |______|_____/   \_____|_|  |_|_____|______|______|_|  \_\
                TLS POLICY INSPECTOR  |  READ-ONLY
'@
Say $banner Cyan
Say "[*] v$ToolVersion | TLS 1.3 required; legacy TLS and weak TLS 1.2 fail" White
Say '[*] Requires Nmap ssl-enum-ciphers; enumeration makes multiple TLS handshakes per host.' Yellow
if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {throw 'Nmap not found in PATH. Install Nmap for Windows from https://nmap.org/download.html and reopen PowerShell.'}
function Get-CertificateEvidence {
  param([string]$HostName,[int]$TargetPort,[int]$Timeout)
  $result=[ordered]@{Status='Unavailable';Subject='';Issuer='';NotBefore='';NotAfter='';DaysRemaining='';SignatureAlgorithm='';PublicKeyAlgorithm='';PublicKeyBits='';Thumbprint='';NameMatch='Unknown';ChainTrust='Unknown';Error=''}
  $tcp=$null;$stream=$null;$remote=$null
  try {
    $tcp=[Net.Sockets.TcpClient]::new()
    $connect=$tcp.ConnectAsync($HostName,$TargetPort)
    if (-not $connect.Wait([Math]::Min($Timeout,30)*1000)) {throw 'TCP connect timeout'}
    $tcp.ReceiveTimeout=[Math]::Min($Timeout,30)*1000
    $tcp.SendTimeout=[Math]::Min($Timeout,30)*1000
    $validation=[pscustomobject]@{Errors=[Net.Security.SslPolicyErrors]::None}
    $callback=[Net.Security.RemoteCertificateValidationCallback]{param($sender,$certificate,$chain,$errors) $validation.Errors=$errors;return $true}.GetNewClosure()
    $stream=[Net.Security.SslStream]::new($tcp.GetStream(),$false,$callback)
    $stream.AuthenticateAsClient($HostName)
    if ($null -eq $stream.RemoteCertificate) {throw 'TLS handshake did not return a certificate'}
    $remote=[Security.Cryptography.X509Certificates.X509Certificate2]::new($stream.RemoteCertificate)
    $result.Subject=$remote.Subject;$result.Issuer=$remote.Issuer
    $result.NotBefore=$remote.NotBefore.ToUniversalTime().ToString('o')
    $result.NotAfter=$remote.NotAfter.ToUniversalTime().ToString('o')
    $result.DaysRemaining=[math]::Floor(($remote.NotAfter.ToUniversalTime()-[DateTime]::UtcNow).TotalDays)
    $result.SignatureAlgorithm=$remote.SignatureAlgorithm.FriendlyName
    $result.PublicKeyAlgorithm=$remote.PublicKey.Oid.FriendlyName
    $result.Thumbprint=$remote.Thumbprint
    try {
      $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($remote)
      if ($rsa) {$result.PublicKeyBits=$rsa.KeySize;$rsa.Dispose()}
      else {$ec=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($remote);if ($ec) {$result.PublicKeyBits=$ec.KeySize;$ec.Dispose()}}
    } catch {}
    $result.NameMatch=if (($validation.Errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) -ne 0) {'Mismatch'} else {'Matched'}
    $result.ChainTrust=if (($validation.Errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors) -ne 0) {'Untrusted or chain errors'} else {'No chain error observed'}
    $result.Status=if ($result.DaysRemaining -lt 0 -or $result.NameMatch -eq 'Mismatch' -or $result.ChainTrust -ne 'No chain error observed') {'FAIL'}
      elseif ($result.DaysRemaining -le 30) {'WARNING'} else {'PASS'}
  } catch {$result.Error=$_.Exception.Message}
  finally {if ($remote) {$remote.Dispose()};if ($stream) {$stream.Dispose()};if ($tcp) {$tcp.Dispose()}}
  return [pscustomobject]$result
}
function Get-HttpEvidence {
  param([string]$HostName,[int]$TargetPort)
  $result=[ordered]@{Status='Unavailable';Cloudflare='Inconclusive';Indicators='';Headers=@{};Redirect='';Error=''}
  $handler=$null;$client=$null;$response=$null
  try {
    $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false
    $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(12)
    $url="https://$HostName`:$TargetPort/"
    $response=$client.SendAsync([Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Head,$url),[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    $result.Status=[string][int]$response.StatusCode
    foreach ($header in $response.Headers) {$result.Headers[$header.Key]=(@($header.Value)-join ', ')}
    foreach ($header in $response.Content.Headers) {$result.Headers[$header.Key]=(@($header.Value)-join ', ')}
    if ($response.Headers.Location) {$result.Redirect=[string]$response.Headers.Location}
    $signals=[Collections.Generic.List[string]]::new()
    foreach ($key in $result.Headers.Keys) {
      if ($key -ieq 'CF-Ray' -or $key -ieq 'CF-Cache-Status' -or $key -ieq 'CF-Mitigated') {$signals.Add($key)}
      if ($key -ieq 'Server' -and $result.Headers[$key] -match '(?i)cloudflare') {$signals.Add('Server: cloudflare')}
    }
    $result.Indicators=$signals -join '; '
    $result.Cloudflare=if ($signals.Count) {'Confirmed'} else {'Not Detected'}
  } catch {$result.Error=$_.Exception.Message}
  finally {if ($response) {$response.Dispose()};if ($client) {$client.Dispose()};if ($handler) {$handler.Dispose()}}
  return [pscustomobject]$result
}
$attributionReady=$false
if (-not $SkipAttribution) {
  if (Test-Path -LiteralPath $AttributionModulePath) {
    try {
      Import-Module -Name $AttributionModulePath -Force -ErrorAction Stop
      Initialize-AssetAttributionEngine | Out-Null
      $attributionReady=$true
      Say '[+] AssetAttributionEngine initialized; management and Cloudflare remain separate.' Green
    } catch {Say "[!] Attribution unavailable: $($_.Exception.Message)" Yellow}
  } else {Say "[!] Attribution module missing: $AttributionModulePath; ownership will remain Unknown." Yellow}
}
$targets=[System.Collections.Generic.List[object]]::new()
if ($PSCmdlet.ParameterSetName -eq 'Single') {
  $targets.Add([pscustomobject]@{Hostname=$Hostname;Port=$Port;Testable='True';Source='Command line';Notes=''})
} else {
  if (-not (Test-Path -LiteralPath $InputFile -PathType Leaf)) {throw "CSV not found: $InputFile"}
  $inputRows=@(Import-Csv -LiteralPath $InputFile)
  if (-not $inputRows.Count) {throw 'CSV has no rows.'}
  if ('Hostname' -notin @($inputRows[0].PSObject.Properties.Name)) {throw 'CSV requires Hostname column.'}
  foreach ($row in $inputRows) {$targets.Add($row)}
}
$results=[System.Collections.Generic.List[object]]::new()
$seen=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$index=0
foreach ($target in $targets) {
  $index++
  $name=([string]$target.Hostname).Trim().ToLowerInvariant()
  $portNumber=443
  $portProperty=$target.PSObject.Properties['Port']
  if ($null -ne $portProperty -and -not [string]::IsNullOrWhiteSpace([string]$portProperty.Value)) {
    $parsed=0
    if (-not [int]::TryParse([string]$portProperty.Value,[ref]$parsed) -or $parsed -lt 1 -or $parsed -gt 65535) {
      Say "[!] [$index/$($targets.Count)] Skipping invalid port for $name" Yellow
      continue
    }
    $portNumber=$parsed
  }
  $testableProperty=$target.PSObject.Properties['Testable']
  $testable=if ($null -ne $testableProperty) {[string]$testableProperty.Value} else {'True'}
  $sourceProperty=$target.PSObject.Properties['Source']
  $source=if ($null -ne $sourceProperty) {[string]$sourceProperty.Value} else {''}
  $notesProperty=$target.PSObject.Properties['Notes']
  $notes=if ($null -ne $notesProperty) {[string]$notesProperty.Value} else {''}
  $reasons=[System.Collections.Generic.List[string]]::new()
  $protocols=[System.Collections.Generic.List[string]]::new()
  $badCiphers=[System.Collections.Generic.List[string]]::new()
  $goodCiphers=[System.Collections.Generic.List[string]]::new()
  $warnings=[System.Collections.Generic.List[string]]::new()
  $verdict='INCONCLUSIVE'
  $errorText=''
  $cert=[pscustomobject]@{Status='Not Tested';Subject='';Issuer='';NotBefore='';NotAfter='';DaysRemaining='';SignatureAlgorithm='';PublicKeyAlgorithm='';PublicKeyBits='';Thumbprint='';NameMatch='Unknown';ChainTrust='Unknown';Error=''}
  $http=[pscustomobject]@{Status='Not Tested';Cloudflare='Inconclusive';Indicators='';Headers=@{};Redirect='';Error=''}
  $management='Unknown';$hosting='Unknown';$ownershipEvidence='';$patchResponsibility='Unknown';$action='Validate endpoint and ownership'
  $key="$name`:$portNumber"
  Say "[>] [$index/$($targets.Count)] Target=$name Port=$portNumber" Cyan
  if (-not $seen.Add($key)) {Say '[!] Duplicate target skipped' Yellow;continue}
  if ($testable -match '^(?i:false|no|0)$' -or $name -match '\*' -or $name -notmatch '^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$') {
    $verdict='SKIPPED'
    $reasons.Add('Non-testable inventory pattern or invalid DNS hostname; retained for review.')
    Say "[!] $name | SKIPPED: $($reasons[0])" Yellow
  } else {
    $temp=Join-Path ([IO.Path]::GetTempPath()) ("tls-nmap-"+[guid]::NewGuid().ToString('N')+'.xml')
    try {
      Say "[*] Running: nmap -sT -Pn -p $portNumber --script ssl-enum-ciphers (host timeout $TimeoutSeconds sec)" Gray
      $nmapArgs=@('-sT','-Pn','-n','-p',"$portNumber",'--script','ssl-enum-ciphers','--script-args',"tls.servername=$name",'--host-timeout',"$($TimeoutSeconds)s",'-oX',$temp,$name)
      $scanText= & nmap @nmapArgs 2>&1
      $exitCode=$LASTEXITCODE
      if (-not (Test-Path -LiteralPath $temp)) {throw "Nmap produced no XML (exit=$exitCode): $($scanText -join ' ')"}
      [xml]$xml=Get-Content -LiteralPath $temp -Raw
      $portNode=$xml.SelectSingleNode("//port[@portid='$portNumber']")
      $scriptNode=$xml.SelectSingleNode("//port[@portid='$portNumber']/script[@id='ssl-enum-ciphers']")
      if ($null -eq $portNode -or $null -eq $scriptNode) {
        $reasons.Add('TLS enumeration unavailable (closed/filtered port, handshake failure, timeout, or script unsupported).')
        if ($portNode) { $reasons.Add("Port state: $($portNode.state.state)") }
      } else {
        $tlsTables=@($scriptNode.SelectNodes('./table'))
        foreach ($table in $tlsTables) {
          $version=[string]$table.GetAttribute('key')
          if ($version -notmatch '^(SSLv|TLSv)') {continue}
          $protocols.Add($version)
          Say "[*] Accepted protocol: $version" White
          $cipherNodes=@($table.SelectNodes("./table[@key='ciphers']/table/elem[@key='name']"))
          if ($version -eq 'TLSv1.2' -and $cipherNodes.Count -eq 0) {
            $reasons.Add('TLS 1.2 reported but no cipher suite details were returned; cannot establish an approved configuration.')
          }
          foreach ($cipherNode in $cipherNodes) {
            $cipher=([string]$cipherNode.InnerText).Trim()
            if (-not $cipher) {continue}
            if ($version -eq 'TLSv1.2') {
              # Strict AEAD + ephemeral key exchange allowlist. DHE suites require
              # parameter-strength validation and are intentionally not auto-approved.
              $approved=($cipher -match '^TLS_ECDHE_(RSA|ECDSA)_WITH_AES_(128|256)_GCM_SHA(256|384)$' -or
                $cipher -match '^TLS_ECDHE_(RSA|ECDSA)_WITH_CHACHA20_POLY1305_SHA256$')
              if ($approved) {$goodCiphers.Add($cipher)}
              else {
                $badCiphers.Add($cipher)
                $reason=if ($cipher -match '^TLS_RSA_') {'static RSA key exchange; no forward secrecy'}
                  elseif ($cipher -match 'RC4|3DES|DES_|NULL|EXPORT|anon|MD5') {'obsolete or insecure cipher/algorithm'}
                  elseif ($cipher -match '_CBC_') {'CBC-mode TLS 1.2 suite; outside strict AEAD policy'}
                  elseif ($cipher -match '^TLS_DHE_') {'DHE suite requires DH parameter validation; not approved by strict ECDHE policy'}
                  else {'outside strict TLS 1.2 allowlist; not necessarily cryptographically broken'}
                $reasons.Add("Review/disable $cipher ($reason).")
              }
            }
          }
          foreach ($warningNode in @($table.SelectNodes("./elem[@key='warnings']"))) {
            if ($warningNode.InnerText) {$warnings.Add("${version}: $($warningNode.InnerText.Trim())")}
          }
        }
        if (@($protocols | Where-Object {$_ -match '^(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)$'}).Count -gt 0) {
          $reasons.Add('Disable TLS versions below 1.2 (SSLv2/SSLv3/TLS 1.0/TLS 1.1 accepted).')
        }
        if ('TLSv1.3' -notin @($protocols)) {$reasons.Add('TLS 1.3 not observed; enable TLS 1.3 for modern TLS and PQC readiness.')}
        if ($warnings.Count -gt 0) {
          foreach ($warning in $warnings) {$reasons.Add("Nmap TLS warning: $warning")}
        }
        if ($protocols.Count -eq 0) {$reasons.Add('No TLS protocol results were parsed from Nmap output.')}
        elseif ($reasons.Count -gt 0) {
          $incomplete=@($reasons | Where-Object {$_ -match 'no cipher suite details|No TLS protocol results'}).Count -gt 0
          $policyFailures=@($reasons | Where-Object {$_ -match '^Review/disable |^Disable TLS|^TLS 1.3 not observed|^Nmap TLS warning'}).Count -gt 0
          $verdict=if ($policyFailures) {'FAIL'} elseif ($incomplete) {'INCONCLUSIVE'} else {'FAIL'}
        }
        else {$verdict='PASS'}
      }
    } catch {
      $errorText=$_.Exception.Message
      $reasons.Add("Scanner error: $errorText")
    } finally {if (Test-Path -LiteralPath $temp) {Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue}}
    $color=switch ($verdict) {'PASS' {'Green'} 'FAIL' {'Red'} default {'Yellow'}}
    Say "[$verdict] $name`:$portNumber | Protocols=$($protocols -join ', ') | ApprovedTLS12=$($goodCiphers.Count) | RejectedTLS12=$($badCiphers.Count)" $color
    foreach ($reason in $reasons) {Say "    - $reason" $color}
  }
  if ($verdict -ne 'SKIPPED') {
    Say "[>] Certificate: $name`:$portNumber" Cyan
    $cert=Get-CertificateEvidence -HostName $name -TargetPort $portNumber -Timeout $TimeoutSeconds
    Say "[*] Certificate=$($cert.Status) | Issuer=$($cert.Issuer) | Expires=$($cert.NotAfter)" $(if ($cert.Status -eq 'FAIL') {'Red'} elseif ($cert.Status -eq 'PASS') {'Green'} else {'Yellow'})
    Say "[>] HTTP edge headers: $name`:$portNumber (initial hop, no redirects)" Cyan
    $http=Get-HttpEvidence -HostName $name -TargetPort $portNumber
    Say "[*] Cloudflare public path=$($http.Cloudflare) | $($http.Indicators)" $(if ($http.Cloudflare -eq 'Confirmed') {'Green'} else {'Yellow'})
    if ($attributionReady) {
      try {
        $meta=[pscustomobject]@{}
        foreach ($field in @('Managed','Managed By','Management Status','Organization Managed','Operational Scope')) {
          $prop=$target.PSObject.Properties[$field]
          if ($prop) {$meta | Add-Member -NotePropertyName $field -NotePropertyValue $prop.Value}
        }
        $a=Get-AssetProviderAttribution -Target $name -InputMetadata $meta -Headers $http.Headers -EffectiveUrl "https://$name/" -RedirectDestination $http.Redirect -CloudflareDetected:($http.Cloudflare -eq 'Confirmed') -CloudflareIndicators $http.Indicators
        $management=[string]$a.ManagementStatus;$hosting=[string]$a.HostingProvider
        $ownershipEvidence=[string]$a.ManagementEvidence;$patchResponsibility=[string]$a.OrganizationPatchResponsibility
      } catch {Say "[!] Attribution error: $($_.Exception.Message)" Yellow}
    }
    $action=if ($http.Cloudflare -eq 'Confirmed') {'Review edge TLS settings with Cloudflare zone administrator; origin TLS not assessed.'}
      elseif ($management -eq 'Explicit Organization Managed') {'Review tested TLS terminator with organization infrastructure owner.'}
      elseif ($management -match 'Provider|Managed-Likely') {'Request TLS configuration review from hosting/provider owner; verify contractual responsibility.'}
      else {'Identify TLS termination and management responsibility before assigning remediation.'}
    if ($cert.Status -eq 'FAIL') {$action+=' Certificate failed validation; verify issuer, chain, name and expiration.'}
    Say "[*] Management=$management | Hosting=$hosting | Next=$action" White
  }
  $results.Add([pscustomobject][ordered]@{
    Hostname=$name;Port=$portNumber;Result=$verdict
    OverallResult=$(if ($verdict -eq 'FAIL' -or $cert.Status -eq 'FAIL') {'FAIL'} elseif ($verdict -eq 'PASS' -and $cert.Status -eq 'PASS') {'PASS'} elseif ($verdict -eq 'SKIPPED') {'SKIPPED'} else {'INCONCLUSIVE'})
    AcceptedProtocols=($protocols -join '; ')
    ApprovedTLS12CipherCount=$goodCiphers.Count;RejectedTLS12CipherCount=$badCiphers.Count
    RejectedTLS12Ciphers=($badCiphers -join '; ');Reasons=($reasons -join ' | ')
    ScannerWarnings=($warnings -join '; ');Error=$errorText;Source=$source;Notes=$notes
    CertificateStatus=$cert.Status;CertificateSubject=$cert.Subject;CertificateIssuer=$cert.Issuer
    CertificateNotBeforeUtc=$cert.NotBefore;CertificateNotAfterUtc=$cert.NotAfter;CertificateDaysRemaining=$cert.DaysRemaining
    CertificateSignatureAlgorithm=$cert.SignatureAlgorithm;CertificatePublicKeyAlgorithm=$cert.PublicKeyAlgorithm
    CertificatePublicKeyBits=$cert.PublicKeyBits;CertificateNameMatch=$cert.NameMatch;CertificateChainTrust=$cert.ChainTrust
    CertificateThumbprint=$cert.Thumbprint;CertificateError=$cert.Error
    CloudflarePublicPath=$http.Cloudflare;CloudflareIndicators=$http.Indicators;HttpStatus=$http.Status
    HostingProvider=$hosting;ManagementStatus=$management;OrganizationPatchResponsibility=$patchResponsibility
    ManagementEvidence=$ownershipEvidence;RecommendedAction=$action
    TestedAtUtc=[DateTime]::UtcNow.ToString('o');TLS13Required=$true;PQCNegotiation='Not Tested'
  })
  if ($DelayMilliseconds -gt 0 -and $index -lt $targets.Count) {Start-Sleep -Milliseconds $DelayMilliseconds}
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$csv=Join-Path $OutputDirectory "WebTlsPolicy-Results-$stamp.csv"
$json=Join-Path $OutputDirectory "WebTlsPolicy-Results-$stamp.json"
$results.ToArray() | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding utf8
ConvertTo-Json -InputObject $results.ToArray() -Depth 6 | Set-Content -LiteralPath $json -Encoding utf8
$pass=@($results | Where-Object Result -eq 'PASS').Count
$fail=@($results | Where-Object Result -eq 'FAIL').Count
$inc=@($results | Where-Object Result -eq 'INCONCLUSIVE').Count
$skip=@($results | Where-Object Result -eq 'SKIPPED').Count
Say "[+] COMPLETE | PASS=$pass | FAIL=$fail | INCONCLUSIVE=$inc | SKIPPED=$skip" Cyan
Say "[+] CSV: $csv" Green
Say "[+] JSON: $json" Green
Say '[!] PASS is TLS protocol/cipher policy only; it does not validate certificate trust, PQC, WAF, or origin.' Yellow
