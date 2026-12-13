#!/usr/bin/env pwsh
#requires -Version 7.4
<#
.SYNOPSIS
  Collects local file evidence and existing VirusTotal reports without executing samples.
.EXAMPLE
  ./security-research.ps1 -Path ./smoke-v5.0.1.zip -Repository acidicoala/smoke -ExpectedSha256 67e30c66096eabe06767cc0ae7a9109ba9fb3ba7045723aeb8d54658fe65d961 -Mode Deep
.EXAMPLE
  ./security-research.ps1 -Hash <SHA256> -Mode Standard
#>
[CmdletBinding()]
param(
  [string[]]$Path = @(),
  [string[]]$Hash = @(),
  [uri]$Url,
  [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')][string]$Repository,
  [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256,
  [ValidateSet('Basic','Standard','Deep')][string]$Mode = 'Standard',
  [ValidateRange(1,480)][int]$MaxRequests = 60,
  [ValidateRange(16,120)][int]$DelaySeconds = 16,
  [ValidateRange(1,10000)][int]$MaxFiles = 1000,
  [ValidateRange(1,16384)][int]$MaxUnpackedMiB = 1024,
  [string]$OutputDirectory = (Get-Location).Path,
  [switch]$AllFiles,
  [switch]$NoExpand,
  [switch]$SkipVirusTotal,
  [switch]$UseBucketCache,
  [switch]$Refresh
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($UseBucketCache) {
  if ($SkipVirusTotal) {
    throw '-UseBucketCache and -SkipVirusTotal cannot be combined.'
  }
  if ($PSBoundParameters.ContainsKey('Mode') -and $Mode -ne 'Basic') {
    throw 'Bucket cache currently supports -Mode Basic only.'
  }
  $Mode = 'Basic'
}
if (!$Path.Count -and !$Hash.Count -and !$Url) { throw 'Specify -Path, -Hash or -Url.' }
if ($Url -and ($Url.Scheme -ne 'https' -or $Url.UserInfo)) { throw 'Only HTTPS URLs without embedded credentials are accepted.' }
foreach ($h in $Hash) { if ($h -notmatch '^[a-fA-F0-9]{64}$') { throw 'Every -Hash value must be SHA256 (64 hexadecimal characters).' } }
if ($ExpectedSha256 -and (($Path.Count + [int][bool]$Url) -ne 1)) { throw '-ExpectedSha256 requires exactly one input file or URL.' }
$null = New-Item -ItemType Directory -Force -Path $OutputDirectory
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$output = Join-Path (Resolve-Path -LiteralPath $OutputDirectory).Path "security-research-$stamp.zip"
$work = Join-Path ([IO.Path]::GetTempPath()) "security-research-$stamp"
$report = Join-Path $work 'report'
$samples = Join-Path $work 'samples'
$null = New-Item -ItemType Directory -Path $report,$samples,(Join-Path $report 'vt') -Force
$inventory = [Collections.Generic.List[object]]::new()
$issues = [Collections.Generic.List[object]]::new()
$attestations = [Collections.Generic.List[object]]::new()
$results = [Collections.Generic.List[object]]::new()
$targets = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
$state = @{ Requests = 0; CacheHits = 0; StopReason = $null; LastRequest = $null; Unpacked = [long]0 }
$started = [DateTimeOffset]::UtcNow
$key = $null
$cache = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SecurityResearch/vt-cache-v1'
$binaryExtensions = '\.(exe|dll|sys|ocx|cpl|scr|msi|msp|com|so(?:\.\d+)*|dylib|elf|jar|apk|zip|7z|rar|tar|gz|xz|bz2|cab|iso|ps1|psm1|bat|cmd|vbs|js|py|sh|lnk)$'
function Save-Json($Value, [string]$Destination) {
  ConvertTo-Json -InputObject $Value -Depth 100 | Set-Content -LiteralPath $Destination -Encoding utf8
}
function Add-Issue([string]$Stage, [string]$Item, [string]$Reason) {
  $issues.Add([ordered]@{ stage=$Stage; item=$Item; reason=$Reason })
  Write-Warning "${Stage}: ${Item}: $Reason"
}
function Add-Target([string]$Digest, [string]$Name) {
  $Digest = $Digest.ToLowerInvariant()
  if (!$targets.ContainsKey($Digest)) { $targets[$Digest] = [Collections.Generic.List[string]]::new() }
  $targets[$Digest].Add($Name)
}
function Get-Magic([string]$File) {
  $stream = [IO.File]::OpenRead($File)
  try {
    $bytes = [byte[]]::new(4); $count = $stream.Read($bytes,0,4)
    if ($count -ge 2 -and $bytes[0] -eq 0x4d -and $bytes[1] -eq 0x5a) { return 'MZ' }
    if ($count -eq 4 -and [Convert]::ToHexString($bytes) -eq '7F454C46') { return 'ELF' }
    if ($count -eq 4 -and [Convert]::ToHexString($bytes) -in @('504B0304','504B0506','504B0708')) { return 'ZIP' }
    return 'Other'
  } finally { $stream.Dispose() }
}
function Add-File([string]$File, [string]$Name, [bool]$TopLevel = $false) {
  if ($inventory.Count -ge $MaxFiles) { throw 'File inventory limit reached.' }
  $item = Get-Item -LiteralPath $File -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not inspected.' }
  $digest = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
  $magic = Get-Magic $File
  $signature = $null
  if ($IsWindows -and ($magic -eq 'MZ' -or $Name -match '\.(msi|msp|ps1|psm1|cat)$')) {
    try {
      $sig = Get-AuthenticodeSignature -LiteralPath $File
      $signature = [ordered]@{ status=[string]$sig.Status; signer=$sig.SignerCertificate.Subject; thumbprint=$sig.SignerCertificate.Thumbprint; timestamp_signer=$sig.TimeStamperCertificate.Subject }
    } catch { $signature = @{ status='ERROR' } }
  }
  $selected = $AllFiles -or $TopLevel -or $magic -in @('MZ','ELF','ZIP') -or $Name -match $binaryExtensions
  $inventory.Add([ordered]@{ name=$Name; size=$item.Length; sha256=$digest; magic=$magic; authenticode=$signature; vt_selected=[bool]$selected })
  if ($selected) { Add-Target $digest $Name }
  return $digest
}
function Test-Attestation([string]$File, [string]$Name, [string]$Digest) {
  if (!$Repository) { return }
  if (!(Get-Command gh -CommandType Application -ErrorAction SilentlyContinue)) {
    $attestations.Add(@{ name=$Name; sha256=$Digest; status='GH_NOT_FOUND' }); return
  }
  Write-Host "Attestation: $Name"
  try {
    $raw = & gh attestation verify $File --repo $Repository --format json 2>$null
    $code = $LASTEXITCODE
    if ($code -ne 0) { $attestations.Add(@{ name=$Name; sha256=$Digest; status='NOT_VERIFIED'; exit_code=$code }); return }
    $parsed = ($raw -join "`n") | ConvertFrom-Json -Depth 100
    $dest = "attestation-$Digest.json"
    Save-Json $parsed (Join-Path $report $dest)
    $attestations.Add(@{ name=$Name; sha256=$Digest; status='VERIFIED'; report=$dest })
  } catch { $attestations.Add(@{ name=$Name; sha256=$Digest; status='ERROR' }) }
}
function Inspect-Zip([string]$File, [string]$Name) {
  $zip = [IO.Compression.ZipFile]::OpenRead($File)
  try {
    foreach ($entry in $zip.Entries) {
      if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) { continue }
      if ($inventory.Count -ge $MaxFiles) { Add-Issue 'ZIP' $Name 'File limit reached; remaining entries skipped.'; break }
      $limit = [long]$MaxUnpackedMiB * 1MB
      if ($entry.Length -gt ($limit - $state.Unpacked)) { Add-Issue 'ZIP' $entry.FullName 'Unpacked size limit; entry skipped.'; continue }
      # Never extract to a path supplied by the archive. Temporary names are generated locally.
      $ext = [IO.Path]::GetExtension($entry.Name)
      if ($ext -notmatch '^\.[a-zA-Z0-9]{1,12}$') { $ext = '.bin' }
      $temp = Join-Path $samples ([guid]::NewGuid().ToString('N') + $ext)
      try {
        $source = $entry.Open()
        try {
          $destination = [IO.File]::Open($temp,[IO.FileMode]::CreateNew)
          try {
            $buffer = [byte[]]::new(65536); $written = [long]0
            while (($read = $source.Read($buffer,0,$buffer.Length)) -gt 0) {
              if ($read -gt ($limit - $state.Unpacked) -or $written + $read -gt $entry.Length) { throw 'ZIP expansion limit or size mismatch.' }
              $destination.Write($buffer,0,$read); $state.Unpacked += $read; $written += $read
            }
            if ($written -ne $entry.Length) { throw 'ZIP entry size mismatch.' }
          } finally { $destination.Dispose() }
        } finally { $source.Dispose() }
        $null = Add-File $temp "$Name!/$($entry.FullName)"
      } catch { Add-Issue 'ZIP' $entry.FullName 'Could not inspect entry safely.' }
      finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force } }
    }
  } finally { $zip.Dispose() }
}
function Inspect-Input([string]$File, [string]$Name) {
  $digest = Add-File $File $Name $true
  if ($ExpectedSha256 -and $digest -ne $ExpectedSha256.ToLowerInvariant()) {
    Add-Issue 'Integrity' $Name 'Expected SHA256 mismatch; inspection stopped.'
    throw 'Expected SHA256 mismatch; inspection stopped.'
  }
  Test-Attestation $File $Name $digest
  if (!$NoExpand -and (Get-Magic $File) -eq 'ZIP' -and $Name -match '\.zip$') {
    try { Inspect-Zip $File $Name } catch { Add-Issue 'ZIP' $Name 'Unable to inspect ZIP.' }
  }
}
function Get-VtReport([string]$Digest, [string]$Endpoint) {
  $label = if ($Endpoint) { $Endpoint } else { 'file' }
  $relative = "vt/$Digest-$label.json"
  $destination = Join-Path $report $relative
  $cached = Join-Path $cache "$Digest-$label.json"
  $row = [ordered]@{ sha256=$Digest; endpoint=$label; status='NOT_CHECKED'; http=$null; source=$null; retrieved_at=$null; report=$null; paginated=$null }
  if (!$Refresh -and (Test-Path -LiteralPath $cached -PathType Leaf)) {
    try {
      $c = Get-Content -LiteralPath $cached -Raw | ConvertFrom-Json -AsHashtable -Depth 100
      $age = [DateTimeOffset]::UtcNow - [DateTimeOffset]$c.retrieved_at
      if ($age.TotalHours -ge 0 -and $age.TotalHours -lt 24 -and $c.http -eq 200 -and $null -ne $c.body.data) {
        Save-Json $c.body $destination
        $row.status='OK'; $row.http=200; $row.source='cache'; $row.retrieved_at=$c.retrieved_at; $row.report=$relative; $row.paginated=[bool]$c.body.links.next
        $state.CacheHits++; return $row
      }
    } catch { }
  }
  if ($state.StopReason -or $state.Requests -ge $MaxRequests) { return $row }
  if ($state.LastRequest) {
    $remaining = $DelaySeconds - ([DateTimeOffset]::UtcNow - $state.LastRequest).TotalSeconds
    if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int][Math]::Ceiling($remaining*1000)) }
  }
  $uri = "https://www.virustotal.com/api/v3/files/$Digest"
  if ($Endpoint) { $uri += "/$Endpoint"; if ($Endpoint -ne 'behaviour_summary') { $uri += '?limit=10' } }
  $state.LastRequest = [DateTimeOffset]::UtcNow; $state.Requests++
  $row.source='api'; $row.retrieved_at=$state.LastRequest.ToString('o')
  Write-Host "VT [$($state.Requests)/$MaxRequests] $label $($Digest.Substring(0,12))..."
  try {
    $response = Invoke-WebRequest -Uri $uri -Method Get -Headers @{'x-apikey'=$key; accept='application/json'} -SkipHttpErrorCheck -MaximumRedirection 0 -TimeoutSec 60
    $row.http=[int]$response.StatusCode
    switch ($row.http) {
      200 {
        $body = $response.Content | ConvertFrom-Json -AsHashtable -Depth 100
        if ($null -eq $body.data) { $row.status='INVALID_RESPONSE'; break }
        Save-Json $body $destination
        $row.status='OK'; $row.report=$relative; $row.paginated=[bool]$body.links.next
        try { $null = New-Item -ItemType Directory -Path $cache -Force; Save-Json @{http=200; retrieved_at=$row.retrieved_at; body=$body} $cached } catch { }
      }
      401 { $row.status='AUTH_ERROR'; $state.StopReason='AUTH_ERROR' }
      403 { $row.status='FORBIDDEN' }
      404 { $row.status='NOT_FOUND' }
      429 { $row.status='RATE_LIMIT'; $state.StopReason='RATE_LIMIT' }
      default { $row.status='HTTP_ERROR' }
    }
    if ($row.http -ne 200) {
      # Record only the error code, not headers or arbitrary error text that could include credentials.
      try { $err = $response.Content | ConvertFrom-Json -AsHashtable; $row['api_error_code']=$err.error.code } catch { }
    }
  } catch { $row.status='REQUEST_ERROR' }
  return $row
}
function Get-BucketReports {
  # Only explicitly opted-in public hashes leave the local machine.
  if (!(Get-Command gh -CommandType Application -ErrorAction SilentlyContinue)) {
    throw 'GitHub CLI (gh) is required for the bucket cache.'
  }
  $digests = @($targets.Keys | Sort-Object)
  if ($digests.Count -gt 100) {
    throw 'Bucket cache supports at most 100 unique public hashes per run.'
  }
  $bucketRepo = 'ges4/bucket'
  $requestId = 'research-' + [guid]::NewGuid().ToString('N')
  $runTitle = "vt-get $requestId"
  $refreshValue = ([bool]$Refresh).ToString().ToLowerInvariant()
  Write-Host "Dispatching vt-get for $($digests.Count) public SHA256 hashes."
  & gh workflow run vt-get.yml --repo $bucketRepo --ref main -f "sha256=$($digests -join ',')" -f public_hashes=true -f "request_id=$requestId" -f "max_requests=$MaxRequests" -f "refresh=$refreshValue"
  if ($LASTEXITCODE -ne 0) { throw 'Bucket workflow dispatch failed.' }

  # Match our unique run name, never assume that the latest run is ours.
  $runId = $null
  for ($attempt = 0; $attempt -lt 20; $attempt++) {
    $raw = & gh run list --repo $bucketRepo --workflow vt-get.yml --branch main --event workflow_dispatch --limit 50 --json databaseId,displayTitle
    if ($LASTEXITCODE -ne 0) { throw 'Unable to list bucket workflow runs.' }
    $runs = ($raw -join [char]10) | ConvertFrom-Json
    $match = @($runs | Where-Object { $_.displayTitle -ceq $runTitle })
    if ($match.Count -eq 1) {
      $runId = [string]$match[0].databaseId
      break
    }
    if ($match.Count -gt 1) { throw 'Ambiguous bucket workflow run.' }
    Start-Sleep -Seconds 3
  }
  if (!$runId -or $runId -notmatch '^\d+
  if ($Url) {
    $name = [IO.Path]::GetFileName($Url.AbsolutePath)
    if (!$name -or $name -notmatch '^[A-Za-z0-9._-]+$' -or $name -in @('.','..')) { $name='download.bin' }
    $download = Join-Path $samples $name
    Write-Host "Downloading $name (not executing)"
    $null = Invoke-WebRequest -Uri $Url -OutFile $download -MaximumRedirection 5 -TimeoutSec 600
    Inspect-Input $download $name
  }
  foreach ($p in $Path) {
    $item = Get-Item -LiteralPath $p -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Input is a reparse point.' }
    if ($item.PSIsContainer) {
      if ($ExpectedSha256) { throw '-ExpectedSha256 cannot be used with a directory.' }
      # PowerShell does not follow directory symlinks by default. Also skip file symlinks.
      foreach ($f in (Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force)) {
        if ($inventory.Count -ge $MaxFiles) { Add-Issue 'Inventory' $item.Name 'File limit reached.'; break }
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $relative = [IO.Path]::GetRelativePath($item.FullName,$f.FullName)
        $null = Add-File $f.FullName "$($item.Name)/$relative"
      }
    } else { Inspect-Input $item.FullName $item.Name }
  }
  if ($UseBucketCache -and $targets.Count) {
    try { Get-BucketReports }
    catch {
      Add-Issue 'VirusTotal' 'bucket' 'Bucket lookup failed; no local API fallback.'
      Write-Warning $_.Exception.Message
    }
  } elseif (!$SkipVirusTotal -and $targets.Count) {
    $key = $env:VIRUSTOTAL_API_KEY
    if ([string]::IsNullOrWhiteSpace($key)) { $key = [Environment]::GetEnvironmentVariable('VIRUSTOTAL_API_KEY','User') }
    if ([string]::IsNullOrWhiteSpace($key)) {
      $secret = Read-Host 'VirusTotal API key (hidden; not saved)' -AsSecureString
      $key = [System.Net.NetworkCredential]::new('', $secret).Password
      $secret.Dispose()
    }
    if ([string]::IsNullOrWhiteSpace($key)) { $state.StopReason='NO_API_KEY' }
    else { $key = $key.Trim() }
    $digests = @($targets.Keys | Sort-Object)
    # First get the main report for every hash, then the optional endpoints.
    $known = [Collections.Generic.List[string]]::new()
    foreach ($digest in $digests) {
      $r = Get-VtReport $digest ''; $results.Add($r)
      if ($r.status -eq 'OK') { $known.Add($digest) }
    }
    $extra = switch ($Mode) {
      'Standard' { 'behaviour_summary'; 'comments'; 'bundled_files' }
      'Deep' { 'behaviour_summary'; 'comments'; 'bundled_files'; 'behaviours'; 'dropped_files'; 'contacted_domains'; 'contacted_ips'; 'contacted_urls'; 'execution_parents' }
    }
    foreach ($endpoint in $extra) { foreach ($digest in $known) { $results.Add((Get-VtReport $digest $endpoint)) } }
    if ($state.StopReason) { Add-Issue 'VirusTotal' 'API' $state.StopReason }
    if ($state.Requests -ge $MaxRequests -and @($results | Where-Object { $_.status -eq 'NOT_CHECKED' }).Count) { Add-Issue 'VirusTotal' 'API' 'Request budget reached; uncached remaining requests skipped.' }
  }
} catch {
  # Do not export exception text: it can contain local paths or signed URLs.
  Add-Issue 'Research' 'input' 'Input inspection failed or stopped. See the console context and inventory.'
  Write-Warning 'Inspect the supplied path, URL, file format and expected hash. Partial evidence will be saved.'
} finally {
  $key = $null
  try {
    $meta = [ordered]@{ schema_version=1; started_utc=$started.ToString('o'); finished_utc=[DateTimeOffset]::UtcNow.ToString('o'); repository=$Repository; expected_sha256=$ExpectedSha256; mode=$Mode; vt_backend=$(if ($UseBucketCache) { 'bucket' } else { 'local' }); bucket_run=$state.BucketRun; bucket_conclusion=$state.BucketConclusion; vt_skipped=[bool]$SkipVirusTotal; vt_requests=$state.Requests; cache_hits=$state.CacheHits; stop_reason=$state.StopReason; max_requests=$MaxRequests; issues=@($issues.ToArray()); attestations=@($attestations.ToArray()); inventory=@($inventory.ToArray()); targets=@(foreach($digest in ($targets.Keys | Sort-Object)){ @{sha256=$digest; names=@($targets[$digest].ToArray())} }); vt_results=@($results.ToArray()) }
    Save-Json $meta (Join-Path $report 'report.json')
    Compress-Archive -Path (Join-Path $report '*') -DestinationPath $output -CompressionLevel Optimal
    Write-Host "`nReport: $output" -ForegroundColor Cyan
    Write-Host "Files: $($inventory.Count) | Hashes: $($targets.Count) | VT requests: $($state.Requests) | Cache hits: $($state.CacheHits) | Issues: $($issues.Count)"
  } finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
) {
    throw 'Could not identify the dispatched bucket workflow run.'
  }
  $state.BucketRun = "https://github.com/$bucketRepo/actions/runs/$runId"
  Write-Host $state.BucketRun
  # A red workflow may still contain useful detection or partial reports.
  & gh run watch $runId --repo $bucketRepo --interval 10
  if ($LASTEXITCODE -ne 0) { throw 'Unable to watch bucket workflow run.' }
  $raw = & gh run view $runId --repo $bucketRepo --json status,conclusion
  if ($LASTEXITCODE -ne 0) { throw 'Unable to verify bucket workflow status.' }
  $run = ($raw -join [char]10) | ConvertFrom-Json -AsHashtable
  if ($run.status -ne 'completed') { throw 'Bucket workflow not completed.' }
  $state.BucketConclusion = $run.conclusion

  $downloadDir = Join-Path $work 'bucket-results'
  $null = New-Item -ItemType Directory -Path $downloadDir
  & gh run download $runId --repo $bucketRepo --name virustotal-results --dir $downloadDir
  if ($LASTEXITCODE -ne 0) { throw 'Bucket result artifact unavailable.' }
  $file = Join-Path $downloadDir 'virustotal-results.json'
  $data = Get-Content -LiteralPath $file -Raw |
    ConvertFrom-Json -AsHashtable -Depth 100
  $received = @($data.results | ForEach-Object { $_.sha256 } | Sort-Object)
  if ($data.source -ne 'public_sha256' -or
      $received.Count -ne $digests.Count -or
      ($received -join ',') -cne ($digests -join ',')) {
    throw 'Bucket result hash set does not match the requested hashes.'
  }
  $relative = 'bucket-virustotal-results.json'
  Save-Json $data (Join-Path $report $relative)
  $state.Requests = [int]$data.sources.api
  $state.CacheHits = [int]$data.sources.cache
  foreach ($entry in $data.results) {
    $results.Add([ordered]@{
      sha256=$entry.sha256; endpoint='file-summary'
      status=$entry.status; source=$entry.source
      retrieved_at=$entry.checked_at; stats=$entry.stats
      analysis_date=$entry.analysis_date; report=$relative
    })
    if ($entry.status -in @('ERROR','INCOMPLETE','NOT_CHECKED')) {
      Add-Issue 'VirusTotal' $entry.sha256 $entry.status
    }
  }
}

try {
  foreach ($h in $Hash) { Add-Target $h 'hash-only input' }
  if ($Url) {
    $name = [IO.Path]::GetFileName($Url.AbsolutePath)
    if (!$name -or $name -notmatch '^[A-Za-z0-9._-]+$' -or $name -in @('.','..')) { $name='download.bin' }
    $download = Join-Path $samples $name
    Write-Host "Downloading $name (not executing)"
    $null = Invoke-WebRequest -Uri $Url -OutFile $download -MaximumRedirection 5 -TimeoutSec 600
    Inspect-Input $download $name
  }
  foreach ($p in $Path) {
    $item = Get-Item -LiteralPath $p -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Input is a reparse point.' }
    if ($item.PSIsContainer) {
      if ($ExpectedSha256) { throw '-ExpectedSha256 cannot be used with a directory.' }
      # PowerShell does not follow directory symlinks by default. Also skip file symlinks.
      foreach ($f in (Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force)) {
        if ($inventory.Count -ge $MaxFiles) { Add-Issue 'Inventory' $item.Name 'File limit reached.'; break }
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $relative = [IO.Path]::GetRelativePath($item.FullName,$f.FullName)
        $null = Add-File $f.FullName "$($item.Name)/$relative"
      }
    } else { Inspect-Input $item.FullName $item.Name }
  }
  if (!$SkipVirusTotal -and $targets.Count) {
    $key = $env:VIRUSTOTAL_API_KEY
    if ([string]::IsNullOrWhiteSpace($key)) { $key = [Environment]::GetEnvironmentVariable('VIRUSTOTAL_API_KEY','User') }
    if ([string]::IsNullOrWhiteSpace($key)) {
      $secret = Read-Host 'VirusTotal API key (hidden; not saved)' -AsSecureString
      $key = [System.Net.NetworkCredential]::new('', $secret).Password
      $secret.Dispose()
    }
    if ([string]::IsNullOrWhiteSpace($key)) { $state.StopReason='NO_API_KEY' }
    else { $key = $key.Trim() }
    $digests = @($targets.Keys | Sort-Object)
    # First get the main report for every hash, then the optional endpoints.
    $known = [Collections.Generic.List[string]]::new()
    foreach ($digest in $digests) {
      $r = Get-VtReport $digest ''; $results.Add($r)
      if ($r.status -eq 'OK') { $known.Add($digest) }
    }
    $extra = switch ($Mode) {
      'Standard' { 'behaviour_summary'; 'comments'; 'bundled_files' }
      'Deep' { 'behaviour_summary'; 'comments'; 'bundled_files'; 'behaviours'; 'dropped_files'; 'contacted_domains'; 'contacted_ips'; 'contacted_urls'; 'execution_parents' }
    }
    foreach ($endpoint in $extra) { foreach ($digest in $known) { $results.Add((Get-VtReport $digest $endpoint)) } }
    if ($state.StopReason) { Add-Issue 'VirusTotal' 'API' $state.StopReason }
    if ($state.Requests -ge $MaxRequests -and @($results | Where-Object { $_.status -eq 'NOT_CHECKED' }).Count) { Add-Issue 'VirusTotal' 'API' 'Request budget reached; uncached remaining requests skipped.' }
  }
} catch {
  # Do not export exception text: it can contain local paths or signed URLs.
  Add-Issue 'Research' 'input' 'Input inspection failed or stopped. See the console context and inventory.'
  Write-Warning 'Inspect the supplied path, URL, file format and expected hash. Partial evidence will be saved.'
} finally {
  $key = $null
  try {
    $meta = [ordered]@{ schema_version=1; started_utc=$started.ToString('o'); finished_utc=[DateTimeOffset]::UtcNow.ToString('o'); repository=$Repository; expected_sha256=$ExpectedSha256; mode=$Mode; vt_skipped=[bool]$SkipVirusTotal; vt_requests=$state.Requests; cache_hits=$state.CacheHits; stop_reason=$state.StopReason; max_requests=$MaxRequests; issues=@($issues.ToArray()); attestations=@($attestations.ToArray()); inventory=@($inventory.ToArray()); targets=@(foreach($digest in ($targets.Keys | Sort-Object)){ @{sha256=$digest; names=@($targets[$digest].ToArray())} }); vt_results=@($results.ToArray()) }
    Save-Json $meta (Join-Path $report 'report.json')
    Compress-Archive -Path (Join-Path $report '*') -DestinationPath $output -CompressionLevel Optimal
    Write-Host "`nReport: $output" -ForegroundColor Cyan
    Write-Host "Files: $($inventory.Count) | Hashes: $($targets.Count) | VT requests: $($state.Requests) | Cache hits: $($state.CacheHits) | Issues: $($issues.Count)"
  } finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
