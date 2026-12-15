#!/usr/bin/env pwsh
#Requires -Version 7.0
<#
.SYNOPSIS
  Extracts non-sensitive diagnostics from a Meshtastic CLI debug log.
.DESCRIPTION
  Uses a strict allowlist and drops raw packets, keys and free-form text.
  The original file is never modified. Review the result before sharing.
.EXAMPLE
  .\sanitize-meshtastic-log.ps1 -Path .\meshtastic.log
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string] $Path,
  [string] $OutputPath,
  [switch] $Force
)

$ErrorActionPreference = 'Stop'
$Path = (Resolve-Path -LiteralPath $Path).ProviderPath
if (-not $OutputPath) {
  $name = [IO.Path]::GetFileNameWithoutExtension($Path)
  $OutputPath = Join-Path (Split-Path $Path) "$name.sanitized.txt"
}
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
  $OutputPath
)

if ($Path -eq $OutputPath) { throw 'Input and output must differ.' }
if ((Test-Path -LiteralPath $OutputPath) -and -not $Force) {
  throw 'Output exists. Use -Force or choose another output path.'
}
$boolPattern = '^\s*(serial_enabled|debug_log_api_enabled|' +
  'wifi_enabled|proxy_to_client_enabled):\s*(true|false)\s*$'
$versionPattern = '^\s*firmware_version:\s*"(\d+\.\d+\.\d+' +
  '(?:\.[0-9a-f]{7,40})?)"\s*$'
$events = [ordered]@{
  'Unexpected FromRadio payload' = 'Unexpected FromRadio payload'
  'Connecting to COM\d+' = 'Connecting to serial port'
  'Config complete ID' = 'Configuration received'
  'SerialException' = 'SerialException'
  'TimeoutError' = 'TimeoutError'
  'PermissionError' = 'PermissionError'
  'ConnectionError' = 'ConnectionError'
  'Traceback \(most recent' = 'Python traceback'
  'Connection lost' = 'Connection lost'
  'Disconnected' = 'Disconnected'
  'Reconnecting' = 'Reconnecting'
  'Guru Meditation' = 'Guru Meditation'
  'Brownout' = 'Brownout'
  'Watchdog' = 'Watchdog'
}

# Parse explicit telemetry callbacks, avoiding duplicate packet dumps.
$metricPattern = '^DEBUG file:__init__\.py _onTelemetryReceive line:\d+ ' +
  'updating (deviceMetrics|localStats) metrics for (\d{1,10}) to (\{.*\})$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"

$names = @(
  'batteryLevel', 'voltage', 'channelUtilization', 'airUtilTx',
  'uptimeSeconds', 'numPacketsTx', 'numPacketsRx', 'numOnlineNodes',
  'numTotalNodes', 'numRxDupe', 'numTxRelay', 'numTxRelayCanceled',
  'heapTotalBytes', 'heapFreeBytes', 'noiseFloor'
)
$pairPattern = "'(" + ($names -join '|') +
  ")':\s*(-?\d{1,15}(?:\.\d{1,10})?)(?=\s*[,}])"
$localId = $null
$nodes = @{}
$baseUptime = $null
$lastUptime = $null
$relative = '?'
$total = 0
$kept = 0
$inMyInfo = $false
$temp = Join-Path (Split-Path $OutputPath) ([IO.Path]::GetRandomFileName())
try {
  $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
  try {
    $writer = [IO.StreamWriter]::new($stream)
    try {
      $writer.WriteLine('# Time: last local uptime delta, not wall time.')
      foreach ($line in [IO.File]::ReadLines($Path)) {
        $total++
        if ($line -match '^DEBUG .* Received from radio: my_info \{) {
          $inMyInfo = $true
          continue
        }
        if ($inMyInfo) {
          if ($line -match '^\s*my_node_num:\s*(\d{1,10})\s*
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $localId = $Matches[1]
          }
          if ($line -match '^\s*reboot_count:\s*(\d{1,10})\s*
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
) {
            $writer.WriteLine("[LOCAL] reboot_count: $($Matches[1])")
            $kept++
          }
          if ($line -match '^\}' -or $line -match '^DEBUG ') {
            $inMyInfo = $false
          }
          continue
        }
        if ($line -cmatch $metricPattern) {
          $kind = $Matches[1]
          $id = $Matches[2]
          $pairs = [regex]::Matches($Matches[3], $pairPattern)
          if ($pairs.Count -eq 0) { continue }
          if ($localId -and $id -eq $localId) {
            $label = 'LOCAL'
            foreach ($pair in $pairs) {
              if ($pair.Groups[1].Value -eq 'uptimeSeconds') {
                $uptime = [long]$pair.Groups[2].Value
                if ($null -ne $lastUptime -and $uptime -lt $lastUptime) {
                  $writer.WriteLine('[LOCAL][EVENT] Uptime decreased')
                  $baseUptime = $uptime
                }
                if ($null -eq $baseUptime) { $baseUptime = $uptime }
                $lastUptime = $uptime
                $relative = [string]($uptime - $baseUptime)
              }
            }
          } else {
            if (-not $nodes.ContainsKey($id)) {
              $nodes[$id] = 'NODE-{0:D3}' -f ($nodes.Count + 1)
            }
            $label = $nodes[$id]
          }
          $values = foreach ($pair in $pairs) {
            '{0}={1}' -f $pair.Groups[1].Value, $pair.Groups[2].Value
          }
          $prefix = '[t~{0}s][{1}][{2}] ' -f $relative, $label, $kind
          $writer.WriteLine($prefix + ($values -join ' '))
          $kept++
        } elseif ($line -cmatch $boolPattern) {
          $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
          $kept++
        } elseif ($line -cmatch $versionPattern) {
          $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
          $kept++
        } else {
          foreach ($pattern in $events.Keys) {
            if ($line -match $pattern) {
              $writer.WriteLine(('[t~{0}s][EVENT] {1}' -f
                $relative, $events[$pattern]))
              $kept++
              break
            }
          }
        }
      }
    } finally {
      $writer.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  # Replace the directory entry rather than truncating an existing file.
  [IO.File]::Move($temp, $OutputPath, [bool]$Force)
} finally {
  if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
