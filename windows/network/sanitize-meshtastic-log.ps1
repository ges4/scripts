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
  [string] $OutputPath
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

# Create a new file only, including when the input has another alias.
$fields = @(
  'reboot_count', 'uptime_seconds', 'device_state_version',
  'min_app_version', 'nodedb_count', 'battery_level', 'voltage',
  'channel_utilization', 'air_util_tx', 'heap_total_bytes',
  'heap_free_bytes', 'num_packets_tx', 'num_packets_rx',
  'num_online_nodes', 'num_total_nodes', 'num_rx_dupe',
  'num_tx_relay', 'num_tx_relay_canceled', 'noise_floor'
)
$numericPattern = '^\s*(' + ($fields -join '|') +
  '):\s*(-?\d{1,15}(?:\.\d{1,10})?)\s*$'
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

$total = 0
$kept = 0
$stream = [IO.File]::Open($OutputPath, [IO.FileMode]::CreateNew)
try {
  $writer = [IO.StreamWriter]::new($stream)
  try {
    foreach ($line in [IO.File]::ReadLines($Path)) {
      $total++
      if ($line -cmatch $numericPattern -or
          $line -cmatch $boolPattern) {
        $writer.WriteLine(('{0}: {1}' -f $Matches[1], $Matches[2]))
        $kept++
      } elseif ($line -cmatch $versionPattern) {
        $writer.WriteLine(('firmware_version: {0}' -f $Matches[1]))
        $kept++
      } else {
        foreach ($pattern in $events.Keys) {
          if ($line -match $pattern) {
            $writer.WriteLine('[EVENT] ' + $events[$pattern])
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

Write-Host "Output:  $OutputPath"
Write-Host "Total:   $total lines"
Write-Host "Kept:    $kept lines"
Write-Host "Removed: $($total - $kept) lines"
