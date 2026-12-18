#Requires -Version 7.0
<#
.SYNOPSIS
  Disables the Meshtastic buzzer on COM11.
.DESCRIPTION
  Requires the Meshtastic CLI in PATH. Close other serial clients first.
  The node reboots after saving. Readback is retried for about 30 seconds,
  plus the time spent connecting. Reboots again after successful readback.
  No other preferences are changed.
.EXAMPLE
  .\disable-meshtastic-buzzer-com11.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$cli = Get-Command meshtastic -CommandType Application -ErrorAction Stop
$port = 'COM11'

Write-Host "Disabling the buzzer on $port..."
& $cli.Source --port $port --set device.buzzer_mode DISABLED
if ($LASTEXITCODE -ne 0) {
  throw "Meshtastic failed to save buzzer mode (exit $LASTEXITCODE)."
}

# Allow the node to reboot before reading the saved setting.
for ($attempt = 1; $attempt -le 10; $attempt++) {
  Start-Sleep -Seconds 3
  $result = & $cli.Source --port $port --get device.buzzer_mode
  $code = $LASTEXITCODE
  $result | ForEach-Object { Write-Host $_ }
  if ($code -eq 0 -and ($result -match (
    '^\s*device\.buzzer_mode:\s*(1|DISABLED)\s*$'
  ))) {
    Write-Host "Verified: buzzer disabled on $port."
    Write-Host "Rebooting $port..."
    & $cli.Source --port $port --reboot
    if ($LASTEXITCODE -ne 0) {
      throw "Meshtastic reboot failed (exit $LASTEXITCODE)."
    }
    return
  }
  Write-Host "Readback not confirmed yet ($attempt/10)."
}

throw ('Could not verify buzzer mode. The setting may have been saved. ' +
  'Check: meshtastic --port COM11 --get device.buzzer_mode')
