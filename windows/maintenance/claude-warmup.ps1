#!/usr/bin/env pwsh
#requires -Version 7.4
<#
.SYNOPSIS
  Sends one minimal Claude Code request or manages its Windows scheduled task.
.EXAMPLE
  ./claude-warmup.ps1 -Mode Run
.EXAMPLE
  ./claude-warmup.ps1 -Mode Register -At 06:00
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [ValidateSet('Status', 'Run', 'Register', 'Remove')]
  [string]$Mode = 'Status',
  [ValidatePattern('^([01][0-9]|2[0-3]):[0-5][0-9]$')]
  [string]$At,
  [switch]$Daily,
  [switch]$Replace,
  [string]$ClaudePath
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows is required.' }
if ($Mode -ne 'Register' -and ($At -or $Daily -or $Replace)) {
  throw '-At, -Daily and -Replace apply only to Register.'
}
if ($Mode -eq 'Register' -and !$At) { throw 'Specify -At HH:mm.' }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$taskName = 'Claude-Warmup-' + $identity.User.Value
$task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' `
  -ErrorAction SilentlyContinue

function Get-ClaudeExecutable {
  if ($ClaudePath) {
    $path = (Resolve-Path -LiteralPath $ClaudePath).Path
  } else {
    $path = (Get-Command claude.exe -CommandType Application `
      -ErrorAction Stop).Source
  }
  if ([IO.Path]::GetExtension($path) -ne '.exe' -or
      !(Test-Path -LiteralPath $path -PathType Leaf)) {
    throw 'A native Claude Code executable is required.'
  }
  return $path
}

switch ($Mode) {
  'Status' {
    if (!$task) { Write-Output 'No warmup task registered.'; return }
    $info = Get-ScheduledTaskInfo -InputObject $task
    [pscustomobject]@{
      TaskName = $task.TaskName
      State = $task.State
      LastRunTime = $info.LastRunTime
      LastTaskResult = $info.LastTaskResult
      NextRunTime = $info.NextRunTime
    }
  }
  'Remove' {
    if (!$task) { Write-Output 'No warmup task registered.'; return }
    if ($PSCmdlet.ShouldProcess($taskName, 'Remove scheduled task')) {
      Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
  }
  'Register' {
    if ($task -and !$Replace) {
      throw 'Task exists. Use -Replace to change its schedule.'
    }
    $claude = Get-ClaudeExecutable
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" ' +
      '-Mode Run -ClaudePath "{1}"'
    $arguments = $arguments -f $PSCommandPath, $claude
    $action = New-ScheduledTaskAction -Execute $pwsh -Argument $arguments
    $time = [datetime]::Today.Add([timespan]::ParseExact($At, 'hh\:mm',
      [Globalization.CultureInfo]::InvariantCulture))
    if ($Daily) {
      $trigger = New-ScheduledTaskTrigger -Daily -At $time
    } else {
      $trigger = New-ScheduledTaskTrigger -Weekly -At $time `
        -DaysOfWeek Monday, Tuesday, Wednesday, Thursday, Friday
    }
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name `
      -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew `
      -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    if ($PSCmdlet.ShouldProcess($taskName, "Register task at $At")) {
      Register-ScheduledTask -TaskName $taskName -TaskPath '\' `
        -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description 'One minimal Claude Code request.' `
        -Force:$Replace | Out-Null
      Write-Output "Registered at $At local time. No request was sent."
    }
  }
  'Run' {
    if (!$PSCmdlet.ShouldProcess('Claude Code', 'Send one Haiku request')) {
      return
    }
    # Refuse known alternate authentication and provider settings.
    $blocked = @(
      'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_BASE_URL',
      'CLAUDE_CODE_OAUTH_TOKEN', 'CLAUDE_CODE_USE_BEDROCK',
      'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY',
      'CLAUDE_CODE_USE_GATEWAY', 'CLAUDE_CONFIG_DIR'
    )
    foreach ($name in $blocked) {
      if ([Environment]::GetEnvironmentVariable($name)) {
        throw "Unset $name before using the subscription warmup."
      }
    }
    $claude = Get-ClaudeExecutable
    $work = Join-Path $env:LOCALAPPDATA 'ClaudeWarmup'
    $null = New-Item -ItemType Directory -Path $work -Force
    Push-Location -LiteralPath $work
    try {
      $PSNativeCommandUseErrorActionPreference = $false
      $auth = & $claude auth status 2>$null
      if ($LASTEXITCODE -ne 0) { throw 'Claude Code is not signed in.' }
      $status = ($auth -join "`n") | ConvertFrom-Json
      if (!$status.loggedIn -or $status.authMethod -ne 'claude.ai') {
        throw 'A normal Claude account login is required.'
      }
      # Restricted mode excludes ordinary user/project settings and plugins.
      # Managed policy can still apply. Never bypass permissions.
      & $claude --restricted --print --model haiku `
        --no-session-persistence --tools '' --strict-mcp-config `
        --disallowedTools 'mcp__*' --no-chrome `
        --permission-prompts none --max-turns 1 `
        'Reply with OK only.' *> $null
      if ($LASTEXITCODE -ne 0) {
        throw "Claude Code failed with exit code $LASTEXITCODE."
      }
      Write-Output 'Request succeeded. Check the reset time with /usage.'
    } finally {
      Pop-Location
    }
  }
}
