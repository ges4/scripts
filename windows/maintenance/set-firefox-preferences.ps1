#!/usr/bin/env pwsh
#requires -Version 7.4
<#
.SYNOPSIS
  Updates Firefox-based browser preferences through user.js.
.EXAMPLE
  ./set-firefox-preferences.ps1 -WhatIf
.EXAMPLE
  ./set-firefox-preferences.ps1 -ProfilePath 'D:\Browser\Profile'
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [string[]]$ProfilePath,
  [string[]]$SearchRoot,
  [System.Collections.IDictionary]$Preferences = [ordered]@{
    'dom.webserial.enabled' = $true
  }
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows is required.' }

$roots = [Collections.Generic.HashSet[string]]::new(
  [StringComparer]::OrdinalIgnoreCase
)
$profiles = [Collections.Generic.HashSet[string]]::new(
  [StringComparer]::OrdinalIgnoreCase
)

function Add-Root([string]$Path) {
  if ($Path -and (Test-Path -LiteralPath $Path -PathType Container)) {
    [void]$roots.Add((Get-Item -LiteralPath $Path).FullName)
  }
}

function Add-Profile([string]$Path) {
  if (!$Path -or !(Test-Path -LiteralPath $Path -PathType Container)) {
    return
  }
  $item = Get-Item -LiteralPath $Path -Force
  # Resolve aliases in the path, including Scoop persist junctions.
  $parts = [Collections.Generic.Stack[string]]::new()
  while ($item) {
    if ($item.LinkType) {
      $target = $item.ResolveLinkTarget($true)
      if ($target) { $item = $target }
    }
    if (!$item.Parent) {
      $resolved = $item.FullName
      while ($parts.Count) {
        $resolved = Join-Path $resolved ($parts.Pop())
      }
      break
    }
    $parts.Push($item.Name)
    $item = $item.Parent
  }
  if (Test-Path -LiteralPath (Join-Path $resolved 'prefs.js') -PathType Leaf) {
    [void]$profiles.Add($resolved)
  }
}

function Read-ProfileIndex([string]$Path) {
  $section = ''
  $entries = @{}
  foreach ($line in (Get-Content -LiteralPath $Path)) {
    if ($line -match '^\[(.+)\]\s*$') {
      $section = $Matches[1]
      $entries[$section] = @{}
    } elseif ($section -and $line -match '^([^=]+)=(.*)$') {
      $entries[$section][$Matches[1].Trim()] = $Matches[2].Trim()
    }
  }
  foreach ($name in $entries.Keys) {
    if ($name -notmatch '^Profile\d+$') { continue }
    $entry = $entries[$name]
    if (!$entry.Path) { continue }
    $pathValue = $entry.Path
    if ($entry.IsRelative -eq '1') {
      $pathValue = Join-Path (Split-Path -Parent $Path) $pathValue
    }
    Add-Profile $pathValue
  }
}

# Discover profile markers, not just known browser names.
function Search-Profiles([string]$Root) {
  $pending = [Collections.Generic.Queue[string]]::new()
  $pending.Enqueue($Root)
  while ($pending.Count) {
    $directory = $pending.Dequeue()
    Add-Profile $directory
    if (Test-Path -LiteralPath (Join-Path $directory 'prefs.js')) {
      continue
    }
    $index = Join-Path $directory 'profiles.ini'
    if (Test-Path -LiteralPath $index -PathType Leaf) {
      try { Read-ProfileIndex $index }
      catch { Write-Warning "Cannot read $index : $_" }
    }
    $params = @{
      LiteralPath = $directory
      Directory = $true
      Force = $true
      ErrorAction = 'SilentlyContinue'
    }
    foreach ($child in (Get-ChildItem @params)) {
      if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        continue
      }
      $pending.Enqueue($child.FullName)
    }
  }
}

if ($ProfilePath) {
  foreach ($path in $ProfilePath) { Add-Profile $path }
} else {
  $browserNames = @(
    'Mozilla', 'Firefox', 'Waterfox', 'LibreWolf', 'Floorp',
    'Zen', 'Zen Browser', 'Pale Moon', 'Moonchild Productions',
    'Basilisk', 'Mullvad Browser', 'Tor Browser', 'SeaMonkey',
    'K-Meleon', 'IceCat', 'Mercury', 'Pulse Browser',
    'Firedragon', 'Ghostery', 'GNU', 'BrowserWorks'
  )
  foreach ($base in @($env:APPDATA, $env:LOCALAPPDATA,
      $env:ProgramFiles, $env:ProgramW6432,
      [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'), $HOME)) {
    if (!$base) { continue }
    foreach ($name in $browserNames) {
      Add-Root (Join-Path $base $name)
      Add-Root (Join-Path $base ($name + 'Portable'))
    }
  }
  # Unknown forks can advertise their own profiles.ini.
  foreach ($base in @($env:APPDATA, $env:LOCALAPPDATA)) {
    if (!$base) { continue }
    $params = @{
      LiteralPath = $base
      Directory = $true
      ErrorAction = 'SilentlyContinue'
    }
    foreach ($child in (Get-ChildItem @params)) {
      if (Test-Path -LiteralPath (Join-Path $child.FullName 'profiles.ini')) {
        Add-Root $child.FullName
      }
      $params.LiteralPath = $child.FullName
      foreach ($sub in (Get-ChildItem @params)) {
        if (Test-Path -LiteralPath (Join-Path $sub.FullName 'profiles.ini')) {
          Add-Root $sub.FullName
        }
      }
    }
  }

  # Discover default, custom and global Scoop roots.
  $scoopRoots = @($env:SCOOP, $env:SCOOP_GLOBAL,
    (Join-Path $HOME 'scoop'), (Join-Path $env:ProgramData 'scoop'))
  $configDir = if ($env:XDG_CONFIG_HOME) {
    Join-Path $env:XDG_CONFIG_HOME 'scoop'
  } else { Join-Path $HOME '.config\scoop' }
  $config = Join-Path $configDir 'config.json'
  if (Test-Path -LiteralPath $config) {
    try {
      $settings = Get-Content -LiteralPath $config -Raw |
        ConvertFrom-Json
      $scoopRoots += @($settings.root_path, $settings.global_path)
    } catch { Write-Warning "Cannot read Scoop config: $_" }
  }
  foreach ($root in ($scoopRoots | Where-Object { $_ } |
      Select-Object -Unique)) {
    $persist = Join-Path $root 'persist'
    if (Test-Path -LiteralPath $persist) {
      $params = @{
        LiteralPath = $persist
        Directory = $true
        ErrorAction = 'SilentlyContinue'
      }
      foreach ($app in (Get-ChildItem @params)) {
        Add-Root $app.FullName
      }
    }
    $apps = Join-Path $root 'apps'
    if (Test-Path -LiteralPath $apps) {
      $params = @{
        LiteralPath = $apps
        Directory = $true
        ErrorAction = 'SilentlyContinue'
      }
      foreach ($app in (Get-ChildItem @params)) {
        $current = Join-Path $app.FullName 'current'
        if (!(Test-Path -LiteralPath $current)) { continue }
        $scan = @{
          LiteralPath = $current
          Filter = 'application.ini'
          File = $true
          Recurse = $true
          Depth = 2
          ErrorAction = 'SilentlyContinue'
        }
        foreach ($marker in (Get-ChildItem @scan)) {
          if (Test-Path (Join-Path $marker.DirectoryName 'xul.dll')) {
            Add-Root $current
            break
          }
        }
      }
    }
  }

  # Registered and running Gecko installations.
  $registered = @(
    'HKCU:\Software\Clients\StartMenuInternet',
    'HKLM:\Software\Clients\StartMenuInternet',
    'HKLM:\Software\WOW6432Node\Clients\StartMenuInternet'
  )
  $executables = @(
    Get-Process -ErrorAction SilentlyContinue |
      ForEach-Object { try { $_.Path } catch {} }
  )
  foreach ($key in $registered) {
    $params = @{
      LiteralPath = $key
      ErrorAction = 'SilentlyContinue'
    }
    foreach ($client in (Get-ChildItem @params)) {
      $command = Join-Path $client.PSPath 'shell\open\command'
      $params.LiteralPath = $command
      $entry = Get-Item @params
      if (!$entry) { continue }
      $value = $entry.GetValue('')
      if ($value -match '^\s*"([^"]+\.exe)"') {
        $executables += $Matches[1]
      } elseif ($value -match '^\s*(.+?\.exe)(?:\s|$)') {
        $executables += $Matches[1]
      }
    }
  }
  foreach ($exe in ($executables | Where-Object { $_ } |
      Select-Object -Unique)) {
    $folder = Split-Path -Parent $exe
    if (Test-Path -LiteralPath (Join-Path $folder 'xul.dll')) {
      Add-Root $folder
      if ($folder -match '\\App\\[^\\]+$') {
        Add-Root (Split-Path -Parent (Split-Path -Parent $folder))
      }
    }
  }
  foreach ($root in $SearchRoot) { Add-Root $root }
  foreach ($root in $roots) {
    Write-Verbose "Searching $root"
    Search-Profiles $root
  }
}

$choices = @($profiles | Sort-Object)
if (!$choices.Count) {
  throw 'No initialized profiles found. Specify -ProfilePath or -SearchRoot.'
}
Write-Host 'Discovered browser profiles:'
for ($i = 0; $i -lt $choices.Count; $i++) {
  Write-Host ('  [{0}] {1}' -f ($i + 1), $choices[$i])
}
if ($choices.Count -eq 1) {
  $selected = $choices
} else {
  do {
    $answer = Read-Host 'Select numbers separated by commas, A=all, Q=quit'
    if ($answer -eq 'Q') { return }
    if ($answer -eq 'A') { $selected = $choices; break }
    $numbers = @($answer -split ',' | ForEach-Object { $_.Trim() })
    $invalid = @($numbers | Where-Object {
      $_ -notmatch '^\d{1,9}$' -or
      [int]$_ -lt 1 -or [int]$_ -gt $choices.Count
    })
    if (!$invalid.Count) {
      $selected = @($numbers | Select-Object -Unique |
        ForEach-Object { $choices[[int]$_ - 1] })
    } else { Write-Warning 'Invalid selection.' }
  } until ($selected)
}

# Build a validated preference list before touching any profile.
$settingsList = foreach ($key in $Preferences.Keys) {
  if ($key -notmatch '^[A-Za-z0-9._-]+$') {
    throw "Unsupported preference name: $key"
  }
  $value = $Preferences[$key]
  if ($value -isnot [bool] -and $value -isnot [string] -and
      $value -isnot [int] -and $value -isnot [long]) {
    throw "Unsupported preference value for $key"
  }
  if (($value -is [int] -or $value -is [long]) -and
      ($value -lt [int]::MinValue -or $value -gt [int]::MaxValue)) {
    throw "Integer preference out of range: $key"
  }
  $json = ConvertTo-Json -InputObject $value -Compress
  [pscustomobject]@{
    Key = $key
    Line = ('user_pref("{0}", {1});' -f $key, $json)
  }
}

$changed = 0
foreach ($profile in $selected) {
  $file = Join-Path $profile 'user.js'
  $exists = Test-Path -LiteralPath $file
  $original = if ($exists) {
    [IO.File]::ReadAllText($file)
  } else { '' }
  $lf = [string][char]10
  $crlf = [string][char]13 + $lf
  $newline = if ($original.Contains($crlf)) { $crlf }
    elseif ($original.Contains($lf)) { $lf }
    else { [Environment]::NewLine }
  $updated = $original
  foreach ($setting in $settingsList) {
    $escaped = [regex]::Escape($setting.Key)
    $prefix = '(?m)^[ \t]*user_pref[ \t]*\([ \t]*"' +
      $escaped + '"[ \t]*,'
    $pattern = $prefix +
      '[ \t]*(?:"(?:\\.|[^"\\\r\n])*"|true|false|-?\d+)' +
      '[ \t]*\)[ \t]*;[ \t]*(?://[^\r\n]*)?(?:\r?\n|$)'
    if ([regex]::Matches($updated, $prefix).Count -ne
        [regex]::Matches($updated, $pattern).Count) {
      throw "Unsupported preference syntax in $file : $($setting.Key)"
    }
    $updated = [regex]::Replace($updated, $pattern, '')
    if ($updated.Length -and !$updated.EndsWith($lf)) {
      $updated += $newline
    }
    $updated += $setting.Line + $newline
  }
  if ($updated -ceq $original) {
    Write-Host "Already configured: $file"
    continue
  }
  if (!$PSCmdlet.ShouldProcess($file, 'Update browser preferences')) {
    continue
  }
  if ($exists) {
    $backup = "$file.$([guid]::NewGuid().ToString('N')).bak"
    Copy-Item -LiteralPath $file -Destination $backup
    Write-Host "Backup: $backup"
  }
  $temp = Join-Path $profile ('.user-' + [guid]::NewGuid() + '.tmp')
  try {
    [IO.File]::WriteAllText($temp, $updated, [Text.UTF8Encoding]::new(
      $false
    ))
    [IO.File]::Move($temp, $file, $true)
  } finally {
    if (Test-Path -LiteralPath $temp) {
      Remove-Item -LiteralPath $temp -Force
    }
  }
  $changed++
  Write-Host "Updated: $file"
}

if ($changed) {
  Write-Host 'Restart the selected browser to apply preferences.'
  $restart = Read-Host 'Close and reopen it manually now? [y/N]'
  if ($restart -eq 'y') {
    Write-Host 'Close all browser windows normally, then reopen it.'
    [void](Read-Host 'Press Enter after restarting')
  }
}
