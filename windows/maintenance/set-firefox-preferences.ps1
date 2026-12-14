#!/usr/bin/env powershell
#requires -Version 2.0
<#
.SYNOPSIS
  Updates Firefox-based browser preferences through user.js.
.EXAMPLE
  ./set-firefox-preferences.ps1 -WhatIf
.EXAMPLE
  ./set-firefox-preferences.ps1 -ProfilePath 'D:\Browser\Profile'
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
  [string[]]$ProfilePath,
  [string[]]$SearchRoot,
  [System.Collections.IDictionary]$Preferences = @{
    'dom.webserial.enabled' = $true
  }
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
  throw 'Windows is required.'
}

$roots = @{}
$profiles = @{}

# Resolve junctions using Win32 on Vista and later, including Scoop aliases.
$nativePaths = $false
try {
  if (!('FirefoxPreferencePaths' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class FirefoxPreferencePaths {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode,
    SetLastError = true)]
  private static extern uint GetFinalPathNameByHandle(
    SafeFileHandle handle, StringBuilder path, uint size, uint flags);

  public static string Resolve(string file) {
    using (FileStream stream = File.Open(file, FileMode.Open,
        FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
      StringBuilder path = new StringBuilder(32768);
      uint size = GetFinalPathNameByHandle(stream.SafeFileHandle,
        path, (uint)path.Capacity, 0);
      if (size == 0 || size >= path.Capacity) return file;
      string result = path.ToString();
      if (result.StartsWith(@"\\?\UNC\"))
        return @"\\" + result.Substring(8);
      if (result.StartsWith(@"\\?\"))
        return result.Substring(4);
      return result;
    }
  }
}
'@
  }
  $nativePaths = $true
} catch {
  Write-Verbose "Native path resolution unavailable: $_"
}

function Add-Root([string]$Path) {
  if ($Path -and (Test-Path -LiteralPath $Path -PathType Container)) {
    $full = (Get-Item -LiteralPath $Path).FullName
    $roots[$full] = $true
  }
}

function Add-Profile([string]$Path) {
  if (!$Path -or !(Test-Path -LiteralPath $Path -PathType Container)) {
    return
  }
  $item = Get-Item -LiteralPath $Path -Force
  $prefs = Join-Path $item.FullName 'prefs.js'
  if (!(Test-Path -LiteralPath $prefs -PathType Leaf)) { return }
  $resolved = $item.FullName
  if ($nativePaths) {
    try {
      $resolved = [IO.Path]::GetDirectoryName(
        [FirefoxPreferencePaths]::Resolve($prefs)
      )
    } catch { Write-Verbose "Cannot resolve $prefs : $_" }
  }
  $profiles[$resolved] = $true
}

function Get-Directories([string]$Path) {
  Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.PSIsContainer }
}

# Decode JSON strings using only APIs available in .NET 2.0.
function ConvertFrom-JsonString([string]$Value) {
  $result = New-Object System.Text.StringBuilder
  $tokens = [regex]::Matches($Value,
    '\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])|[^\\]')
  foreach ($token in $tokens) {
    $part = $token.Value
    if ($part.Length -eq 1) {
      [void]$result.Append($part)
      continue
    }
    switch ($part.Substring(1, 1)) {
      'u' {
        $code = [Convert]::ToInt32($part.Substring(2), 16)
        [void]$result.Append([char]$code)
      }
      'b' { [void]$result.Append([char]8) }
      'f' { [void]$result.Append([char]12) }
      'n' { [void]$result.Append([char]10) }
      'r' { [void]$result.Append([char]13) }
      't' { [void]$result.Append([char]9) }
      default { [void]$result.Append($part.Substring(1)) }
    }
  }
  return $result.ToString()
}

# Read Scoop's flat root_path and global_path configuration values.
function Get-ScoopConfigRoots([string]$Path) {
  $json = [IO.File]::ReadAllText($Path)
  $quoted = '"(?:\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])|[^"\\\x00-\x1f])*"'
  $pattern = '(' + $quoted + ')(?:\s*:\s*(' + $quoted + '))?'
  foreach ($match in [regex]::Matches($json, $pattern)) {
    if (!$match.Groups[2].Success) { continue }
    $key = $match.Groups[1].Value.Trim('"')
    if ($key -ne 'root_path' -and $key -ne 'global_path') { continue }
    $value = $match.Groups[2].Value
    ConvertFrom-JsonString ($value.Substring(1, $value.Length - 2))
  }
}

function ConvertTo-PreferenceValue($Value) {
  if ($Value -is [bool]) {
    return $Value.ToString().ToLowerInvariant()
  }
  if ($Value -is [int] -or $Value -is [long]) {
    return $Value.ToString([Globalization.CultureInfo]::InvariantCulture)
  }
  $result = New-Object System.Text.StringBuilder
  [void]$result.Append('"')
  foreach ($character in $Value.ToCharArray()) {
    $code = [int]$character
    if ($code -eq 34) { [void]$result.Append('\"') }
    elseif ($code -eq 92) { [void]$result.Append('\\') }
    elseif ($code -lt 32 -or $code -eq 8232 -or $code -eq 8233) {
      [void]$result.Append(('\u{0:x4}' -f $code))
    } else { [void]$result.Append($character) }
  }
  [void]$result.Append('"')
  return $result.ToString()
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
  $pending = New-Object System.Collections.Queue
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
    foreach ($child in (Get-Directories $directory)) {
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
    foreach ($child in (Get-Directories $base)) {
      if (Test-Path -LiteralPath (Join-Path $child.FullName 'profiles.ini')) {
        Add-Root $child.FullName
      }
      foreach ($sub in (Get-Directories $child.FullName)) {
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
      $scoopRoots += @(Get-ScoopConfigRoots $config)
    } catch { Write-Warning "Cannot read Scoop config: $_" }
  }
  foreach ($root in ($scoopRoots | Where-Object { $_ } |
      Select-Object -Unique)) {
    $persist = Join-Path $root 'persist'
    if (Test-Path -LiteralPath $persist) {
      foreach ($app in (Get-Directories $persist)) {
        Add-Root $app.FullName
      }
    }
    $apps = Join-Path $root 'apps'
    if (Test-Path -LiteralPath $apps) {
      foreach ($app in (Get-Directories $apps)) {
        $current = Join-Path $app.FullName 'current'
        if (!(Test-Path -LiteralPath $current)) { continue }
        $folders = @($current)
        foreach ($child in (Get-Directories $current)) {
          if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            continue
          }
          $folders += $child.FullName
          foreach ($sub in (Get-Directories $child.FullName)) {
            if (!($sub.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
              $folders += $sub.FullName
            }
          }
        }
        foreach ($folder in $folders) {
          if ((Test-Path -LiteralPath (Join-Path $folder 'application.ini')) -and
              (Test-Path -LiteralPath (Join-Path $folder 'xul.dll'))) {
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
  foreach ($root in $roots.Keys) {
    Write-Verbose "Searching $root"
    Search-Profiles $root
  }
}

$choices = @($profiles.Keys | Sort-Object)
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
  $json = ConvertTo-PreferenceValue $value
  New-Object PSObject -Property @{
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
    $prefix = '(?m)^[ \t]*user_pref[ \t]*\([ \t]*"' + `
      $escaped + '"[ \t]*,'
    $pattern = $prefix + `
      '[ \t]*(?:"(?:\\.|[^"\\\r\n])*"|true|false|-?\d+)' + `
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
  $temp = Join-Path $profile ('.user-' + [guid]::NewGuid() + '.tmp')
  try {
    $encoding = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [IO.File]::WriteAllText($temp, $updated, $encoding)
    if ($exists) {
      $backup = "$file.$([guid]::NewGuid().ToString('N')).bak"
      [IO.File]::Replace($temp, $file, $backup)
      Write-Host "Backup: $backup"
    } else {
      [IO.File]::Move($temp, $file)
    }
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
