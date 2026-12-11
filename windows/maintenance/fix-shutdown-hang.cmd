@ECHO OFF
:: =============================================================================
:: fix-shutdown-hang.cmd
::
:: Fixes the "This app is preventing shutdown" hang: Windows waits for a
:: program that never closes, then gives up and drops you back to a desktop
:: without tray icons (Explorer is already gone, the shutdown is cancelled).
::
:: What it does (default mode):
::   1. Shows recent shutdowns and which apps slowed them down, from:
::        System log, event 1074 (who started the shutdown);
::        Diagnostics-Performance log, event 203 (app that delayed it).
::   2. Makes Windows kill hung apps on shutdown instead of waiting
::      (HKCU\Control Panel\Desktop: AutoEndTasks, WaitToKillAppTimeout,
::      HungAppTimeout). Takes effect after the next sign-in.
::
:: Usage:  fix-shutdown-hang.cmd [/fast-startup-off | /undo | /report]
::   (none)             report + apply the HKCU tweaks
::   /report            report only, change nothing
::   /fast-startup-off  also turn off Fast Startup (HiberbootEnabled=0);
::                      needs admin, hibernation itself stays available
::   /undo              restore Windows defaults (Fast Startup back on
::                      only when run as admin)
::
:: Warning: with AutoEndTasks=1 unsaved work in a hung app is lost.
:: Exit:   0 - done, 1 - bad argument, 2 - admin rights needed
:: =============================================================================
SETLOCAL EnableExtensions DisableDelayedExpansion

SET "DESKTOP_KEY=HKCU\Control Panel\Desktop"
SET "POWER_KEY=HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
:: Our values (ms): kill hung apps after 5 s, treat an app as hung after 3 s.
SET "KILL_TIMEOUT=5000"
SET "HUNG_TIMEOUT=3000"
:: Windows defaults, used by /undo.
SET "DEF_KILL_TIMEOUT=20000"
SET "DEF_HUNG_TIMEOUT=5000"
:: How many recent events to show.
SET "EVENT_COUNT=5"

SET "MODE=%~1"
IF NOT DEFINED MODE SET "MODE=/apply"
SET "MODE=%MODE:/=%"
:: Guard: the label must exist, or CALL would fail with a cryptic error.
FINDSTR /I /X /C:":Mode_%MODE%" "%~f0" >NUL || GOTO :BadArgument
CALL :Mode_%MODE%
SET "RC=%ERRORLEVEL%"
CALL :PauseIfDoubleClicked
EXIT /B %RC%


:BadArgument
  ECHO ERROR: unknown argument "%~1".
  ECHO Usage: %~nx0 [/fast-startup-off ^| /undo ^| /report]
  CALL :PauseIfDoubleClicked
  EXIT /B 1


:: -----------------------------------------------------------------------------
:: Modes (lookup table: the argument picks the label, unknown = :BadArgument)
:: -----------------------------------------------------------------------------
:Mode_apply
  CALL :Report
  CALL :ApplyTweaks
  EXIT /B 0

:Mode_report
  CALL :Report
  EXIT /B 0

:Mode_fast-startup-off
  CALL :RequireAdmin || EXIT /B 2
  CALL :Report
  CALL :ApplyTweaks
  REG ADD "%POWER_KEY%" /v HiberbootEnabled /t REG_DWORD /d 0 /f >NUL
  ECHO [OK] Fast Startup is off.
  EXIT /B 0

:Mode_undo
  REG ADD "%DESKTOP_KEY%" /v AutoEndTasks /t REG_SZ /d 0 /f >NUL
  REG ADD "%DESKTOP_KEY%" /v WaitToKillAppTimeout /t REG_SZ ^
    /d %DEF_KILL_TIMEOUT% /f >NUL
  REG ADD "%DESKTOP_KEY%" /v HungAppTimeout /t REG_SZ ^
    /d %DEF_HUNG_TIMEOUT% /f >NUL
  ECHO [OK] Shutdown timeouts restored to Windows defaults.
  CALL :IsAdmin || (
    ECHO [--] Not admin: Fast Startup left as is.
    EXIT /B 0
  )
  REG ADD "%POWER_KEY%" /v HiberbootEnabled /t REG_DWORD /d 1 /f >NUL
  ECHO [OK] Fast Startup is on again.
  EXIT /B 0


:: -----------------------------------------------------------------------------
:: ApplyTweaks
:: Lets Windows kill apps that block shutdown instead of waiting for them.
:: -----------------------------------------------------------------------------
:ApplyTweaks
  REG ADD "%DESKTOP_KEY%" /v AutoEndTasks /t REG_SZ /d 1 /f >NUL
  REG ADD "%DESKTOP_KEY%" /v WaitToKillAppTimeout /t REG_SZ ^
    /d %KILL_TIMEOUT% /f >NUL
  REG ADD "%DESKTOP_KEY%" /v HungAppTimeout /t REG_SZ ^
    /d %HUNG_TIMEOUT% /f >NUL
  ECHO.
  ECHO [OK] Hung apps will be killed on shutdown after %KILL_TIMEOUT% ms.
  ECHO      Sign out and back in for it to take effect.
  EXIT /B 0


:: -----------------------------------------------------------------------------
:: Report
:: Prints the last shutdown requests and the apps that slowed shutdown down.
:: Event 203 needs admin to read on some systems; a failure is not fatal.
:: -----------------------------------------------------------------------------
:Report
  ECHO === Last %EVENT_COUNT% shutdown/restart requests (System, 1074) ===
  WEVTUTIL qe System /q:"*[System[(EventID=1074)]]" /c:%EVENT_COUNT% ^
    /rd:true /f:text 2>NUL | FINDSTR /R /C:"Date:" /C:"Description:" ^
    /C:"process" /C:"Reason"
  ECHO.
  ECHO === Apps that delayed shutdown (Diagnostics-Performance, 203) ===
  WEVTUTIL qe "Microsoft-Windows-Diagnostics-Performance/Operational" ^
    /q:"*[System[(EventID=203)]]" /c:%EVENT_COUNT% /rd:true /f:text ^
    2>NUL | FINDSTR /R /C:"Date:" /C:"Name" /C:"Friendly" /C:"Total Time"
  IF ERRORLEVEL 1 ECHO (nothing found, or run as admin to read this log)
  EXIT /B 0


:: -----------------------------------------------------------------------------
:: IsAdmin / RequireAdmin
:: @returns 0 when the script runs elevated
:: -----------------------------------------------------------------------------
:IsAdmin
  NET SESSION >NUL 2>&1
  EXIT /B %ERRORLEVEL%

:RequireAdmin
  CALL :IsAdmin && EXIT /B 0
  ECHO ERROR: this mode needs admin rights. Run the script as administrator.
  EXIT /B 2


:: -----------------------------------------------------------------------------
:: PauseIfDoubleClicked
:: Keeps the window open when started from Explorer, so the output is visible.
:: -----------------------------------------------------------------------------
:PauseIfDoubleClicked
  ECHO %CMDCMDLINE% | FINDSTR /I /C:"/c" >NUL && PAUSE
  EXIT /B 0

