# Claude Code warmup

Send one minimal Haiku request before a planned working session. Inspired by
[vdsmon/claude-warmup](https://github.com/vdsmon/claude-warmup) (MIT), with
an independent PowerShell implementation using Windows Task Scheduler.

This does not increase quotas, reset a current window or bypass a limit.
The request uses your allowance. Check the actual reset time in `/usage`;
Anthropic may change quota behavior. Use only within your account terms.

## Requirements

- Windows, PowerShell 7.4+ and native Claude Code (`claude.exe`) 2.1.259+
  supporting the options in the
  [CLI reference](https://code.claude.com/docs/en/cli-reference).
- Sign in normally with `claude auth login` using your Claude subscription.

No new OAuth token or cloud secret is required. Known API-key and provider
variables are rejected, but managed configuration and usage credits may still
apply. Disable extra usage in your account if you do not want extra charges.

## Usage

From the repository root, first test one real request:

```powershell
.\windows\maintenance\claude-warmup.ps1 -Mode Run
```

Register a weekday task at 06:00 local time (example; choose your own time):

```powershell
.\windows\maintenance\claude-warmup.ps1 -Mode Register -At 06:00
```

Use `-Daily` for every day, `-Replace` to update an existing task, and
`-WhatIf` to preview registration. Registration does not send a request.
The task runs as your logged-in user, without elevation, and is limited to
two minutes. It does not wake the machine or catch up on missed runs.
Windows' default battery restrictions remain in effect. The task refers to
the script and executable by absolute path; register it again if they move.

Inspect or remove the task:

```powershell
.\windows\maintenance\claude-warmup.ps1 -Mode Status
.\windows\maintenance\claude-warmup.ps1 -Mode Remove
```

The task name includes the current user's SID. A nonzero Claude exit code,
including a rate-limit error, is a failure, not proof of a successful warmup.
The script does not retain model output or create a resumable session. Its
empty working directory is under `%LOCALAPPDATA%\ClaudeWarmup` and is not
removed with the task. Claude Code itself can retain diagnostic information.

The built-in [Claude scheduler](https://claude.ai/code/scheduled) is an
alternative that does not require the local computer to be awake.
