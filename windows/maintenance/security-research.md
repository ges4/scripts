# Security research

Collect static file evidence and existing VirusTotal reports without executing
samples or uploading them to VirusTotal.

## Requirements

- PowerShell 7.4 or newer.
- A VirusTotal API key for online report lookups.
- GitHub CLI (`gh`) for optional build attestation verification.

Use an existing `VIRUSTOTAL_API_KEY` environment variable or enter the key at
the hidden prompt. The key is not included in the exported report.

## Examples

From the repository root:

```powershell
.\windows\maintenance\security-research.ps1 -Path .\sample.zip
```

Verify an expected SHA-256 digest and GitHub build provenance:

```powershell
.\windows\maintenance\security-research.ps1 `
  -Path .\sample.zip `
  -ExpectedSha256 <SHA256> `
  -Repository owner/repo `
  -Mode Deep
```

Look up known hashes without downloading samples:

```powershell
.\windows\maintenance\security-research.ps1 -Hash <SHA256> -Mode Basic
```

## Options

| Option | Purpose |
| --- | --- |
| `-Path` | One or more local files or directories |
| `-Url` | HTTPS download URL |
| `-Hash` | One or more SHA-256 hashes |
| `-Repository` | GitHub owner/repository for attestation verification |
| `-ExpectedSha256` | Expected digest for a single file or URL |
| `-Mode` | Basic, Standard (default), or Deep |
| `-MaxRequests` | Maximum API requests per run (default: 60) |
| `-DelaySeconds` | Request spacing (default: 16 seconds) |
| `-MaxFiles` | File inventory limit (default: 1000) |
| `-MaxUnpackedMiB` | ZIP expansion limit (default: 1024 MiB) |
| `-OutputDirectory` | Report destination (default: current directory) |
| `-AllFiles` | Include non-executable files in VirusTotal lookups |
| `-NoExpand` | Do not inspect ZIP contents |
| `-SkipVirusTotal` | Collect local evidence only |
| `-Refresh` | Ignore the 24-hour report cache |

The output is a single `security-research-*.zip` containing inventory,
attestation results and available VirusTotal JSON reports. It does not contain
the downloaded or extracted samples. Inspect the report before sharing it:
file names and third-party report data may contain sensitive information.

The collector does not submit files for scanning, execute samples, or change
antivirus settings. Only ZIP archives are expanded, without recursively
expanding nested archives. Related-object reports are limited to the first
page. Some endpoints require additional VirusTotal permissions. An unavailable
report or valid build attestation does not establish that a file is safe.

Use VirusTotal only within the terms and quotas of your account. The request
budget is per run, not a shared daily quota. Avoid concurrent collectors using
the same API key.

Use `Get-Help .\windows\maintenance\security-research.ps1` for script help.
