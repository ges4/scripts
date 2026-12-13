# Security research

Collect static file evidence and existing VirusTotal reports without executing
samples or uploading them to VirusTotal.

## Requirements

- PowerShell 7.4 or newer.
- GitHub CLI (`gh`), authenticated for the bucket backend or for attestations.
- A VirusTotal API key only for direct local online report lookups.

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

## Shared bucket cache

For public upstream files, use the cache and API key in
[ges4/bucket](https://github.com/ges4/bucket). This sends only SHA-256 hashes
to the public GitHub Actions workflow, not local paths or sample bytes.

```powershell
.\windows\maintenance\security-research.ps1 -Path .\sample.zip -UseBucketCache
```

The script dispatches vt-get, identifies its own run, watches it and downloads
its result artifact. It combines that result with local static evidence.
No local VirusTotal API key is required and there is no automatic fallback
to direct requests. Detections are retained even when the workflow fails.
The bucket currently supplies Basic compact scanner statistics only.
Standard and Deep remain available through direct local API requests.
Do not use the bucket option for private or confidential file hashes:
workflow inputs, logs and artifacts are public.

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
| `-UseBucketCache` | Public hashes only; shared bucket cache (Basic) |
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

Use VirusTotal only within the terms and quotas of your account. The local request budget is per run, not a shared daily quota. Avoid concurrent
local collectors using the same API key. The bucket backend uses the bucket's
shared quota reserve, cache and workflow concurrency group.

Use `Get-Help .\windows\maintenance\security-research.ps1` for script help.
