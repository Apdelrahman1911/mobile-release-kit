<#
.SYNOPSIS
  Authenticode-signs Windows release executables, DLLs, MSI, and MSIX artifacts
  using SignTool.exe + RFC 3161 timestamping (#32), or cleanly reports unsigned
  mode when no signing certificate secret is provisioned (#22).
#>
param(
  [Parameter(Mandatory=$true)][string[]]$Targets,
  [string]$TimestampUrl = 'http://timestamp.digicert.com',
  [string]$ReportPath = ''
)
$ErrorActionPreference = 'Stop'

$pfxBase64 = $env:WINDOWS_SIGNING_CERT_PFX_BASE64
$pfxPass   = $env:WINDOWS_SIGNING_CERT_PASSWORD

if ([string]::IsNullOrWhiteSpace($pfxBase64) -or [string]::IsNullOrWhiteSpace($pfxPass)) {
  $report = [ordered]@{
    signed = $false
    signatureVerified = $false
    reason = 'No Authenticode signing certificate provisioned (owner-gated #22)'
    targets = $Targets
  }
  if ($ReportPath) { $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ReportPath -Encoding utf8 }
  Write-Output 'Windows Authenticode signing skipped (no certificate secret configured; unsigned build).'
  exit 0
}

$signtool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
  Sort-Object FullName -Descending | Select-Object -First 1
if (!$signtool) { throw 'signtool.exe not found in Windows SDK' }

$tempPfx = Join-Path ([System.IO.Path]::GetTempPath()) ("mrk-sign-" + [Guid]::NewGuid().ToString('N') + ".pfx")
try {
  [System.IO.File]::WriteAllBytes($tempPfx, [Convert]::FromBase64String($pfxBase64))
  foreach ($target in $Targets) {
    if (!(Test-Path -LiteralPath $target -PathType Leaf)) { throw "Signing target missing: $target" }
    & $signtool.FullName sign /fd SHA256 /f $tempPfx /p $pfxPass /tr $TimestampUrl /td SHA256 $target
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed ($LASTEXITCODE) for $target" }
    & $signtool.FullName verify /pa /all $target
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed ($LASTEXITCODE) for $target" }
  }
  $report = [ordered]@{
    signed = $true
    signatureVerified = $true
    timestampUrl = $TimestampUrl
    targets = $Targets
  }
  if ($ReportPath) { $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ReportPath -Encoding utf8 }
  Write-Output "Authenticode-signed and verified $($Targets.Count) Windows artifacts."
} finally {
  if (Test-Path -LiteralPath $tempPfx) { Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue }
}
