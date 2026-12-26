<#
.SYNOPSIS
  Authenticode-signs Windows release executables, DLLs, MSI, and MSIX artifacts
  using SignTool.exe + HTTPS RFC 3161 timestamping (#32), or cleanly reports
  unsigned mode when no signing certificate secret is provisioned (#22).
#>
param(
  [Parameter(Mandatory=$true)][string[]]$Targets,
  [string]$TimestampUrl = 'https://timestamp.digicert.com',
  [string]$ReportPath = '',
  [string]$UpdateReceiptPath = '',
  [string]$PropertiesJsonPath = ''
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
  Sort-Object -Descending -Property @(
    @{ Expression = {
        $parsedVersion = $null
        if ([version]::TryParse($_.Directory.Parent.Name, [ref]$parsedVersion)) {
          $parsedVersion
        } else {
          [version]'0.0.0.0'
        }
      } },
    'FullName'
  ) | Select-Object -First 1
if (!$signtool) { throw 'signtool.exe not found in Windows SDK' }

$tempRoot = if ($env:RUNNER_TEMP -and (Test-Path -LiteralPath $env:RUNNER_TEMP -PathType Container)) {
  $env:RUNNER_TEMP
} else {
  [System.IO.Path]::GetTempPath()
}
$tempPfx = Join-Path $tempRoot ("mrk-sign-" + [Guid]::NewGuid().ToString('N') + ".pfx")
$importedThumbprint = $null
try {
  $pfxBytes = [Convert]::FromBase64String($pfxBase64)
  try {
    [System.IO.File]::WriteAllBytes($tempPfx, $pfxBytes)
  } finally {
    [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
  }
  $securePass = ConvertTo-SecureString -String $pfxPass -AsPlainText -Force
  # Import ephemerally into CurrentUser\My so signtool never receives /p <password> on argv.
  $cert = Import-PfxCertificate -FilePath $tempPfx -CertStoreLocation 'Cert:\CurrentUser\My' -Password $securePass
  if (!$cert -or [string]::IsNullOrWhiteSpace($cert.Thumbprint)) { throw 'Failed to import PFX into ephemeral store' }
  $importedThumbprint = $cert.Thumbprint

  $signedDigests = [ordered]@{}
  foreach ($target in $Targets) {
    if (!(Test-Path -LiteralPath $target -PathType Leaf)) { throw "Signing target missing: $target" }
    & $signtool.FullName sign /fd SHA256 /sha1 $importedThumbprint /tr $TimestampUrl /td SHA256 $target
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed ($LASTEXITCODE) for $target" }
    & $signtool.FullName verify /pa /all $target
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed ($LASTEXITCODE) for $target" }
    $sig = Get-AuthenticodeSignature -LiteralPath $target
    if ($sig.Status -ne 'Valid') { throw "Authenticode signature status invalid ($($sig.Status)) for $target" }
    $leaf = Split-Path -Leaf $target
    $signedDigests[$leaf] = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLower()
  }

  # Keep native-build-result.json and properties.json digests bound to the signed bytes (#32).
  if ($UpdateReceiptPath -and (Test-Path -LiteralPath $UpdateReceiptPath -PathType Leaf)) {
    $receipt = Get-Content -Raw -LiteralPath $UpdateReceiptPath | ConvertFrom-Json
    foreach ($key in $signedDigests.Keys) {
      if ($receipt.artifacts.PSObject.Properties.Name -contains $key) {
        $receipt.artifacts.$key = $signedDigests[$key]
      }
    }
    $receipt.signatureVerified = $true
    $receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $UpdateReceiptPath -Encoding utf8
  }
  if ($PropertiesJsonPath -and (Test-Path -LiteralPath $PropertiesJsonPath -PathType Leaf)) {
    $props = Get-Content -Raw -LiteralPath $PropertiesJsonPath | ConvertFrom-Json
    $msiEntry = $signedDigests.GetEnumerator() | Where-Object { $_.Key -like '*.msi' } | Select-Object -First 1
    if ($msiEntry -and ($props.PSObject.Properties.Name -contains 'msiSha256')) {
      $props.msiSha256 = $msiEntry.Value
      $props | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $PropertiesJsonPath -Encoding utf8
    }
  }

  $report = [ordered]@{
    signed = $true
    signatureVerified = $true
    timestampUrl = $TimestampUrl
    targets = $Targets
    digests = $signedDigests
  }
  if ($ReportPath) { $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ReportPath -Encoding utf8 }
  Write-Output "Authenticode-signed and verified $($Targets.Count) Windows artifacts."
} finally {
  if ($importedThumbprint) {
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$importedThumbprint" -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path -LiteralPath $tempPfx) {
    try {
      $len = (Get-Item -LiteralPath $tempPfx).Length
      if ($len -gt 0) {
        $zeros = New-Object byte[] $len
        [System.IO.File]::WriteAllBytes($tempPfx, $zeros)
      }
    } catch {}
    Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue
  }
}
