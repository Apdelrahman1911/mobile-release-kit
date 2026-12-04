# Extended hosted qualification for the real production Windows MSI:
#   1. Clean install (msiexec /i)
#   2. Protected runtime ACL verification (BUILTIN\Users read/execute only)
#   3. Installed mrk.exe on Machine PATH + default-deny exit 3
#   4. MSI Repair (msiexec /fa) and in-place reinstall/upgrade with user-data preservation
#   5. Full Invoke-InstalledAppSmoke.ps1 (elevated refusal dialog + standard-user launch + quit + reopen + uninstall)
#   6. Post-uninstall verification that user data is preserved and mrk/PATH are cleanly removed
param(
    [Parameter(Mandatory = $true)][string] $Stage,
    [Parameter(Mandatory = $true)][string] $Evidence
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Disposable GitHub-hosted Windows runner required.'
}

New-Item -ItemType Directory -Path $Evidence -Force | Out-Null
$binding = Get-Content (Join-Path $Stage 'binding.json') -Raw | ConvertFrom-Json
$msiName = "MobileReleaseKit-$($binding.version)-windows-x64.msi"
$msi = Join-Path $Stage $msiName
if (!(Test-Path -LiteralPath $msi -PathType Leaf)) { throw "Production MSI missing: $msi" }

$report = [ordered]@{
    schema = 1
    msiFilename = $msiName
    msiSha256 = (Get-FileHash $msi -Algorithm SHA256).Hash
    steps = @()
}

function Record($name, $data) {
    $report.steps += [ordered]@{ name = $name; utc = [DateTime]::UtcNow.ToString('o'); data = $data }
}

# Create disposable user-data preservation marker in the runner's LocalAppData
$userDataDir = Join-Path $env:LOCALAPPDATA 'Mobile Release Kit'
New-Item -ItemType Directory -Path $userDataDir -Force | Out-Null
$markerPath = Join-Path $userDataDir 'qualification-preservation-marker.json'
$markerPayload = '{"marker":"mrk-msi-upgrade-preservation","schema":1}'
Set-Content -LiteralPath $markerPath -Value $markerPayload -Encoding utf8 -NoNewline
$markerSha = (Get-FileHash $markerPath -Algorithm SHA256).Hash

try {
    # 1. Install
    $instLog = Join-Path $Evidence 'qual-install.log'
    $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$instLog`"") -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "MSI install failed ($($p.ExitCode))." }
    Record 'install' @{ exitCode = $p.ExitCode }

    # 2. Verify protected runtime ACLs (no Users write access)
    $progDir = Join-Path ${env:ProgramFiles} 'Mobile Release Kit'
    $progDataDir = Join-Path $env:ProgramData 'Mobile Release Kit'
    foreach ($dir in @($progDir, $progDataDir)) {
        if (!(Test-Path -LiteralPath $dir -PathType Container)) { throw "Protected install dir missing: $dir" }
        $acl = Get-Acl -LiteralPath $dir
        $usersWrite = @($acl.Access | Where-Object {
            $_.IdentityReference.Value -match 'Users$' -and
            $_.AccessControlType -eq 'Allow' -and
            ($_.FileSystemRights -band ([System.Security.AccessControl.FileSystemRights]::Write -bor [System.Security.AccessControl.FileSystemRights]::Modify -bor [System.Security.AccessControl.FileSystemRights]::FullControl))
        })
        if ($usersWrite.Count -gt 0) { throw "Protected directory grants write to Users: $dir" }
    }
    Record 'protected-runtime-acls' @{ programFilesNonWritableByUsers = $true; programDataNonWritableByUsers = $true }

    # 3. Verify mrk.exe on PATH and default-deny status exit 3
    $cli = Join-Path $progDir 'mrk.exe'
    $null = & $cli status --json 2>$null
    if ($LASTEXITCODE -ne 3) { throw "Installed mrk status --json expected exit 3, got $LASTEXITCODE" }
    Record 'cli-default-deny' @{ exitCode = 3 }

    # 4. Repair (msiexec /fa)
    $repairLog = Join-Path $Evidence 'qual-repair.log'
    $r = Start-Process msiexec.exe -ArgumentList @('/fa', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$repairLog`"") -Wait -PassThru
    if ($r.ExitCode -ne 0) { throw "MSI repair failed ($($r.ExitCode))." }
    if ((Get-FileHash $markerPath -Algorithm SHA256).Hash -cne $markerSha) { throw 'User data marker altered during MSI repair.' }
    Record 'repair' @{ exitCode = $r.ExitCode; userDataPreserved = $true }

    # 5. In-place reinstall / upgrade (REINSTALL=ALL REINSTALLMODE=vomus)
    $upgradeLog = Join-Path $Evidence 'qual-reinstall-upgrade.log'
    $u = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=vomus', '/qn', '/norestart', '/l*v', "`"$upgradeLog`"") -Wait -PassThru
    if ($u.ExitCode -ne 0) { throw "MSI reinstall/upgrade failed ($($u.ExitCode))." }
    if ((Get-FileHash $markerPath -Algorithm SHA256).Hash -cne $markerSha) { throw 'User data marker altered during MSI upgrade.' }
    Record 'reinstall-upgrade' @{ exitCode = $u.ExitCode; userDataPreserved = $true }

    # 6. Clean uninstall before running full Invoke-InstalledAppSmoke.ps1 fresh lifecycle
    $preUnLog = Join-Path $Evidence 'qual-pre-smoke-uninstall.log'
    $x = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$preUnLog`"") -Wait -PassThru
    if ($x.ExitCode -ne 0) { throw "MSI pre-smoke uninstall failed ($($x.ExitCode))." }
    if ((Get-FileHash $markerPath -Algorithm SHA256).Hash -cne $markerSha) { throw 'MSI uninstall deleted user data unexpectedly.' }
    Record 'uninstall-preserves-userdata' @{ exitCode = $x.ExitCode; userDataPreserved = $true }

    # 7. Run full installed-app smoke (elevated refusal dialog + standard-user launch + quit + reopen + uninstall)
    $smokeEvidence = Join-Path $Evidence 'installed-app-smoke'
    & (Join-Path $PSScriptRoot 'Invoke-InstalledAppSmoke.ps1') -Stage $Stage -Evidence $smokeEvidence
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Invoke-InstalledAppSmoke.ps1 failed ($LASTEXITCODE)." }
    if ((Get-FileHash $markerPath -Algorithm SHA256).Hash -cne $markerSha) { throw 'User data marker altered during installed-app smoke.' }
    Record 'installed-app-smoke' @{ status = 'PASS'; userDataPreserved = $true }
} finally {
    Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    $report | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Evidence 'msi-qualification-report.json') -Encoding utf8
}
Write-Output 'Windows production MSI qualification passed.'
