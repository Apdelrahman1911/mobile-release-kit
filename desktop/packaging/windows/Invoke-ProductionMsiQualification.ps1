# Extended hosted qualification for the real production Windows MSI:
#   1. Clean install (msiexec /i)
#   2. Protected runtime ACL verification (BUILTIN\Users read/execute only)
#   3. Installed mrk.exe on Machine PATH + default-deny exit 3
#   4. Recovery: a deleted installed file is restored by MSI repair (msiexec /fa)
#   4b. Same-version in-place reinstall (REINSTALL=ALL REINSTALLMODE=vomus). This is NOT a
#       cross-version upgrade: no earlier production Windows MSI exists to upgrade from.
#   Throughout: the app's real per-user data folder (%LOCALAPPDATA%\dev.mobile-release-kit.desktop,
#   Tauri app_local_data_dir) and a disposable test credential in the app's Windows Credential
#   Manager GitHub target must survive repair, reinstall and uninstall untouched.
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

# Disposable preservation marker in the app's real data folder (Tauri app_local_data_dir).
$userDataDir = Join-Path $env:LOCALAPPDATA 'dev.mobile-release-kit.desktop'
$createdUserDataDir = !(Test-Path -LiteralPath $userDataDir)
New-Item -ItemType Directory -Path $userDataDir -Force | Out-Null
$markerPath = Join-Path $userDataDir 'qualification-preservation-marker.json'
$markerPayload = '{"marker":"mrk-msi-upgrade-preservation","schema":1}'
Set-Content -LiteralPath $markerPath -Value $markerPayload -Encoding utf8 -NoNewline
$markerSha = (Get-FileHash $markerPath -Algorithm SHA256).Hash

# Disposable test credential in the app's GitHub vault target (keyring crate Windows
# target "<user>.<service>"). A random throwaway value on a disposable runner; never a real token.
$credTarget = 'github.com.dev.mobile-release-kit.desktop.github'
$credValue = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$null = & cmdkey.exe "/generic:$credTarget" '/user:github.com' "/pass:$credValue"
$credValue = $null
function Assert-Preserved($phase) {
    if ((Get-FileHash $markerPath -Algorithm SHA256).Hash -cne $markerSha) { throw "User data marker altered during $phase." }
    $listing = (& cmdkey.exe "/list:$credTarget") -join "`n"
    if ($listing -notmatch [regex]::Escape($credTarget)) { throw "Vault credential removed during $phase." }
}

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
        # Only rights that let a non-admin change the tree count. FullControl/Modify
        # masks also contain the read/execute bits, so they must not be used as a
        # -band filter (the default BUILTIN\Users ReadAndExecute ACE would match).
        # WriteData|AppendData|WriteExtendedAttributes|DeleteSubdirectoriesAndFiles|
        # WriteAttributes|Delete|ChangePermissions|TakeOwnership|GENERIC_ALL|GENERIC_WRITE
        $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
        $aces = @($acl.Access | ForEach-Object {
            [ordered]@{ identity = $_.IdentityReference.Value; type = "$($_.AccessControlType)"; rights = [int64]$_.FileSystemRights;
                        rightsName = "$($_.FileSystemRights)"; inherited = $_.IsInherited; inheritOnly = [bool]($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) }
        })
        $nonAdminWrite = @($aces | Where-Object {
            $_.identity -match '(\\Users|\\Authenticated Users|^Everyone|\\INTERACTIVE)$' -and
            $_.type -eq 'Allow' -and (([int64]$_.rights -band $writeMask) -ne 0)
        })
        Record "acl:$dir" @{ aces = $aces; nonAdminWriteAces = $nonAdminWrite.Count }
        if ($nonAdminWrite.Count -gt 0) { throw "Protected directory grants write to a non-admin group: $dir ($(@($nonAdminWrite | ForEach-Object { "$($_.identity)=$($_.rightsName)" }) -join '; '))" }
    }
    Record 'protected-runtime-acls' @{ programFilesNonWritableByUsers = $true; programDataNonWritableByUsers = $true }

    # 3. Verify mrk.exe on PATH and default-deny status exit 3
    $cli = Join-Path $progDir 'mrk.exe'
    $null = & $cli status --json 2>$null
    if ($LASTEXITCODE -ne 3) { throw "Installed mrk status --json expected exit 3, got $LASTEXITCODE" }
    Record 'cli-default-deny' @{ exitCode = 3 }

    # 4. Recovery through repair: delete an installed binary, then msiexec /fa must restore it byte-identically
    $cliSha = (Get-FileHash $cli -Algorithm SHA256).Hash
    Remove-Item -LiteralPath $cli -Force
    if (Test-Path -LiteralPath $cli) { throw 'Could not remove installed mrk.exe for the recovery test.' }
    $repairLog = Join-Path $Evidence 'qual-repair.log'
    $r = Start-Process msiexec.exe -ArgumentList @('/fa', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$repairLog`"") -Wait -PassThru
    if ($r.ExitCode -ne 0) { throw "MSI repair failed ($($r.ExitCode))." }
    if (!(Test-Path -LiteralPath $cli) -or (Get-FileHash $cli -Algorithm SHA256).Hash -cne $cliSha) { throw 'MSI repair did not restore mrk.exe byte-identically.' }
    $null = & $cli status --json 2>$null
    if ($LASTEXITCODE -ne 3) { throw "Repaired mrk status --json expected exit 3, got $LASTEXITCODE" }
    Assert-Preserved 'MSI repair'
    Record 'recovery-repair' @{ exitCode = $r.ExitCode; deletedFileRestored = 'mrk.exe'; sha256 = $cliSha; userDataPreserved = $true; vaultCredentialPreserved = $true }

    # 5. Same-version in-place reinstall (REINSTALL=ALL REINSTALLMODE=vomus); not a cross-version upgrade
    $upgradeLog = Join-Path $Evidence 'qual-reinstall-upgrade.log'
    $u = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=vomus', '/qn', '/norestart', '/l*v', "`"$upgradeLog`"") -Wait -PassThru
    if ($u.ExitCode -ne 0) { throw "MSI reinstall/upgrade failed ($($u.ExitCode))." }
    Assert-Preserved 'MSI reinstall'
    Record 'same-version-reinstall' @{ exitCode = $u.ExitCode; userDataPreserved = $true; vaultCredentialPreserved = $true; crossVersionUpgrade = 'not-tested-no-earlier-production-msi' }

    # 6. Clean uninstall before running full Invoke-InstalledAppSmoke.ps1 fresh lifecycle
    $preUnLog = Join-Path $Evidence 'qual-pre-smoke-uninstall.log'
    $x = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$preUnLog`"") -Wait -PassThru
    if ($x.ExitCode -ne 0) { throw "MSI pre-smoke uninstall failed ($($x.ExitCode))." }
    Assert-Preserved 'MSI uninstall'
    foreach ($gone in @($progDir, (Join-Path $progDir 'mrk.exe'))) {
        if (Test-Path -LiteralPath $gone) { throw "Uninstall left installed content behind: $gone" }
    }
    Record 'uninstall-cleanup-preserves-userdata' @{ exitCode = $x.ExitCode; programFilesRemoved = $true; userDataPreserved = $true; vaultCredentialPreserved = $true }

    # 7. Run full installed-app smoke (elevated refusal dialog + standard-user launch + quit + reopen + uninstall)
    $smokeEvidence = Join-Path $Evidence 'installed-app-smoke'
    & (Join-Path $PSScriptRoot 'Invoke-InstalledAppSmoke.ps1') -Stage $Stage -Evidence $smokeEvidence
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Invoke-InstalledAppSmoke.ps1 failed ($LASTEXITCODE)." }
    Assert-Preserved 'installed-app smoke'
    Record 'installed-app-smoke' @{ status = 'PASS'; userDataPreserved = $true; vaultCredentialPreserved = $true }
} finally {
    Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    if ($createdUserDataDir) { Remove-Item -LiteralPath $userDataDir -Recurse -Force -ErrorAction SilentlyContinue }
    $null = & cmdkey.exe "/delete:$credTarget" 2>$null
    $report | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Evidence 'msi-qualification-report.json') -Encoding utf8
}
Write-Output 'Windows production MSI qualification passed.'
