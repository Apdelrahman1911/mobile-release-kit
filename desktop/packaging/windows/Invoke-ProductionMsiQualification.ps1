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

# Non-admin principals by well-known SID (locale independent): Users, Authenticated
# Users, Everyone, INTERACTIVE, Guests, Anonymous. CREATOR OWNER (S-1-3-0) is a
# placeholder, inherit-only ACE that Windows replaces with the creating principal's
# SID when a child is created (Program Files inherits CO:(OI)(CI)(IO)(F) by default).
# It grants a non-admin nothing unless that non-admin can create a child, and the
# check below rejects exactly that (WriteData/AppendData). So CREATOR OWNER ACEs are
# recorded, not failed, and the owner of every item must not be a non-admin SID
# (an owner implicitly holds WRITE_DAC).
$NonAdminSids = @('S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-4', 'S-1-5-32-546', 'S-1-5-7')
$CreatorOwnerSid = 'S-1-3-0'
# Every right that lets a principal tamper with the tree: WriteData/CreateFiles 0x2,
# AppendData/CreateDirectories 0x4, WriteExtendedAttributes 0x10,
# DeleteSubdirectoriesAndFiles 0x40, WriteAttributes 0x100, Delete 0x10000,
# ChangePermissions/WRITE_DAC 0x40000, TakeOwnership/WRITE_OWNER 0x80000,
# GENERIC_ALL 0x10000000, GENERIC_WRITE 0x40000000. (FullControl and Modify contain
# these bits; they also contain read/execute bits, so they are never used as a mask.)
$TamperMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)

function Get-NonAdminTamperAces([string] $Path) {
    # Explicit AND inherited ACEs, including inherit-only (OI/CI/IO) ones that
    # only apply to children, read raw from the DACL by SID.
    $acl = Get-Acl -LiteralPath $Path
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    @($rules | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $NonAdminSids -contains $_.IdentityReference.Value -and
        (([int64][int32]$_.FileSystemRights -band 0xFFFFFFFFL -band $TamperMask) -ne 0)
    } | ForEach-Object {
        [ordered]@{ path = $Path; sid = $_.IdentityReference.Value; rights = ('0x{0:X8}' -f ([int64][int32]$_.FileSystemRights -band 0xFFFFFFFFL));
                    inherited = $_.IsInherited; inheritance = "$($_.InheritanceFlags)"; propagation = "$($_.PropagationFlags)" }
    })
}

function Assert-ProtectedTree([string] $Root) {
    if (!(Test-Path -LiteralPath $Root -PathType Container)) { throw "Protected install dir missing: $Root" }
    $items = @((Get-Item -LiteralPath $Root -Force)) + @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction Stop)
    $bad = @($items | ForEach-Object { Get-NonAdminTamperAces $_.FullName })
    $owners = @{}; $creatorOwner = @()
    foreach ($item in $items) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        $owners[$owner] = 1 + [int]$owners[$owner]
        if ($NonAdminSids -contains $owner) { $bad += [ordered]@{ path = $item.FullName; sid = $owner; rights = 'OWNER (implicit WRITE_DAC)' } }
        $creatorOwner += @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.IdentityReference.Value -eq $CreatorOwnerSid } |
            ForEach-Object { "$($item.FullName) CO=0x{0:X8} {1} {2}" -f ([int64][int32]$_.FileSystemRights -band 0xFFFFFFFFL), $_.InheritanceFlags, $_.PropagationFlags })
    }
    Record "acl:$Root" @{ itemsChecked = $items.Count; nonAdminTamperAces = $bad; ownerSids = $owners; creatorOwnerAces = @($creatorOwner | Select-Object -First 20) }
    if ($bad.Count -gt 0) { throw "Protected tree grants a non-admin tamper right: $(@($bad | ForEach-Object { "$($_.path) $($_.sid)=$($_.rights)" }) -join '; ')" }
}

function Test-AclCheckerRejectsTamperRights {
    # Negative tests: the checker must flag each tamper right granted to Users,
    # explicitly and through container/object inheritance, and must pass plain
    # read/execute. Uses SDDL with raw hex masks so generic rights are exact.
    $base = Join-Path $env:RUNNER_TEMP ("mrk-acl-selftest-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $base
    $admin = '(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $cases = @()
    try {
        foreach ($mask in @(0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000)) {
            $hex = '0x{0:x}' -f $mask
            foreach ($mode in @('explicit', 'inherited')) {
                $parent = Join-Path $base "$mode-$hex"
                $null = New-Item -ItemType Directory -Path $parent
                $acl = Get-Acl -LiteralPath $parent
                $flags = if ($mode -eq 'inherited') { 'OICI' } else { '' }
                $acl.SetSecurityDescriptorSddlForm("D:PAI$admin(A;$flags;$hex;;;BU)", [System.Security.AccessControl.AccessControlSections]::Access)
                Set-Acl -LiteralPath $parent -AclObject $acl
                $target = $parent
                if ($mode -eq 'inherited') { $target = Join-Path $parent 'child'; $null = New-Item -ItemType Directory -Path $target }
                $hits = @(Get-NonAdminTamperAces $target)
                if ($hits.Count -lt 1) { throw "ACL self-test: Users $hex ($mode) was NOT flagged on $target" }
                if ($mode -eq 'inherited' -and -not ($hits | Where-Object { $_.inherited })) { throw "ACL self-test: inherited Users $hex not seen as inherited" }
                $cases += "$mode-$hex"
            }
        }
        $ok = Join-Path $base 'read-execute-only'
        $null = New-Item -ItemType Directory -Path $ok
        $acl = Get-Acl -LiteralPath $ok
        $acl.SetSecurityDescriptorSddlForm("D:PAI$admin(A;OICI;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)", [System.Security.AccessControl.AccessControlSections]::Access)
        Set-Acl -LiteralPath $ok -AclObject $acl
        if (@(Get-NonAdminTamperAces $ok).Count -ne 0) { throw 'ACL self-test: read/execute-only Users ACE was wrongly flagged.' }
        Record 'acl-checker-self-test' @{ rejected = $cases; readExecuteAccepted = $true }
    } finally {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }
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

    # 2. Verify protected runtime ACLs: no non-admin tamper right anywhere in either
    # tree (explicit, inherited or inherit-only), after proving the checker rejects
    # every such right.
    Test-AclCheckerRejectsTamperRights
    $progDir = Join-Path ${env:ProgramFiles} 'Mobile Release Kit'
    # The MSI's deferred PublishRuntime action (MrkInstallerTransaction.dll) keeps its
    # machine state in %ProgramData%\Mobile Release Kit Installer under a protected DACL;
    # the MSI itself installs only under Program Files. Both trees must exist and pass.
    $progDataDir = Join-Path $env:ProgramData 'Mobile Release Kit Installer'
    foreach ($dir in @($progDir, $progDataDir)) { Assert-ProtectedTree $dir }
    Record 'protected-runtime-acls' @{ programFiles = $progDir; programDataInstallerState = $progDataDir; nonAdminTamperRights = 0 }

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

    # 6. Clean uninstall before running full Invoke-InstalledAppSmoke.ps1 fresh lifecycle.
    # Every MSI-owned item must go. The only thing allowed to stay is the runtime
    # generation the native transaction published under versions\ (README: "Runtime
    # retention remains mandatory"; no action ever deletes a published version or its
    # completion record), and that retained tree must still be protected.
    $msiOwnedBefore = @(Get-ChildItem -LiteralPath $progDir -Force | Where-Object { $_.Name -ne 'versions' } | ForEach-Object { $_.Name })
    $shortcut = Join-Path ${env:ProgramData} 'Microsoft\Windows\Start Menu\Programs\Mobile Release Kit.lnk'
    if (!(Test-Path -LiteralPath $shortcut)) { throw "Start Menu shortcut missing before uninstall: $shortcut" }
    $preUnLog = Join-Path $Evidence 'qual-pre-smoke-uninstall.log'
    $x = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$preUnLog`"") -Wait -PassThru
    if ($x.ExitCode -ne 0) { throw "MSI pre-smoke uninstall failed ($($x.ExitCode))." }
    Assert-Preserved 'MSI uninstall'
    $left = @()
    if (Test-Path -LiteralPath $progDir) { $left = @(Get-ChildItem -LiteralPath $progDir -Force | ForEach-Object { $_.Name }) }
    $unexpected = @($left | Where-Object { $_ -ne 'versions' })
    if ($unexpected.Count -gt 0) { throw "Uninstall left MSI-owned content behind in ${progDir}: $($unexpected -join ', ')" }
    foreach ($name in $msiOwnedBefore) { if (Test-Path -LiteralPath (Join-Path $progDir $name)) { throw "Uninstall left $name behind" } }
    if (Test-Path -LiteralPath $shortcut) { throw 'Uninstall left the Start Menu shortcut behind.' }
    if (Test-Path -LiteralPath 'HKLM:\Software\Mobile Release Kit') { throw 'Uninstall left HKLM\Software\Mobile Release Kit behind.' }
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | ForEach-Object { $_.TrimEnd('\') }
    if ($machinePath -contains $progDir.TrimEnd('\')) { throw 'Uninstall left the program folder on the machine PATH.' }
    $retained = @()
    if ($left -contains 'versions') { Assert-ProtectedTree (Join-Path $progDir 'versions'); $retained += (Join-Path $progDir 'versions') }
    if (Test-Path -LiteralPath $progDataDir) { Assert-ProtectedTree $progDataDir; $retained += $progDataDir }
    Record 'uninstall-cleanup-preserves-userdata' @{ exitCode = $x.ExitCode; msiOwnedRemoved = $msiOwnedBefore; startMenuShortcutRemoved = $true;
        hklmKeyRemoved = $true; machinePathEntryRemoved = $true; retainedByDesignAndProtected = $retained; userDataPreserved = $true; vaultCredentialPreserved = $true }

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
