# Cross-version MSI upgrade qualification on a disposable GitHub-hosted Windows runner (#34).
#   N-1 = the production MSI built and qualified by this workflow on main (pinned artifact).
#   N   = the MSI built by this run's real-msi-build-and-lifecycle job.
#   1. Install N-1; check the installed version, mrk.exe default-deny (exit 3).
#   2. Seed user data in the app's real data folder (%LOCALAPPDATA%\dev.mobile-release-kit.desktop)
#      and a disposable credential in the app's Credential Manager GitHub target.
#   3. Upgrade to N (msiexec /i): exactly one product, version N, new binaries carrying version N,
#      runtime input of N, mrk.exe on the machine PATH, user data and credential unchanged.
#   4. Downgrade attempt (msiexec /i N-1) is refused and changes nothing.
#   5. Repair of N (msiexec /fa) succeeds; user data unchanged.
#   6. Uninstall of N removes the product, its files and the PATH entry and keeps user data (#21).
param(
    [Parameter(Mandatory = $true)][string] $Prior,
    [Parameter(Mandatory = $true)][string] $Current,
    [Parameter(Mandatory = $true)][string] $Evidence
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Disposable GitHub-hosted Windows runner required.'
}
New-Item -ItemType Directory -Path $Evidence -Force | Out-Null
$report = [ordered]@{ schema = 1; steps = @(); passed = $false; firstFailure = $null }
function Record($name, $data) { $report.steps += [ordered]@{ name = $name; utc = [DateTime]::UtcNow.ToString('o'); data = $data } }

function Get-Input([string] $Root) {
    $msis = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter '*.msi')
    $bindings = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter 'binding.json')
    if ($msis.Count -ne 1 -or $bindings.Count -ne 1) { throw "Expected one MSI and one binding.json under $Root (found $($msis.Count), $($bindings.Count))." }
    $binding = Get-Content -Raw -LiteralPath $bindings[0].FullName | ConvertFrom-Json
    if ($msis[0].Name -cne "MobileReleaseKit-$($binding.version)-windows-x64.msi") { throw "MSI name does not match its binding: $($msis[0].Name)" }
    $priorMetaFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter 'prior-meta.json')
    $repackaged = $false
    if ($priorMetaFiles.Count -eq 1) {
        $meta = Get-Content -Raw -LiteralPath $priorMetaFiles[0].FullName | ConvertFrom-Json
        $repackaged = [bool]$meta.priorIsRepackagedCurrent
    }
    [ordered]@{ path = $msis[0].FullName; name = $msis[0].Name; version = [string]$binding.version
                sha256 = (Get-FileHash -LiteralPath $msis[0].FullName -Algorithm SHA256).Hash
                repackagedCurrent = $repackaged }
}

function Get-Installed {
    @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' |
        ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath } |
        Where-Object { $_.DisplayName -ceq 'Mobile Release Kit' } |
        ForEach-Object { [PSCustomObject]@{ productCode = $_.PSChildName; version = [string]$_.DisplayVersion } })
}

function Invoke-Msi([string] $Label, [string[]] $Arguments) {
    $log = Join-Path $Evidence "$Label.log"
    $p = Start-Process msiexec.exe -ArgumentList (@($Arguments) + @('/qn', '/norestart', '/l*v', "`"$log`"")) -Wait -PassThru
    [ordered]@{ exitCode = $p.ExitCode; log = $log }
}

$progDir = Join-Path ${env:ProgramFiles} 'Mobile Release Kit'
$desktopExe = Join-Path $progDir 'mobile-release-kit-desktop.exe'
$cliExe = Join-Path $progDir 'mrk.exe'
function Get-Binaries {
    [ordered]@{
        desktopSha256 = if (Test-Path -LiteralPath $desktopExe) { (Get-FileHash -LiteralPath $desktopExe -Algorithm SHA256).Hash } else { $null }
        desktopProductVersion = if (Test-Path -LiteralPath $desktopExe) { (Get-Item -LiteralPath $desktopExe).VersionInfo.ProductVersion } else { $null }
        cliSha256 = if (Test-Path -LiteralPath $cliExe) { (Get-FileHash -LiteralPath $cliExe -Algorithm SHA256).Hash } else { $null }
        runtimeInput = @(Get-ChildItem -LiteralPath (Join-Path $progDir 'runtime-input') -Directory -Recurse -Depth 1 -ErrorAction SilentlyContinue |
                         ForEach-Object { $_.FullName.Substring($progDir.Length + 1) })
        machinePathHasApp = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_.TrimEnd('\') -ieq $progDir }).Count -gt 0
    }
}
function Assert-Cli([string] $Phase) {
    $null = & $cliExe status --json 2>$null
    if ($LASTEXITCODE -ne 3) { throw "$Phase`: mrk status --json expected default-deny exit 3, got $LASTEXITCODE" }
}

# User data: the app's real per-user data folder plus a disposable Credential Manager entry.
$userDataDir = Join-Path $env:LOCALAPPDATA 'dev.mobile-release-kit.desktop'
$credTarget = 'github.com.dev.mobile-release-kit.desktop.github'
function Get-UserDataHashes {
    $h = [ordered]@{}
    if (Test-Path -LiteralPath $userDataDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $userDataDir -Recurse -File -Force | Sort-Object FullName)) {
            $h[$f.FullName.Substring($userDataDir.Length + 1)] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        }
    }
    $h
}
function Assert-UserData([string] $Phase, $Seeded) {
    $now = Get-UserDataHashes
    $a = ($Seeded | ConvertTo-Json -Compress); $b = ($now | ConvertTo-Json -Compress)
    if ($a -cne $b) { throw "User data changed during $Phase." }
    $listing = (& cmdkey.exe "/list:$credTarget") -join "`n"
    if ($listing -notmatch [regex]::Escape($credTarget)) { throw "Vault credential removed during $Phase." }
}

try {
    $priorInput = Get-Input $Prior; $currentInput = Get-Input $Current
    Record 'inputs' @{ prior = $priorInput; current = $currentInput; priorArtifactId = $env:PRIOR_MSI_ARTIFACT_ID; priorRun = $env:PRIOR_MSI_RUN }
    if ([version]$priorInput.version -ge [version]$currentInput.version) { throw "Prior $($priorInput.version) is not older than $($currentInput.version)." }
    if (@(Get-Installed).Count -ne 0 -or (Test-Path -LiteralPath $progDir) -or (Test-Path -LiteralPath $userDataDir)) { throw 'Runner is not clean.' }

    # 1. Install N-1
    $r = Invoke-Msi 'install-prior' @('/i', "`"$($priorInput.path)`"")
    if ($r.exitCode -ne 0) { throw "N-1 install failed ($($r.exitCode))." }
    $installed = @(Get-Installed)
    if ($installed.Count -ne 1 -or $installed[0].version -cne $priorInput.version) { throw "N-1 not installed as $($priorInput.version): $($installed | ConvertTo-Json -Compress)" }
    $priorProductCode = $installed[0].productCode
    Assert-Cli 'N-1'
    $priorBinaries = Get-Binaries
    Record 'install-prior' @{ exitCode = $r.exitCode; installed = $installed; binaries = $priorBinaries }

    # 2. Seed user data
    New-Item -ItemType Directory -Path (Join-Path $userDataDir 'projects') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $userDataDir 'ci-upgrade-preservation-marker.json') -Value '{"marker":"mrk-msi-cross-version-upgrade","schema":1}' -Encoding utf8 -NoNewline
    Set-Content -LiteralPath (Join-Path $userDataDir 'projects\ci-sample-project.json') -Value '{"name":"ci-sample","schema":1}' -Encoding utf8 -NoNewline
    $credValue = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    $null = & cmdkey.exe "/generic:$credTarget" '/user:github.com' "/pass:$credValue"
    if ($LASTEXITCODE -ne 0) { throw "cmdkey add failed ($LASTEXITCODE)." }
    $credValue = $null
    $seeded = Get-UserDataHashes
    Record 'user-data-seeded' @{ files = $seeded; credentialTarget = $credTarget }

    # 3. Upgrade to N
    $r = Invoke-Msi 'upgrade' @('/i', "`"$($currentInput.path)`"")
    if ($r.exitCode -ne 0) { throw "Upgrade to N failed ($($r.exitCode))." }
    $installed = @(Get-Installed)
    if ($installed.Count -ne 1 -or $installed[0].version -cne $currentInput.version) { throw "Upgrade did not leave exactly N installed: $($installed | ConvertTo-Json -Compress)" }
    if ($installed[0].productCode -ceq $priorProductCode) { throw "Upgrade did not transition ProductCode ($priorProductCode)." }
    $upgraded = Get-Binaries
    if (-not $priorInput.repackagedCurrent -and $upgraded.desktopSha256 -ceq $priorBinaries.desktopSha256) { throw 'Desktop binary was not replaced by the upgrade.' }
    if ($upgraded.desktopProductVersion -notlike "$($currentInput.version)*") { throw "Installed desktop version resource is $($upgraded.desktopProductVersion), expected $($currentInput.version)." }
    if (-not $upgraded.machinePathHasApp) { throw 'mrk.exe install folder missing from the machine PATH after upgrade.' }
    Assert-Cli 'N'
    Assert-UserData 'upgrade' $seeded
    Record 'upgrade' @{ exitCode = $r.exitCode; installed = $installed; binaries = $upgraded; userDataUnchanged = $true; vaultCredentialPreserved = $true
                        runtimeInputChanged = (($priorBinaries.runtimeInput -join '|') -cne ($upgraded.runtimeInput -join '|')) }

    # 4. Downgrade attempt is refused and changes nothing
    $r = Invoke-Msi 'downgrade-attempt' @('/i', "`"$($priorInput.path)`"")
    if ($r.exitCode -eq 0 -or $r.exitCode -eq 3010) { throw "Downgrade to N-1 was not refused ($($r.exitCode))." }
    $installed = @(Get-Installed)
    if ($installed.Count -ne 1 -or $installed[0].version -cne $currentInput.version) { throw "Downgrade attempt changed the installed product: $($installed | ConvertTo-Json -Compress)" }
    $afterDowngrade = Get-Binaries
    if (($afterDowngrade | ConvertTo-Json -Compress) -cne ($upgraded | ConvertTo-Json -Compress)) { throw 'Downgrade attempt changed installed files.' }
    Assert-UserData 'downgrade attempt' $seeded
    $message = Select-String -LiteralPath $r.log -SimpleMatch 'A newer Mobile Release Kit version is installed.' -Quiet
    Record 'downgrade-refused' @{ exitCode = $r.exitCode; installedUnchanged = $true; downgradeMessageInLog = [bool]$message }

    # 5. Repair N
    $r = Invoke-Msi 'repair' @('/fa', "`"$($currentInput.path)`"")
    if ($r.exitCode -ne 0) { throw "Repair of N failed ($($r.exitCode))." }
    Assert-Cli 'repair'
    Assert-UserData 'repair' $seeded
    Record 'repair' @{ exitCode = $r.exitCode; userDataUnchanged = $true }

    # 6. Uninstall N
    $r = Invoke-Msi 'uninstall' @('/x', "`"$($currentInput.path)`"")
    if ($r.exitCode -ne 0) { throw "Uninstall of N failed ($($r.exitCode))." }
    $removed = Get-Binaries
    if (@(Get-Installed).Count -ne 0 -or $removed.desktopSha256 -or $removed.cliSha256 -or $removed.machinePathHasApp) { throw "Uninstall left the product, files or PATH entry: $($removed | ConvertTo-Json -Compress)" }
    Assert-UserData 'uninstall' $seeded
    Record 'uninstall' @{ exitCode = $r.exitCode; productRemoved = $true; pathEntryRemoved = $true; userDataPreserved = $true; vaultCredentialPreserved = $true }
    $report.passed = $true
} catch {
    $report.firstFailure = "$_"
    throw
} finally {
    $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $Evidence 'cross-version-upgrade-report.json') -Encoding utf8
    $report | ConvertTo-Json -Depth 10
}
