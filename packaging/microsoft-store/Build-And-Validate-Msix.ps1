# Builds and validates the real Mobile Release Kit Microsoft Store MSIX package
# using compiled MobileReleaseKit.exe and mrk.exe binaries, official Store
# identity, and third-party notices. Submission remains disabled.
#
# When -SideloadTest is passed on a disposable GitHub-hosted Windows runner,
# signs a disposable copy with an ephemeral self-signed test certificate matching
# the Store Publisher subject solely to exercise Add-AppxPackage, CLI execution,
# elevated refusal inside MSIX, reinstall/update, and Remove-AppxPackage.
param(
    [Parameter(Mandatory = $true)][string] $DesktopExe,
    [Parameter(Mandatory = $true)][string] $CliExe,
    [Parameter(Mandatory = $true)][string] $OutputDir,
    [switch] $SideloadTest
)
$ErrorActionPreference = 'Stop'

function Invoke-Checked([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $Program) failed ($LASTEXITCODE)." }
}

$repository = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$windowsKits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
$sdkBinDir = Get-ChildItem $windowsKits -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64' } |
    Where-Object { Test-Path -LiteralPath (Join-Path $_ 'MakeAppx.exe') -PathType Leaf } |
    Select-Object -First 1
if (!$sdkBinDir) { throw 'Windows SDK MakeAppx.exe is unavailable.' }
$makeAppx = Join-Path $sdkBinDir 'MakeAppx.exe'
$signTool = Join-Path $sdkBinDir 'SignTool.exe'

$DesktopExe = (Resolve-Path $DesktopExe).Path
$CliExe = (Resolve-Path $CliExe).Path
$notices = Join-Path $repository 'desktop/packaging/windows/notices/THIRD-PARTY-NOTICES.txt'
if (!(Test-Path -LiteralPath $notices -PathType Leaf)) { throw 'Windows THIRD-PARTY-NOTICES.txt missing.' }

$version = (python -I -B (Join-Path $repository 'desktop/tools/desktop_version.py') check).Trim()
if ($LASTEXITCODE -ne 0 -or !$version) { throw 'Failed to resolve desktop version.' }

New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path

$root = Join-Path ([System.IO.Path]::GetTempPath()) "mrk-real-msix-$([guid]::NewGuid())"
$cert = $null
$storeAdded = $false
$installedFullName = $null
$report = [ordered]@{
    schema = 1
    version = $version
    submissionEnabled = $false
    packageIdentity = 'Abdelrahmanfahmyawad.MobileReleaseKit'
    msixFilename = "MobileReleaseKit-$version-windows-x64.msix"
    msixSha256 = $null
    payloadFiles = @()
    sideload = [ordered]@{ executed = [bool]$SideloadTest; steps = @() }
}

try {
    $inputDir = Join-Path $root 'input'
    $assets = Join-Path $inputDir 'Assets'
    New-Item -Path $assets -ItemType Directory -Force | Out-Null

    $manifest = Join-Path $PSScriptRoot 'AppxManifest.xml'
    $listing = Join-Path $PSScriptRoot 'listing-draft.json'
    $verifyPy = Join-Path $PSScriptRoot 'verify.py'
    Invoke-Checked python @('-I', '-B', $verifyPy, 'manifest', $manifest)
    Invoke-Checked python @('-I', '-B', $verifyPy, 'listing', $listing)

    Copy-Item -LiteralPath $manifest -Destination (Join-Path $inputDir 'AppxManifest.xml')
    Copy-Item -LiteralPath $DesktopExe -Destination (Join-Path $inputDir 'MobileReleaseKit.exe')
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $inputDir 'mrk.exe')
    Copy-Item -LiteralPath $notices -Destination (Join-Path $inputDir 'THIRD-PARTY-NOTICES.txt')

    Add-Type -AssemblyName System.Drawing
    $image = [System.Drawing.Image]::FromFile((Join-Path $repository 'desktop/src-tauri/icons/icon.png'))
    try {
        foreach ($logo in @{ StoreLogo = 50; Square150x150Logo = 150; Square44x44Logo = 44 }.GetEnumerator()) {
            $bitmap = [System.Drawing.Bitmap]::new($image, $logo.Value, $logo.Value)
            try {
                $bitmap.Save((Join-Path $assets "$($logo.Key).png"), [System.Drawing.Imaging.ImageFormat]::Png)
            } finally {
                $bitmap.Dispose()
            }
        }
    } finally {
        $image.Dispose()
    }

    $packageOut = Join-Path $OutputDir $report.msixFilename
    if (Test-Path -LiteralPath $packageOut) { Remove-Item -LiteralPath $packageOut -Force }
    Invoke-Checked $makeAppx @('pack', '/d', $inputDir, '/p', $packageOut)

    # Unpack and verify exact SHA-256 of every real binary & asset
    $unpackDir = Join-Path $root 'unpacked'
    Invoke-Checked $makeAppx @('unpack', '/p', $packageOut, '/d', $unpackDir)
    Invoke-Checked python @('-I', '-B', $verifyPy, 'manifest', (Join-Path $unpackDir 'AppxManifest.xml'))
    foreach ($file in Get-ChildItem -LiteralPath $inputDir -Recurse -File) {
        $rel = [System.IO.Path]::GetRelativePath($inputDir, $file.FullName)
        if ($rel -eq 'AppxManifest.xml') { continue }
        $orig = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        $unp = (Get-FileHash -LiteralPath (Join-Path $unpackDir $rel) -Algorithm SHA256).Hash
        if ($orig -cne $unp) { throw "MSIX payload hash mismatch for $rel" }
        $report.payloadFiles += [ordered]@{ path = $rel; bytes = $file.Length; sha256 = $orig }
    }

    $report.msixSha256 = (Get-FileHash -LiteralPath $packageOut -Algorithm SHA256).Hash
    "$($report.msixSha256.ToLowerInvariant())  $($report.msixFilename)" | Set-Content (Join-Path $OutputDir 'SHA256SUMS') -Encoding ascii

    if ($SideloadTest) {
        if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
            throw 'Sideload test signing is only permitted on disposable GitHub-hosted runners.'
        }
        if (!(Test-Path -LiteralPath $signTool -PathType Leaf)) { throw 'Windows SDK SignTool.exe unavailable.' }

        $identity = Get-Content (Join-Path $PSScriptRoot 'identity.json') -Raw | ConvertFrom-Json
        $sideloadMsix = Join-Path $root 'disposable-sideload-test.msix'
        Copy-Item -LiteralPath $packageOut -Destination $sideloadMsix

        $cert = New-SelfSignedCertificate -Type Custom -Subject $identity.publisher `
            -KeyUsage DigitalSignature -FriendlyName 'MRK Disposable CI MSIX Test Only' `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
        $cerPath = Join-Path $root 'disposable-test.cer'
        Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
        Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople' | Out-Null
        Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        $storeAdded = $true

        Invoke-Checked $signTool @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint, $sideloadMsix)

        # 1. Real Add-AppxPackage install
        Add-AppxPackage -Path $sideloadMsix
        $pkg = Get-AppxPackage -Name $identity.package_name | Select-Object -First 1
        if (!$pkg) { throw 'MSIX package not registered after Add-AppxPackage.' }
        $installedFullName = $pkg.PackageFullName
        $report.sideload.steps += [ordered]@{ step = 'install'; packageFullName = $installedFullName; installLocation = $pkg.InstallLocation; status = 'PASS' }

        # 2. Verify installed CLI binary and fail-closed default-deny behavior
        $installedCli = Join-Path $pkg.InstallLocation 'mrk.exe'
        if (!(Test-Path -LiteralPath $installedCli -PathType Leaf)) { throw 'Installed MSIX mrk.exe missing.' }
        $cliVer = & $installedCli --version
        if ($LASTEXITCODE -ne 0 -or $cliVer -notmatch 'mrk') { throw "MSIX mrk --version failed ($LASTEXITCODE): $cliVer" }
        $cliCaps = & $installedCli capabilities --json | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $cliCaps.protocolVersion -ne 1) { throw 'MSIX mrk capabilities --json failed.' }
        $null = & $installedCli status --json 2>$null
        if ($LASTEXITCODE -ne 3) { throw "MSIX mrk status --json expected fail-closed exit 3, got $LASTEXITCODE" }
        $report.sideload.steps += [ordered]@{ step = 'installed-cli'; version = $cliVer; protocolVersion = $cliCaps.protocolVersion; defaultDenyExit = 3; status = 'PASS' }

        # 2b. The registered uap5 AppExecutionAlias must resolve and run the packaged CLI.
        $aliasPath = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\mrk.exe'
        $aliasReady = $false
        for ($i = 0; $i -lt 30 -and -not $aliasReady; $i++) {
            if (Test-Path -LiteralPath $aliasPath) { $aliasReady = $true } else { Start-Sleep -Milliseconds 500 }
        }
        if (!$aliasReady) { throw "MSIX AppExecutionAlias mrk.exe not registered at $aliasPath" }
        $aliasVer = & $aliasPath --version
        if ($LASTEXITCODE -ne 0 -or $aliasVer -cne $cliVer) { throw "MSIX alias mrk --version failed ($LASTEXITCODE): $aliasVer" }
        $null = & $aliasPath status --json 2>$null
        if ($LASTEXITCODE -ne 3) { throw "MSIX alias mrk status --json expected fail-closed exit 3, got $LASTEXITCODE" }
        $report.sideload.steps += [ordered]@{ step = 'app-execution-alias'; alias = 'mrk.exe'; version = $aliasVer; defaultDenyExit = 3; status = 'PASS' }

        # 3. Desktop shell inside MSIX. The Windows shell only starts from the
        # MSI's protected runtime profile (published by the elevated MSI custom
        # actions, which MSIX cannot run). Inside MSIX it must refuse before any
        # WebView with the exact pre-WebView diagnostic and exit 1. That is a
        # recorded KNOWN GAP (no working GUI in the MSIX yet), not a pass; any
        # other outcome (start, crash, hang, different refusal) fails the job.
        $installedApp = Join-Path $pkg.InstallLocation 'MobileReleaseKit.exe'
        if (!(Test-Path -LiteralPath $installedApp -PathType Leaf)) { throw 'Installed MSIX MobileReleaseKit.exe missing.' }
        $psi = [System.Diagnostics.ProcessStartInfo]::new($installedApp)
        $psi.UseShellExecute = $false
        $psi.RedirectStandardError = $true
        $psi.Environment['MRK_NONINTERACTIVE'] = '1'
        $proc = [System.Diagnostics.Process]::Start($psi)
        if (!$proc.WaitForExit(30000)) { $proc.Kill(); throw 'MSIX desktop shell did not exit within 30 s (expected pre-WebView refusal).' }
        $stderr = $proc.StandardError.ReadToEnd().Trim()
        $knownRefusal = 'The Windows shell requires its packaged normal profile and explicit pre-WebView admission.'
        if ($proc.ExitCode -ne 1 -or $stderr -cne $knownRefusal) {
            throw "MSIX desktop shell behaved unexpectedly (exit=$($proc.ExitCode)): $stderr"
        }
        $report.sideload.steps += [ordered]@{ step = 'desktop-shell-launch'; exitCode = $proc.ExitCode; diagnostic = $stderr; status = 'KNOWN-GAP'; note = 'Desktop GUI does not run inside MSIX: the Windows shell requires the MSI protected runtime profile. Needs an MSIX-compatible runtime design before Store submission.' }
        $report.knownGaps = @('desktop-shell-not-runnable-inside-msix')

        # 4. Reinstall / update in-place
        Add-AppxPackage -Path $sideloadMsix -ForceApplicationShutdown
        $pkg2 = Get-AppxPackage -Name $identity.package_name | Select-Object -First 1
        if (!$pkg2) { throw 'MSIX package missing after reinstall/update.' }
        $report.sideload.steps += [ordered]@{ step = 'reinstall-update'; packageFullName = $pkg2.PackageFullName; status = 'PASS' }

        # 5. Clean removal
        Remove-AppxPackage -Package $pkg2.PackageFullName
        $installedFullName = $null
        if (Get-AppxPackage -Name $identity.package_name) { throw 'MSIX package still registered after Remove-AppxPackage.' }
        $report.sideload.steps += [ordered]@{ step = 'remove'; status = 'PASS' }
    }

    $report | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $OutputDir 'msix-qualification-report.json') -Encoding utf8
    Write-Output "Real MSIX packaged and verified: $packageOut (SHA256=$($report.msixSha256))"
} finally {
    if ($installedFullName) {
        try { Remove-AppxPackage -Package $installedFullName -ErrorAction SilentlyContinue } catch {}
    }
    if ($cert) {
        if ($storeAdded) {
            foreach ($loc in @('Cert:\LocalMachine\TrustedPeople', 'Cert:\LocalMachine\Root')) {
                Get-ChildItem $loc -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force -ErrorAction SilentlyContinue
            }
        }
        Get-ChildItem 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
}
