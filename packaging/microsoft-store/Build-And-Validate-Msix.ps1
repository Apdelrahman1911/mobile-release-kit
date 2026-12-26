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
    [Parameter(Mandatory = $true)][string] $RuntimeDir,
    [Parameter(Mandatory = $true)][string] $ManifestSha256,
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
$RuntimeDir = (Resolve-Path $RuntimeDir).Path
if ($ManifestSha256 -cnotmatch '^[0-9a-f]{64}$') { throw "ManifestSha256 must be 64 lowercase hex chars: $ManifestSha256" }
$runtimeManifestPath = Join-Path $RuntimeDir 'manifest.json'
if (!(Test-Path -LiteralPath $runtimeManifestPath -PathType Leaf)) { throw "Embedded runtime manifest.json missing under $RuntimeDir" }
$actualManifestSha = (Get-FileHash -LiteralPath $runtimeManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualManifestSha -cne $ManifestSha256) { throw "Embedded runtime manifest.json SHA-256 mismatch ($actualManifestSha != $ManifestSha256)." }
$notices = Join-Path $repository 'desktop/packaging/windows/notices/THIRD-PARTY-NOTICES.txt'
if (!(Test-Path -LiteralPath $notices -PathType Leaf)) { throw 'Windows THIRD-PARTY-NOTICES.txt missing.' }

$version = (python -I -B (Join-Path $repository 'desktop/tools/desktop_version.py') check).Trim()
if ($LASTEXITCODE -ne 0 -or !$version) { throw 'Failed to resolve desktop version.' }

New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path

$root = Join-Path ([System.IO.Path]::GetTempPath()) "mrk-real-msix-$([guid]::NewGuid())"
$publicTemp = Join-Path $env:PUBLIC "mrk-msix-sideload-$([guid]::NewGuid())"
$stdUser = 'mrksmoke'
$createdStdUser = $false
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
    runtimeManifestSha256 = $ManifestSha256
    payloadFiles = @()
    knownGaps = @()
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

    # Embed the verified compile-anchored Python 3.14.7 runtime tree inside the MSIX.
    $runtimeDest = Join-Path $inputDir "versions\x86_64-pc-windows-msvc\$ManifestSha256"
    New-Item -Path $runtimeDest -ItemType Directory -Force | Out-Null
    Copy-Item -Path (Join-Path $RuntimeDir '*') -Destination $runtimeDest -Recurse -Force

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
        New-Item -Path $publicTemp -ItemType Directory -Force | Out-Null
        $sideloadMsix = Join-Path $publicTemp 'disposable-sideload-test.msix'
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

        # 2b. The registered uap5 AppExecutionAliases must resolve and run the packaged CLI.
        $aliasPath = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\mrk.exe'
        $desktopAliasPath = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\MobileReleaseKit.exe'
        $aliasReady = $false
        for ($i = 0; $i -lt 30 -and -not $aliasReady; $i++) {
            if ((Test-Path -LiteralPath $aliasPath) -and (Test-Path -LiteralPath $desktopAliasPath)) { $aliasReady = $true } else { Start-Sleep -Milliseconds 500 }
        }
        if (!$aliasReady) { throw "MSIX AppExecutionAliases not registered ($aliasPath / $desktopAliasPath)" }
        $aliasVer = & $aliasPath --version
        if ($LASTEXITCODE -ne 0 -or $aliasVer -cne $cliVer) { throw "MSIX alias mrk --version failed ($LASTEXITCODE): $aliasVer" }
        $null = & $aliasPath status --json 2>$null
        if ($LASTEXITCODE -ne 3) { throw "MSIX alias mrk status --json expected fail-closed exit 3, got $LASTEXITCODE" }
        $report.sideload.steps += [ordered]@{ step = 'app-execution-alias'; aliases = @('mrk.exe', 'MobileReleaseKit.exe'); version = $aliasVer; defaultDenyExit = 3; status = 'PASS' }

        # 3. Desktop shell inside MSIX (#177):
        # (a) Elevated runner launch must still refuse pre-WebView with exact elevated diagnostic and exit 1.
        # (b) Ordinary non-elevated user launch via AppExecutionAlias must admit the MSIX-packaged
        #     embedded Python runtime, initialize WebView2 in LocalState, complete capabilities +
        #     catalog IPC, show the main window, and exit cleanly on normal Quit confirmation.
        $installedApp = Join-Path $pkg.InstallLocation 'MobileReleaseKit.exe'
        if (!(Test-Path -LiteralPath $installedApp -PathType Leaf)) { throw 'Installed MSIX MobileReleaseKit.exe missing.' }
        $psi = [System.Diagnostics.ProcessStartInfo]::new($desktopAliasPath)
        $psi.UseShellExecute = $false
        $psi.RedirectStandardError = $true
        $psi.Environment['MRK_NONINTERACTIVE'] = '1'
        $elevProc = [System.Diagnostics.Process]::Start($psi)
        if (!$elevProc.WaitForExit(30000)) { $elevProc.Kill(); throw 'Elevated MSIX desktop shell did not exit within 30 s.' }
        $elevStderr = $elevProc.StandardError.ReadToEnd().Trim()
        $expectedElevRefusal = 'Mobile Release Kit requires an ordinary, non-elevated Windows account. Open the app normally from Start. Elevated mode is unavailable in this version.'
        if ($elevProc.ExitCode -ne 1 -or $elevStderr -cne $expectedElevRefusal) {
            throw "Elevated MSIX desktop shell behaved unexpectedly (exit=$($elevProc.ExitCode)): $elevStderr"
        }

        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class MrkMsixLogon {
  [DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcessWithLogonW(string user, string domain, string password, uint logonFlags, string app, StringBuilder cmd, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32", SetLastError=true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
  [DllImport("kernel32", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  [DllImport("kernel32", SetLastError=true)] static extern bool TerminateProcess(IntPtr h, uint code);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct STARTUPINFO { public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
  [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
  public static int Start(string user, string password, string app, string cmdLine, string dir, IntPtr stdio) {
    var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si);
    if (stdio != IntPtr.Zero) { SetHandleInformation(stdio, 1, 1); si.dwFlags = 0x100; si.hStdOutput = stdio; si.hStdError = stdio; }
    PROCESS_INFORMATION pi;
    if (!CreateProcessWithLogonW(user, ".", password, 1 /*LOGON_WITH_PROFILE*/, app, new StringBuilder(cmdLine), 0, IntPtr.Zero, dir, ref si, out pi))
      throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return pi.dwProcessId;
  }
  public static uint RunAndWait(string user, string password, string app, string cmdLine, string dir, IntPtr stdio, uint timeoutMs) {
    var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si);
    if (stdio != IntPtr.Zero) { SetHandleInformation(stdio, 1, 1); si.dwFlags = 0x100; si.hStdOutput = stdio; si.hStdError = stdio; }
    PROCESS_INFORMATION pi;
    if (!CreateProcessWithLogonW(user, ".", password, 1 /*LOGON_WITH_PROFILE*/, app, new StringBuilder(cmdLine), 0, IntPtr.Zero, dir, ref si, out pi))
      throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");
    CloseHandle(pi.hThread);
    try {
      uint wait = WaitForSingleObject(pi.hProcess, timeoutMs);
      if (wait != 0) { TerminateProcess(pi.hProcess, 1); throw new TimeoutException("Process timed out after " + timeoutMs + " ms"); }
      uint code;
      if (!GetExitCodeProcess(pi.hProcess, out code)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess");
      return code;
    } finally { CloseHandle(pi.hProcess); }
  }
}
public static class MrkMsixQuitDialog {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32", CharSet=CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32")] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr r);
  [DllImport("user32")] static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("user32")] static extern bool EnumChildWindows(IntPtr parent, EnumProc f, IntPtr l);
  [DllImport("user32", CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
  static string Cls(IntPtr h) { var sb = new StringBuilder(128); GetClassNameW(h, sb, 128); return sb.ToString(); }
  public static IntPtr Find(int pid, string title) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == (uint)pid && IsWindowVisible(h)) { var sb = new StringBuilder(256); GetWindowTextW(h, sb, 256);
        if (sb.ToString() == title) { found = h; return false; } }
      return true; }, IntPtr.Zero);
    return found;
  }
  public static void ClickOk(IntPtr dialog) { IntPtr r; SendMessageTimeoutW(dialog, 0x0466, (IntPtr)1, IntPtr.Zero, 2, 5000, out r); }
  public static void CommandOk(IntPtr dialog) { PostMessageW(dialog, 0x0111, (IntPtr)1, IntPtr.Zero); }
  public static void ClickButtons(IntPtr dialog) {
    EnumChildWindows(dialog, (h, l) => {
      if (Cls(h) == "Button") { IntPtr r; SendMessageTimeoutW(h, 0x00F5, IntPtr.Zero, IntPtr.Zero, 2, 5000, out r); }
      return true; }, IntPtr.Zero);
  }
}
'@
        $null = & net.exe user $stdUser /delete 2>&1
        $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
        $stdPassword = (-join (1..24 | ForEach-Object { $chars[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($chars.Length)] })) + 'a7#Q'
        $null = & net.exe user $stdUser $stdPassword /add /y 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'Failed to create disposable standard user mrksmoke for MSIX GUI test.' }
        $createdStdUser = $true

        # Register the sideloaded MSIX for mrksmoke so Windows grants full package identity and creates LocalState.
        $regLog = Join-Path $OutputDir 'msix-stduser-register.log'
        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $pfn = $identity.package_family_name
        $regScript = "Add-AppxPackage -Path '$sideloadMsix'; `$ls = Join-Path `$env:LOCALAPPDATA 'Packages\$pfn\LocalState'; if (!(Test-Path -LiteralPath `$ls)) { New-Item -ItemType Directory -Path `$ls -Force | Out-Null }"
        $regCmd = "`"$psExe`" -NoProfile -NonInteractive -Command `"$regScript`""
        $fsReg = [System.IO.File]::Open($regLog, 'Create', 'Write', 'ReadWrite')
        try {
            $regExit = [MrkMsixLogon]::RunAndWait($stdUser, $stdPassword, $psExe, $regCmd, $env:SystemRoot, $fsReg.SafeFileHandle.DangerousGetHandle(), 90000)
        } finally { $fsReg.Dispose() }
        if ($regExit -ne 0) {
            $regText = (Get-Content -LiteralPath $regLog -Raw -ErrorAction SilentlyContinue)
            throw "Standard-user Add-AppxPackage failed (exit=$regExit): $regText"
        }

        $stdProfile = "C:\Users\$stdUser"
        $stdDesktopAlias = Join-Path $stdProfile 'AppData\Local\Microsoft\WindowsApps\MobileReleaseKit.exe'
        $stdLocalState = Join-Path $stdProfile "AppData\Local\Packages\$pfn\LocalState"
        $stdReady = $false
        for ($i = 0; $i -lt 40 -and -not $stdReady; $i++) {
            if ((Test-Path -LiteralPath $stdDesktopAlias) -and (Test-Path -LiteralPath $stdLocalState -PathType Container)) { $stdReady = $true }
            else { Start-Sleep -Milliseconds 500 }
        }
        if (!$stdReady) { throw "Standard-user MSIX AppExecutionAlias or LocalState missing ($stdDesktopAlias / $stdLocalState)." }

        $guiLog = Join-Path $OutputDir 'msix-desktop-stderr.txt'
        $fsGui = [System.IO.File]::Open($guiLog, 'Create', 'Write', 'ReadWrite')
        try {
            $guiPid = [MrkMsixLogon]::Start($stdUser, $stdPassword, $stdDesktopAlias, "`"$stdDesktopAlias`"", $stdProfile, $fsGui.SafeFileHandle.DangerousGetHandle())
        } finally { $fsGui.Dispose() }

        function Read-SharedText([string] $Path) {
            if (!(Test-Path -LiteralPath $Path)) { return '' }
            $s = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
            try { $r = [System.IO.StreamReader]::new($s); return $r.ReadToEnd() } finally { $s.Dispose() }
        }

        $guiProc = Get-Process -Id $guiPid -ErrorAction SilentlyContinue
        if (!$guiProc) {
            Start-Sleep -Milliseconds 500
            $guiErr = (Read-SharedText $guiLog).Trim()
            throw "MSIX desktop shell (standard user) exited immediately before handle attach: $guiErr"
        }
        $null = $guiProc.Handle

        $winDeadline = [DateTime]::UtcNow.AddSeconds(60)
        do { Start-Sleep -Milliseconds 400; $guiProc.Refresh() } while (!$guiProc.HasExited -and $guiProc.MainWindowHandle -eq 0 -and [DateTime]::UtcNow -lt $winDeadline)
        if ($guiProc.HasExited) {
            $guiErr = (Read-SharedText $guiLog).Trim()
            throw "MSIX desktop shell exited before showing a window (exit=$($guiProc.ExitCode)): $guiErr"
        }
        if ($guiProc.MainWindowHandle -eq 0) {
            $guiProc.Kill()
            $guiErr = (Read-SharedText $guiLog).Trim()
            throw "MSIX desktop shell showed no main window within 60 s: $guiErr"
        }

        # Wait for WebView2 bootstrap hook + live bundled Python IPC (capabilities + catalog).
        $ipcDeadline = [DateTime]::UtcNow.AddSeconds(45)
        $hookOk = $false; $capsOk = $false; $catOk = $false
        while (!$guiProc.HasExited -and [DateTime]::UtcNow -lt $ipcDeadline) {
            $logNow = Read-SharedText $guiLog
            $hookOk = $logNow -match 'MRKDBG_DESKTOP_BOOTSTRAP=hook-installed'
            $capsOk = $logNow -match 'MRK_DESKTOP_CAPABILITIES=available'
            $catOk = $logNow -match 'MRK_DESKTOP_CATALOGUE=returned'
            if ($hookOk -and $capsOk -and $catOk) { break }
            if ($logNow -match 'could not be admitted|could not initialize safely|requires an ordinary|requires the current interactive|WebView2.*not supported') { break }
            Start-Sleep -Milliseconds 500
            $guiProc.Refresh()
        }
        $guiErr = (Read-SharedText $guiLog).Trim()
        if ($guiProc.HasExited -or !($hookOk -and $capsOk -and $catOk)) {
            if (!$guiProc.HasExited) { $guiProc.Kill() }
            $aclDiag = @()
            foreach ($p in @(
                (Join-Path $stdProfile 'AppData'),
                (Join-Path $stdProfile 'AppData\Local'),
                (Join-Path $stdProfile 'AppData\Local\Packages'),
                (Join-Path $stdProfile "AppData\Local\Packages\$pfn"),
                $stdLocalState
            )) {
                if (Test-Path -LiteralPath $p) {
                    $attrs = (Get-Item -LiteralPath $p -Force).Attributes
                    $sddl = (Get-Acl -LiteralPath $p).Sddl
                    $aclDiag += "$p [attrs=$attrs sddl=$sddl]"
                } else {
                    $aclDiag += "$p => MISSING"
                }
            }
            $aclSummary = $aclDiag -join ' | '
            if ($guiProc.HasExited) { throw "MSIX desktop shell exited during IPC bootstrap (exit=$($guiProc.ExitCode)): $guiErr [ACL: $aclSummary]" }
            throw "MSIX desktop shell IPC bootstrap incomplete (hook=$hookOk caps=$capsOk cat=$catOk): $guiErr [ACL: $aclSummary]"
        }

        # Request normal close and confirm the shipped Quit dialog.
        $null = $guiProc.CloseMainWindow()
        $quitDeadline = [DateTime]::UtcNow.AddSeconds(30)
        $answeredQuit = $false
        while (!$guiProc.HasExited -and [DateTime]::UtcNow -lt $quitDeadline) {
            $dlg = [MrkMsixQuitDialog]::Find($guiProc.Id, 'Quit Mobile Release Kit?')
            if ($dlg -ne [IntPtr]::Zero) {
                [MrkMsixQuitDialog]::ClickOk($dlg)
                Start-Sleep -Seconds 2
                if (!$guiProc.HasExited -and [MrkMsixQuitDialog]::Find($guiProc.Id, 'Quit Mobile Release Kit?') -ne [IntPtr]::Zero) {
                    [MrkMsixQuitDialog]::CommandOk($dlg)
                    [MrkMsixQuitDialog]::ClickButtons($dlg)
                }
                $answeredQuit = $true
                break
            }
            Start-Sleep -Milliseconds 400
            $guiProc.Refresh()
        }
        if (!$guiProc.WaitForExit(60000)) {
            $guiProc.Kill()
            throw "MSIX desktop shell did not exit cleanly within 60 s after Quit (answeredQuit=$answeredQuit)."
        }
        if ($guiProc.ExitCode -ne 0) {
            $guiErr = (Read-SharedText $guiLog).Trim()
            throw "MSIX desktop shell exited with $($guiProc.ExitCode) after Quit: $guiErr"
        }

        Start-Sleep -Seconds 1
        $leftProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($pkg.InstallLocation, [StringComparison]::OrdinalIgnoreCase) })
        $leftProfiles = @(Get-ChildItem -LiteralPath $stdLocalState -Directory -Filter 'mrk-webview2-*' -ErrorAction SilentlyContinue)
        if ($leftProcs.Count -ne 0 -or $leftProfiles.Count -ne 0) {
            throw "MSIX desktop shell left resources behind after clean exit (procs=$($leftProcs.Count), profiles=$($leftProfiles.Count))."
        }
        $report.sideload.steps += [ordered]@{
            step = 'desktop-shell-launch'
            elevatedRefusalExit = $elevProc.ExitCode
            ordinaryUserExit = $guiProc.ExitCode
            bootstrapHookInstalled = $hookOk
            capabilitiesAvailable = $capsOk
            catalogReturned = $catOk
            answeredQuitDialog = $answeredQuit
            leftoverProcesses = $leftProcs.Count
            leftoverWebViewProfiles = $leftProfiles.Count
            status = 'PASS'
        }
        $report.knownGaps = @()

        # 4. Reinstall / update in-place
        Add-AppxPackage -Path $sideloadMsix -ForceApplicationShutdown
        $pkg2 = Get-AppxPackage -Name $identity.package_name | Select-Object -First 1
        if (!$pkg2) { throw 'MSIX package missing after reinstall/update.' }
        $report.sideload.steps += [ordered]@{ step = 'reinstall-update'; packageFullName = $pkg2.PackageFullName; status = 'PASS' }

        # 5. Clean removal across all users
        Remove-AppxPackage -AllUsers -Package $pkg2.PackageFullName
        $installedFullName = $null
        if (Get-AppxPackage -AllUsers -Name $identity.package_name) { throw 'MSIX package still registered after Remove-AppxPackage -AllUsers.' }
        $report.sideload.steps += [ordered]@{ step = 'remove'; status = 'PASS' }
    }

    $report | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $OutputDir 'msix-qualification-report.json') -Encoding utf8
    Write-Output "Real MSIX packaged and verified: $packageOut (SHA256=$($report.msixSha256))"
} finally {
    if ($installedFullName) {
        try { Remove-AppxPackage -AllUsers -Package $installedFullName -ErrorAction SilentlyContinue } catch {}
        try { Remove-AppxPackage -Package $installedFullName -ErrorAction SilentlyContinue } catch {}
    }
    if ($createdStdUser) {
        try { $null = & net.exe user $stdUser /delete 2>&1 } catch {}
    }
    if ($cert) {
        if ($storeAdded) {
            foreach ($loc in @('Cert:\LocalMachine\TrustedPeople', 'Cert:\LocalMachine\Root')) {
                Get-ChildItem $loc -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force -ErrorAction SilentlyContinue
            }
        }
        Get-ChildItem 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $publicTemp) { Remove-Item -LiteralPath $publicTemp -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
}
