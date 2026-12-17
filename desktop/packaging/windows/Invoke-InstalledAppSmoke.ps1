# Disposable hosted-runner observation of the ACTUAL installed Desktop app.
# Installs the exact built MSI with the recorded test-only transform, launches
# the installed executable as the ordinary runner session, records window/UI
# text/screenshot, requests a normal close, reopens, closes again, uninstalls.
# Observation only: it never edits the MSI, never qualifies shipping and never
# runs on an owner machine.
param(
  [Parameter(Mandatory=$true)][string]$Stage,
  [Parameter(Mandatory=$true)][string]$Evidence
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') { throw 'Disposable hosted runner required' }
New-Item -ItemType Directory -Path $Evidence | Out-Null
Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
# Hosted runners execute every step as an ELEVATED administrator, but the app
# (correctly) admits only the ordinary, non-elevated token Explorer gives a real
# user. A SAFER token derived from the elevated token still reports elevated
# (run 43730392908), so ask Task Scheduler to start it for the logged-on runner
# account with RunLevel Limited: the account's own filtered (UAC) token, in its
# interactive session. stderr is captured as evidence. App checks unchanged.
$script:ErrPaths = @{}
$script:Mode = 'limited-task'
# The hosted runner account is the built-in Administrator (RID 500), which is
# exempt from UAC filtering: RunLevel Limited still yields a High token (run
# 43735533769 whoami). Fallback: a disposable STANDARD local user, started by
# the secondary-logon service on this same interactive desktop (as runas does).
# Its random password is generated here, never printed, and the runner is
# discarded after the job.
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class MrkLogonLaunch {
  [DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcessWithLogonW(string user, string domain, string password, uint logonFlags, string app, StringBuilder cmd, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32", SetLastError=true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct STARTUPINFO { public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
  [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
  public static int Start(string user, string password, string exe, string dir, IntPtr stdio) {
    // lpDesktop stays NULL: only then does the secondary-logon service grant the
    // new logon SID access to this interactive window station and desktop
    // (an explicit desktop failed with 0xC0000142 in run 43735533769).
    var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si);
    if (stdio != IntPtr.Zero) { SetHandleInformation(stdio, 1, 1); si.dwFlags = 0x100; si.hStdOutput = stdio; si.hStdError = stdio; }
    PROCESS_INFORMATION pi;
    if (!CreateProcessWithLogonW(user, ".", password, 1 /*LOGON_WITH_PROFILE*/, exe, new StringBuilder("\"" + exe + "\""), 0, IntPtr.Zero, dir, ref si, out pi))
      throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return pi.dwProcessId;
  }
}
'@
$script:StdUser = 'mrksmoke'; $script:StdPassword = $null
function EnsureStandardUser {
  if ($script:StdPassword) { return }
  $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
  $script:StdPassword = (-join (1..24 | ForEach-Object { $chars[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($chars.Length)] })) + 'a7#Q'
  $null = & net.exe user $script:StdUser $script:StdPassword /add /y 2>&1
  if ($LASTEXITCODE) { throw 'standard test user could not be created' }
  $groups = (& net.exe user $script:StdUser) -join ' '
  Step 'standard-user' @{ user = $script:StdUser; administrator = ($groups -match '\*Administrators') }
}
function RunLimitedCapture($label, $cmdline, $out) {
  $task = "MRK-smoke-$label"
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c $cmdline > `"$out`" 2>&1"
  $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
  Start-ScheduledTask -TaskName $task
  $deadline = [DateTime]::UtcNow.AddSeconds(30)
  do { Start-Sleep -Milliseconds 500 } while ((Get-ScheduledTask -TaskName $task).State -eq 'Running' -and [DateTime]::UtcNow -lt $deadline)
  Start-Sleep -Seconds 1
}
function StartOrdinary($exe, $label) {
  $dir = Join-Path $env:TEMP 'mrk-smoke'; New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $err = Join-Path $dir "$label-stderr.txt"; Remove-Item $err -ErrorAction SilentlyContinue; $script:ErrPaths[$label] = $err
  $before = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | ForEach-Object Id)
  if ($script:Mode -eq 'standard-user') {
    EnsureStandardUser
    $fs = [System.IO.File]::Open($err, 'Create', 'Write', 'ReadWrite')
    try { $id = [MrkLogonLaunch]::Start($script:StdUser, $script:StdPassword, $exe, (Split-Path $exe), $fs.SafeFileHandle.DangerousGetHandle()) } finally { $fs.Dispose() }
    $p = Get-Process -Id $id -ErrorAction SilentlyContinue
    if (!$p) { Start-Sleep -Milliseconds 300; $e = StderrText $label; Step "$label-launch" @{ exited = $true; stderr = $e; launcher = 'standard user via secondary logon' }; throw "$label exited before showing a window: $e" }
    $null = $p.Handle
    Step "$label-token" @{ pid = $id; launcher = 'standard user via secondary logon'; account = $script:StdUser }
    return $p
  }
  $task = "MRK-smoke-$label"
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c set MRK_NONINTERACTIVE=1&& `"$exe`" 2>`"$err`"" -WorkingDirectory (Split-Path $exe)
  $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
  Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings -Force | Out-Null
  Start-ScheduledTask -TaskName $task
  $p = $null; $deadline = [DateTime]::UtcNow.AddSeconds(45); $sawRunning = $false
  while (!$p -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 200
    $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe -and $before -notcontains $_.Id } | Select-Object -First 1
    $state = (Get-ScheduledTask -TaskName $task).State
    if ($state -eq 'Running') { $sawRunning = $true } elseif ($sawRunning -and !$p) { break }
  }
  if (!$p) {
    Start-Sleep -Seconds 1
    $info = Get-ScheduledTaskInfo -TaskName $task; $e = StderrText $label
    Step "$label-launch" @{ exited = $true; exitCode = $info.LastTaskResult; stderr = $e; launcher = 'TaskScheduler RunLevel Limited' }
    if ($e -match 'non-elevated') {
      # Evidence of the token Task Scheduler actually gave, then fall back.
      RunLimitedCapture 'whoami' 'whoami /all' (Join-Path $Evidence 'limited-task-whoami.txt')
      $script:Mode = 'standard-user'
      return StartOrdinary $exe "$label-standard-user"
    }
    throw "$label exited before showing a window (task result $($info.LastTaskResult)): $e"
  }
  $null = $p.Handle  # keep a handle so ExitCode stays readable
  Step "$label-token" @{ pid = $p.Id; launcher = 'TaskScheduler RunLevel Limited'; account = "$env:USERDOMAIN\$env:USERNAME" }
  return $p
}
function StderrText($label) {
  $f = $script:ErrPaths[$label]
  if ($f -and (Test-Path $f)) { Copy-Item $f (Join-Path $Evidence "$label-stderr.txt") -Force -ErrorAction SilentlyContinue; ((Get-Content $f -Raw -ErrorAction SilentlyContinue) + '').Trim() } else { '' }
}

$result = [ordered]@{ schema = 1; steps = @(); installedExecutable = $null; shippingQualified = $false; firstFailure = $null }
function Step($name, $data) { $result.steps += [ordered]@{ name = $name; utc = [DateTime]::UtcNow.ToString('o'); data = $data } }
function Save { $result | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Evidence 'result.json') -Encoding utf8 }
function Shot($name) {
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  $g = [System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
  $bmp.Save((Join-Path $Evidence "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
}
function UiText($proc) {
  $names = New-Object System.Collections.Generic.List[string]
  try {
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($proc.MainWindowHandle)
    $all = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($e in $all) { $n = $e.Current.Name; if ($n -and $n.Length -le 300 -and $names.Count -lt 400) { $names.Add($n) } }
  } catch { $names.Add('UIA-UNAVAILABLE: ' + $_.Exception.GetType().Name) }
  return ,$names.ToArray()
}
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class MrkQuitDialog {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32", CharSet=CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32")] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr r);
  [DllImport("user32")] static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
  public static IntPtr Find(int pid, string title) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == (uint)pid && IsWindowVisible(h)) { var sb = new StringBuilder(256); GetWindowTextW(h, sb, 256);
        if (sb.ToString() == title) { found = h; return false; } }
      return true; }, IntPtr.Zero);
    return found;
  }
  // TDM_CLICK_BUTTON (WM_USER+102) with IDOK, as a user pressing OK.
  public static void ClickOk(IntPtr dialog) { IntPtr r; SendMessageTimeoutW(dialog, 0x0466, (IntPtr)1, IntPtr.Zero, 2, 5000, out r); }
  // Fallback: WM_COMMAND IDOK.
  public static void CommandOk(IntPtr dialog) { PostMessageW(dialog, 0x0111, (IntPtr)1, IntPtr.Zero); }
  [DllImport("user32")] static extern bool EnumChildWindows(IntPtr parent, EnumProc f, IntPtr l);
  [DllImport("user32", CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32")] static extern IntPtr GetWindow(IntPtr h, uint cmd);
  [DllImport("user32")] static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32")] static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  static string Cls(IntPtr h) { var sb = new StringBuilder(128); GetClassNameW(h, sb, 128); return sb.ToString(); }
  static string Txt(IntPtr h) { var sb = new StringBuilder(256); GetWindowTextW(h, sb, 256); return sb.ToString(); }
  // Click every Button control of the dialog with BM_CLICK, exactly like a mouse click on OK.
  public static string ClickButtons(IntPtr dialog) {
    var clicked = new StringBuilder();
    EnumChildWindows(dialog, (h, l) => {
      if (Cls(h) == "Button") { IntPtr r; SendMessageTimeoutW(h, 0x00F5, IntPtr.Zero, IntPtr.Zero, 2, 5000, out r); clicked.Append("BM_CLICK[" + Txt(h) + "] "); }
      return true; }, IntPtr.Zero);
    return clicked.Length == 0 ? "no-button-children" : clicked.ToString().Trim();
  }
  public static void Close(IntPtr dialog) { PostMessageW(dialog, 0x0010, IntPtr.Zero, IntPtr.Zero); }
  public static void PressEnter(IntPtr dialog) { SetForegroundWindow(dialog); keybd_event(0x0D, 0, 0, UIntPtr.Zero); keybd_event(0x0D, 0, 2, UIntPtr.Zero); }
  // Every top-level window of the process: handle, class, visibility, owner, title.
  public static string Describe(int pid) {
    var sb = new StringBuilder();
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == (uint)pid) sb.Append(string.Format("[0x{0:X} {1} vis={2} owner=0x{3:X} '{4}'] ", h.ToInt64(), Cls(h), IsWindowVisible(h), GetWindow(h, 4).ToInt64(), Txt(h)));
      return true; }, IntPtr.Zero);
    return sb.Length == 0 ? "no-windows" : sb.ToString().Trim();
  }
}
'@
function AnswerQuit($proc, $label) {
  # The shipped app always asks before quitting. Answer it like a user: OK.
  # Found by its exact title and owning process (UI Automation did not
  # expose it reliably across the user boundary: runs 43737995092/43740437976).
  $notes = New-Object System.Collections.Generic.List[string]
  $deadline = [DateTime]::UtcNow.AddSeconds(30)
  while (!$proc.HasExited -and [DateTime]::UtcNow -lt $deadline) {
    try {
      $h = [MrkQuitDialog]::Find($proc.Id, 'Quit Mobile Release Kit?')
      if ($h -ne [IntPtr]::Zero) {
        Shot "$label-quit-confirmation"
        [MrkQuitDialog]::ClickOk($h); $notes.Add('TDM_CLICK_BUTTON IDOK')
        Start-Sleep -Seconds 2
        if (!$proc.HasExited -and [MrkQuitDialog]::Find($proc.Id, 'Quit Mobile Release Kit?') -ne [IntPtr]::Zero) {
          [MrkQuitDialog]::CommandOk($h); $notes.Add('WM_COMMAND IDOK')
        }
        $script:QuitNotes = $notes -join '; '
        return $true
      }
    } catch { $notes.Add('error: ' + $_.Exception.Message) }
    Start-Sleep -Milliseconds 500; $proc.Refresh()
  }
  $script:QuitNotes = $notes -join '; '
  return $false
}
function TestElevatedRefusal($exe) {
  $start = [System.Diagnostics.ProcessStartInfo]::new($exe)
  $start.UseShellExecute = $false
  $start.RedirectStandardError = $true
  foreach ($key in @('CI', 'GITHUB_ACTIONS', 'TF_BUILD', 'MRK_NONINTERACTIVE')) {
    $start.EnvironmentVariables.Remove($key)
  }
  $proc = [System.Diagnostics.Process]::Start($start)
  try {
    $expected = 'Mobile Release Kit requires an ordinary, non-elevated Windows account. Open the app normally from Start. Elevated mode is unavailable in this version.'
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
      $handle = [MrkQuitDialog]::Find($proc.Id, 'Mobile Release Kit')
      if ($handle -ne [IntPtr]::Zero) { break }
      Start-Sleep -Milliseconds 200
    } while (!$proc.HasExited -and [DateTime]::UtcNow -lt $deadline)
    if ($handle -eq [IntPtr]::Zero) { throw 'Elevated startup refusal dialog missing' }
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($handle)
    $condition = [System.Windows.Automation.PropertyCondition]::new(
      [System.Windows.Automation.AutomationElement]::NameProperty, $expected)
    if (!$root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)) {
      throw 'Elevated startup refusal text differs from the expected message'
    }
    Shot 'elevated-startup-refusal'
    # Press OK like a user: invoke the OK button through UI Automation, then fall
    # back to TDM_CLICK_BUTTON (task dialog) and WM_COMMAND IDOK (message box).
    # Each attempt is recorded; the dialog must actually close and the process exit.
    $dismissal = New-Object System.Collections.Generic.List[string]
    $okCondition = [System.Windows.Automation.AndCondition]::new(
      [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button),
      [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::NameProperty, 'OK'))
    try {
      $ok = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $okCondition)
      if ($ok) { $ok.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); $dismissal.Add('uia-invoke-ok') } else { $dismissal.Add('uia-ok-button-not-found') }
    } catch { $dismissal.Add('uia-error: ' + $_.Exception.Message) }
    $dismissal.Add('windows: ' + [MrkQuitDialog]::Describe($proc.Id))
    if (!$proc.WaitForExit(3000)) { $dismissal.Add([MrkQuitDialog]::ClickButtons($handle)) }
    if (!$proc.WaitForExit(4000)) { [MrkQuitDialog]::ClickOk($handle); $dismissal.Add('TDM_CLICK_BUTTON IDOK') }
    if (!$proc.WaitForExit(3000)) { [MrkQuitDialog]::CommandOk($handle); $dismissal.Add('WM_COMMAND IDOK') }
    if (!$proc.WaitForExit(3000)) { [MrkQuitDialog]::Close($handle); $dismissal.Add('WM_CLOSE') }
    if (!$proc.WaitForExit(3000)) { [MrkQuitDialog]::PressEnter($handle); $dismissal.Add('foreground+Enter') }
    if (!$proc.WaitForExit(10000)) {
      Shot 'elevated-startup-refusal-not-dismissed'
      $dismissal.Add('after: ' + [MrkQuitDialog]::Describe($proc.Id))
      throw "Refusal dialog failed to dismiss ($($dismissal -join '; '))"
    }
    if ($proc.ExitCode -ne 1 -or $proc.StandardError.ReadToEnd().TrimEnd() -cne $expected) {
      throw 'Elevated refusal exit code or diagnostic differs'
    }
    Step 'elevated-startup-refusal' @{ dialogText = $expected; exitCode = $proc.ExitCode; dismissal = ($dismissal -join '; ') }
  } finally {
    if (!$proc.HasExited) { $proc.Kill() }
    $proc.Dispose()
  }
}
function Session($label) {
  $exe = $result.installedExecutable
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $p = StartOrdinary $exe $label
  $deadline = [DateTime]::UtcNow.AddSeconds(60)
  do { Start-Sleep -Milliseconds 500; $p.Refresh() } while (!$p.HasExited -and $p.MainWindowHandle -eq 0 -and [DateTime]::UtcNow -lt $deadline)
  if ($p.HasExited) { $e = StderrText $label; Step "$label-launch" @{ exited = $true; exitCode = $p.ExitCode; stderr = $e }; throw "$label exited before showing a window: $e" }
  if ($p.MainWindowHandle -eq 0) { Shot "$label-no-window"; throw "$label showed no window within 60 s" }
  $firstWindowMs = $sw.ElapsedMilliseconds
  Start-Sleep -Seconds 25; $p.Refresh()   # let the bundled runtime start and the UI render
  if ($p.HasExited) { $e = StderrText $label; Step "$label-after-start" @{ exitCode = $p.ExitCode; stderr = $e }; throw "$label exited during startup: $e" }
  Shot "$label-running"
  $text = UiText $p
  $text | Set-Content (Join-Path $Evidence "$label-ui-text.txt") -Encoding utf8
  $joinedUi = $text -join "`n"
  $preReleaseHits = @()
  foreach ($marker in @('not a completed release product', 'Native Android execution on Windows is not supported in this release')) {
    if ($joinedUi.IndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $preReleaseHits += $marker }
  }
  if ($preReleaseHits.Count -gt 0) { throw "$label UI contained pre-release wording: $($preReleaseHits -join ', ')" }
  Step "$label-running" @{
    pid = $p.Id
    title = $p.MainWindowTitle
    firstWindowMs = $firstWindowMs
    uiTextCount = $text.Count
    workingSetBytes = $p.WorkingSet64
    workingSetMiB = [Math]::Round($p.WorkingSet64 / 1MB, 2)
    preReleaseWordingHits = $preReleaseHits
  }
  $closed = $p.CloseMainWindow()
  $answered = AnswerQuit $p $label
  Step "$label-quit-confirmation" @{ shown = $answered; clickedOk = $answered; method = $script:QuitNotes }
  $exited = $p.WaitForExit(60000)
  if (!$exited) { Shot "$label-close-pending"; $text2 = UiText $p; $text2 | Set-Content (Join-Path $Evidence "$label-close-ui-text.txt") -Encoding utf8 }
  Step "$label-close" @{ closeMessageSent = $closed; exitedWithin60s = $exited; exitCode = $(if ($exited) { $p.ExitCode } else { $null }) }
  if (!$exited) { $p.Kill(); throw "$label did not exit within 60 s after close and OK" }
  if ($p.ExitCode -ne 0) { throw "$label exited with $($p.ExitCode) after quit" }
  $left = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith((Split-Path $exe), [StringComparison]::OrdinalIgnoreCase) })
  Step "$label-after-exit" @{ remainingProductProcesses = $left.Count }
}

function Invoke-InstalledBundledEngineE2E($appDir) {
  # Locate the MSI-installed bundled Python runtime + core.zip (zero ambient Python required).
  $versionsRoot = Join-Path $appDir 'versions\x86_64-pc-windows-msvc'
  $pyExe = Get-ChildItem -Path $versionsRoot -Filter 'python.exe' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
  $coreZip = Get-ChildItem -Path $versionsRoot -Filter 'core.zip' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
  if (!$pyExe -or !$coreZip) {
    throw "Installed bundled Python runtime or core.zip missing under $versionsRoot"
  }
  $fixtureDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mrk-win-e2e-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $fixtureDir | Out-Null
  try {
    function WriteUtf8NoBom($path, $text) {
      [System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))
    }
    # 1. Create a real Android Gradle fixture project with release config, version, and Store metadata (#33, #36, #38, #39, #62).
    New-Item -ItemType Directory -Path (Join-Path $fixtureDir 'android\app\src\main') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $fixtureDir 'release\metadata\android\en-US') -Force | Out-Null
    WriteUtf8NoBom (Join-Path $fixtureDir 'android\app\build.gradle.kts') @'
plugins { id("com.android.application") }
android {
    namespace = "com.example.mrkwin"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.example.mrkwin"
        minSdk = 24
        targetSdk = 35
        versionCode = 14
        versionName = "1.2.14"
    }
}
'@
    WriteUtf8NoBom (Join-Path $fixtureDir 'android\settings.gradle.kts') 'rootProject.name = "mrkwin"'
    WriteUtf8NoBom (Join-Path $fixtureDir 'release\version.properties') @'
VERSION_NAME=1.2.14
VERSION_CODE=14
'@
    WriteUtf8NoBom (Join-Path $fixtureDir 'release\metadata\android\en-US\title.txt') 'Northstar Windows E2E'
    WriteUtf8NoBom (Join-Path $fixtureDir 'release\metadata\android\en-US\short_description.txt') 'Compact release validation fixture.'
    WriteUtf8NoBom (Join-Path $fixtureDir 'release\metadata\android\en-US\full_description.txt') 'Full description for Windows installed E2E verification.'

    $cfgPath = Join-Path $fixtureDir 'release\mobile-release.json'
    WriteUtf8NoBom $cfgPath @'
{
  "schemaVersion": 1,
  "version": {
    "source": "release/version.properties",
    "nameKey": "VERSION_NAME",
    "buildKey": "VERSION_CODE"
  },
  "source": {
    "candidateBranch": "main",
    "productionBranch": "main"
  },
  "android": {
    "enabled": true,
    "applicationId": "com.example.mrkwin",
    "identityStatus": "unverified",
    "module": ":android:app",
    "variant": "release"
  },
  "ios": {
    "enabled": false
  },
  "metadata": {
    "root": "release/metadata",
    "androidLocales": ["en-US"],
    "iosLocales": []
  },
  "services": {
    "androidFirebase": "disabled",
    "iosFirebase": "disabled"
  },
  "projectChecks": {
    "preflight": [],
    "androidArtifact": [],
    "iosArtifact": []
  }
}
'@

    # Initialize git repo for discovery & GitHub proposal checks (#38)
    & git init -q $fixtureDir
    & git -C $fixtureDir config user.email 'e2e@example.invalid'
    & git -C $fixtureDir config user.name 'MRK Windows E2E'
    & git -C $fixtureDir add -A
    & git -C $fixtureDir commit -q -m 'fixture initial commit'

    # 2. Run bundled Python engine passive & core checks: capabilities, catalog, discovery, config.validate, config.preview, environment.requirements, direct store delivery (#33, #36, #38, #79)
    $pyDriver = @'
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
root = Path(sys.argv[2])
from mobile_release import api
from mobile_release.config import parse_key_value_text, release_version_from_values
from mobile_release.discovery import discover_project, discover_version_source
from mobile_release.direct_store_delivery import CapabilityContext, PlayDirectDelivery

caps = api.execute("capabilities", {})
assert caps["apiVersion"] == 1 and caps["hostPlatform"] == "windows", caps
cat = api.execute("catalog", {})
assert isinstance(cat, dict) and cat, "catalog empty"
disc = discover_project(root)
assert disc.get("android", {}).get("applicationId") == "com.example.mrkwin", disc
vs = discover_version_source(root)
assert vs.get("versionSource") == "release/version.properties", vs
raw_ver = (root / vs["versionSource"]).read_text(encoding="utf-8-sig")
ver = release_version_from_values(
    parse_key_value_text(raw_ver),
    name_key=vs["versionNameKey"],
    build_key=vs["versionBuildKey"],
    ios_enabled=False,
    source_label="release/version.properties",
)
assert ver.name == "1.2.14" and ver.build == 14, ver
cfg = json.loads((root / "release/mobile-release.json").read_text(encoding="utf-8-sig"))
val = api.execute("config.validate", {"draft": cfg})
assert val["valid"] is True, val
prev = api.execute("config.preview", {"base": cfg, "draft": cfg})
assert isinstance(prev, dict), prev
env_req = api.execute("environment.requirements", {"draft": cfg, "platform": "android", "operation": "build"})
assert isinstance(env_req, dict) and "requirements" in env_req, env_req
# Verify #79 cross-platform direct store delivery guardrails on Windows
play = PlayDirectDelivery(token_provider=lambda: "unused-in-preflight")
pf_ok = play.preflight(capability=CapabilityContext(store_uploads_enabled=True, platform_os="win32"), package_name="com.example.mrkwin", track="internal", release_status="draft")
assert pf_ok.ready is True, pf_ok
pf_prod = play.preflight(capability=CapabilityContext(store_uploads_enabled=True, platform_os="win32"), package_name="com.example.mrkwin", track="production", release_status="completed")
assert pf_prod.ready is False and "production-requires-draft-only" in pf_prod.blockers, pf_prod
print(json.dumps({"ok": True, "apiVersion": caps["apiVersion"], "versionName": ver.name, "versionCode": ver.build, "configValid": val["valid"], "directDeliveryPreflight": pf_ok.ready}))
'@
    $driverPath = Join-Path $fixtureDir 'run_e2e.py'
    WriteUtf8NoBom $driverPath $pyDriver
    $pyOut = & $pyExe -I -S -B $driverPath $coreZip $fixtureDir
    if ($LASTEXITCODE -ne 0) { throw "Installed bundled engine E2E failed ($LASTEXITCODE): $pyOut" }
    $e2eSummary = $pyOut | ConvertFrom-Json
    Step 'installed-engine-e2e' $e2eSummary

    # 3. Local Android keystore generation, bundle signing, and jarsigner verification on Windows (#39, #62)
    $keytool = (Get-Command keytool.exe -ErrorAction SilentlyContinue).Source
    $jarsigner = (Get-Command jarsigner.exe -ErrorAction SilentlyContinue).Source
    if ($keytool -and $jarsigner) {
      $ksPath = Join-Path $fixtureDir 'upload-keystore.jks'
      $aabPath = Join-Path $fixtureDir 'app-release.aab'
      $ksPass = 'MrkWinE2ePass123!'
      & $keytool -genkeypair -v -keystore $ksPath -storepass $ksPass -keypass $ksPass -alias upload -keyalg RSA -keysize 2048 -validity 365 -dname 'CN=MRK Windows E2E, O=MRK, C=US' 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "keytool failed ($LASTEXITCODE)" }
      # Build a valid ZIP-structured .aab bundle and sign it with jarsigner
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $aabStage = Join-Path $fixtureDir 'aab-stage'
      New-Item -ItemType Directory -Path (Join-Path $aabStage 'base\manifest') -Force | Out-Null
      '<manifest package="com.example.mrkwin"/>' | Set-Content -LiteralPath (Join-Path $aabStage 'base\manifest\AndroidManifest.xml') -Encoding utf8
      [System.IO.Compression.ZipFile]::CreateFromDirectory($aabStage, $aabPath)
      & $jarsigner -keystore $ksPath -storepass $ksPass -keypass $ksPass -sigalg SHA256withRSA -digestalg SHA-256 $aabPath upload 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "jarsigner sign failed ($LASTEXITCODE)" }
      $verifyOut = & $jarsigner -verify -certs -keystore $ksPath $aabPath 2>&1
      $verifyText = ($verifyOut | Out-String)
      if ($LASTEXITCODE -ne 0 -or $verifyText -notmatch 'jar verified') { throw "jarsigner verify failed ($LASTEXITCODE): $verifyText" }
      Step 'windows-android-signing-e2e' @{ keytool = $true; jarsignerVerified = $true; aabSha256 = (Get-FileHash -LiteralPath $aabPath -Algorithm SHA256).Hash }
    } else {
      Step 'windows-android-signing-e2e' @{ keytool = [bool]$keytool; jarsigner = [bool]$jarsigner; skipped = $true }
    }

    # 4. Abrupt-kill recovery check on installed Windows app (#65)
    $exe = $result.installedExecutable
    $kp = StartOrdinary $exe 'crash-recovery'
    $dl = [DateTime]::UtcNow.AddSeconds(45)
    do { Start-Sleep -Milliseconds 400; $kp.Refresh() } while (!$kp.HasExited -and $kp.MainWindowHandle -eq 0 -and [DateTime]::UtcNow -lt $dl)
    if ($kp.HasExited -or $kp.MainWindowHandle -eq 0) { throw 'crash-recovery: window did not appear before simulated kill' }
    Start-Sleep -Seconds 5
    $kp.Kill()
    $null = $kp.WaitForExit(15000)
    # Relaunch and confirm clean recovery & normal quit
    Session 'post-crash-relaunch'
    Step 'crash-recovery-e2e' @{ abruptKillRecovered = $true; fixtureIntact = (Test-Path -LiteralPath $cfgPath) }
  } finally {
    Remove-Item -LiteralPath $fixtureDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
try {
  $binding = Get-Content (Join-Path $Stage 'binding.json') -Raw | ConvertFrom-Json
  $msiName = "MobileReleaseKit-$($binding.version)-windows-x64.msi"
  $msi = Join-Path $Stage $msiName
  Step 'inputs' @{ msiFilename = $msiName; msiSha256 = (Get-FileHash $msi -Algorithm SHA256).Hash; transformRequired = $false; runnerEnableLua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA }
  $log = Join-Path $Evidence 'install.log'
  $i = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru
  Step 'install' @{ exitCode = $i.ExitCode }
  if ($i.ExitCode -ne 0) { throw "msiexec install returned $($i.ExitCode)" }
  $exe = Join-Path ${env:ProgramFiles} 'Mobile Release Kit\mobile-release-kit-desktop.exe'
  if (!(Test-Path $exe)) { throw 'Installed executable missing' }
  $appDir = Split-Path $exe
  $cli = Join-Path $appDir 'mrk.exe'
  function MachinePathEntries {
    ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') | ForEach-Object { $_.TrimEnd('\') }
  }
  if (!(Test-Path $cli) -or $appDir -notin (MachinePathEntries)) { throw 'Installed CLI or machine PATH entry missing' }
  $oldPath = $env:Path
  try {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ((Get-Command mrk.exe -CommandType Application).Source -ne $cli) { throw 'Unexpected CLI on machine PATH' }
    $version = & mrk.exe --version
    if ($LASTEXITCODE -ne 0 -or $version -ne 'mrk application-observation protocol 1') { throw 'Installed CLI version failed' }
    $json = & mrk.exe capabilities --json
    if ($LASTEXITCODE -ne 0 -or ($json | ConvertFrom-Json).protocolVersion -ne 1) { throw 'Installed CLI capabilities failed' }
    Step 'installed-cli' @{ protocolVersion = 1 }
  } finally { $env:Path = $oldPath }
  $binding = Get-Content (Join-Path $Stage 'binding.json') -Raw | ConvertFrom-Json
  $installedNotice = Join-Path (Split-Path $exe) 'THIRD-PARTY-NOTICES.txt'
  $noticeHash = (Get-FileHash $installedNotice -Algorithm SHA256).Hash
  if ($noticeHash -ne $binding.sourceFiles.'desktop/packaging/windows/notices/THIRD-PARTY-NOTICES.txt') {
    throw 'Installed third-party notices differ from the MSI source binding'
  }
  Step 'installed-notices' @{ sha256 = $noticeHash }
  $result.installedExecutable = $exe
  Step 'installed' @{ exeSha256 = (Get-FileHash $exe -Algorithm SHA256).Hash; files = @(Get-ChildItem (Split-Path $exe) -Recurse -File).Count }
  TestElevatedRefusal $exe
  Session 'first-launch'
  Session 'reopen'
  Invoke-InstalledBundledEngineE2E $appDir
  $u = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$(Join-Path $Evidence 'uninstall.log')`"") -Wait -PassThru
  Step 'uninstall' @{ exitCode = $u.ExitCode; executableRemains = (Test-Path $exe) }
  if ((Test-Path $cli) -or $appDir -in (MachinePathEntries)) { throw 'MSI left CLI executable or PATH entry after uninstall' }
  if ($u.ExitCode -ne 0) { throw "msiexec uninstall returned $($u.ExitCode)" }
} catch {
  $result.firstFailure = $_.Exception.Message
  try { Shot 'failure' } catch {}
  Save; throw
}
Save
