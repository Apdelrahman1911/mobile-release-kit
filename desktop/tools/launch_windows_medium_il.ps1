# Launch an installed Windows desktop binary as a disposable non-elevated
# standard local user on the current interactive desktop (GitHub-hosted runners
# execute as built-in Administrator RID 500, which is exempt from UAC filtering).
param(
  [Parameter(Mandatory = $true)][string]$ExePath
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Disposable GitHub-hosted runner required'
}
if (-not (Test-Path -LiteralPath $ExePath)) {
  throw "Executable not found: $ExePath"
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class MrkAuditLogonLaunch {
  [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcessWithLogonW(
    string user, string domain, string password, uint logonFlags,
    string app, StringBuilder cmd, uint flags, IntPtr env, string dir,
    ref STARTUPINFO si, out PROCESS_INFORMATION pi);

  [DllImport("kernel32", SetLastError = true)]
  static extern bool CloseHandle(IntPtr h);

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct STARTUPINFO {
    public int cb;
    public string lpReserved, lpDesktop, lpTitle;
    public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public short wShowWindow, cbReserved2;
    public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct PROCESS_INFORMATION {
    public IntPtr hProcess, hThread;
    public int dwProcessId, dwThreadId;
  }

  public static int Start(string user, string password, string exe, string dir) {
    var si = new STARTUPINFO();
    si.cb = Marshal.SizeOf(si);
    PROCESS_INFORMATION pi;
    if (!CreateProcessWithLogonW(user, ".", password, 1 /*LOGON_WITH_PROFILE*/, exe,
        new StringBuilder("\"" + exe + "\""), 0, IntPtr.Zero, dir, ref si, out pi)) {
      throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return pi.dwProcessId;
  }
}
'@

$user = 'mrkaudit'
$chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
$bytes = New-Object byte[] 24
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$password = (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + 'a7#Q'

if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) {
  & net.exe user $user /delete 2>&1 | Out-Null
}
$null = & net.exe user $user $password /add /y 2>&1
if ($LASTEXITCODE -ne 0) {
  throw 'Failed to create disposable standard local user mrkaudit'
}

$launchPid = [MrkAuditLogonLaunch]::Start($user, $password, $ExePath, (Split-Path -Parent $ExePath))
Write-Host "Launched non-elevated Medium-IL process pid=$launchPid user=$user"
