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
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class MrkAuditLogonLaunch {
  const uint TOKEN_QUERY = 0x0008;
  const int TokenElevation = 20;
  const int TokenIntegrityLevel = 25;

  [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcessWithLogonW(
    string user, string domain, string password, uint logonFlags,
    string app, StringBuilder cmd, uint flags, IntPtr env, string dir,
    ref STARTUPINFO si, out PROCESS_INFORMATION pi);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool GetTokenInformation(
    IntPtr TokenHandle, int TokenInformationClass,
    IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

  [DllImport("advapi32.dll", SetLastError = true)]
  static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

  [DllImport("kernel32", SetLastError = true)]
  static extern bool CloseHandle(IntPtr h);

  [DllImport("kernel32.dll")]
  static extern IntPtr GetCurrentProcess();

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

  [StructLayout(LayoutKind.Sequential)]
  struct SID_AND_ATTRIBUTES {
    public IntPtr Sid;
    public uint Attributes;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct TOKEN_MANDATORY_LABEL {
    public SID_AND_ATTRIBUTES Label;
  }

  public sealed class IntegrityInfo {
    public string Level;
    public uint Rid;
    public string RidHex;
    public bool Elevated;
  }

  public sealed class LaunchResult {
    public int Pid;
    public IntegrityInfo Integrity;
  }

  static string LevelFromRid(uint rid) {
    if (rid < 0x1000) return "Untrusted";
    if (rid < 0x2000) return "Low";
    if (rid < 0x2100) return "Medium";
    if (rid < 0x3000) return "MediumPlus";
    if (rid < 0x4000) return "High";
    return "System";
  }

  public static IntegrityInfo QueryHandle(IntPtr processHandle) {
    IntPtr hToken = IntPtr.Zero;
    IntPtr ilBuf = IntPtr.Zero;
    IntPtr elevBuf = IntPtr.Zero;
    try {
      if (!OpenProcessToken(processHandle, TOKEN_QUERY, out hToken)) {
        throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken");
      }
      int needed = 0;
      GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0, out needed);
      if (needed <= 0) {
        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenIntegrityLevel,size)");
      }
      ilBuf = Marshal.AllocHGlobal(needed);
      if (!GetTokenInformation(hToken, TokenIntegrityLevel, ilBuf, needed, out needed)) {
        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenIntegrityLevel)");
      }
      var tml = (TOKEN_MANDATORY_LABEL)Marshal.PtrToStructure(ilBuf, typeof(TOKEN_MANDATORY_LABEL));
      if (tml.Label.Sid == IntPtr.Zero) throw new InvalidOperationException("missing-integrity-sid");
      IntPtr countPtr = GetSidSubAuthorityCount(tml.Label.Sid);
      if (countPtr == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSidSubAuthorityCount");
      byte subAuthCount = Marshal.ReadByte(countPtr);
      if (subAuthCount == 0) throw new InvalidOperationException("empty-integrity-sid");
      IntPtr ridPtr = GetSidSubAuthority(tml.Label.Sid, (uint)(subAuthCount - 1));
      if (ridPtr == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSidSubAuthority");
      uint rid = unchecked((uint)Marshal.ReadInt32(ridPtr));

      int elevLen = 4;
      elevBuf = Marshal.AllocHGlobal(elevLen);
      if (!GetTokenInformation(hToken, TokenElevation, elevBuf, elevLen, out elevLen)) {
        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenElevation)");
      }
      bool elevated = Marshal.ReadInt32(elevBuf) != 0;

      return new IntegrityInfo {
        Level = LevelFromRid(rid),
        Rid = rid,
        RidHex = string.Format("0x{0:X4}", rid),
        Elevated = elevated,
      };
    } finally {
      if (elevBuf != IntPtr.Zero) Marshal.FreeHGlobal(elevBuf);
      if (ilBuf != IntPtr.Zero) Marshal.FreeHGlobal(ilBuf);
      if (hToken != IntPtr.Zero) CloseHandle(hToken);
    }
  }

  public static IntegrityInfo QueryCurrent() {
    return QueryHandle(GetCurrentProcess());
  }

  public static LaunchResult Start(string user, string password, string exe, string dir) {
    var si = new STARTUPINFO();
    si.cb = Marshal.SizeOf(si);
    PROCESS_INFORMATION pi;
    if (!CreateProcessWithLogonW(user, ".", password, 1 /*LOGON_WITH_PROFILE*/, exe,
        new StringBuilder("\"" + exe + "\""), 0, IntPtr.Zero, dir, ref si, out pi)) {
      throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW");
    }
    try {
      var il = QueryHandle(pi.hProcess);
      return new LaunchResult { Pid = pi.dwProcessId, Integrity = il };
    } finally {
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
    }
  }
}
'@

$callerIl = [MrkAuditLogonLaunch]::QueryCurrent()
Write-Host "Caller process pid=$PID integrityLevel=$($callerIl.Level) rid=$($callerIl.RidHex) elevated=$($callerIl.Elevated)"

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

$launch = [MrkAuditLogonLaunch]::Start($user, $password, $ExePath, (Split-Path -Parent $ExePath))
Write-Host "Launched child process pid=$($launch.Pid) user=$user integrityLevel=$($launch.Integrity.Level) rid=$($launch.Integrity.RidHex) elevated=$($launch.Integrity.Elevated)"
if ($launch.Integrity.Elevated -or $launch.Integrity.Rid -ge 0x3000) {
  throw "Launched child process unexpectedly ran elevated or at High IL: level=$($launch.Integrity.Level) rid=$($launch.Integrity.RidHex) elevated=$($launch.Integrity.Elevated)"
}
