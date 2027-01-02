# The cases, on the member computer, as SYSTEM (run.sh sends it as one
# Run Command). For each: install a pairing for an account as an
# elevated administrator, record exit code and text, see what is there,
# uninstall, record what was left. Then the token comparison per account.
# Results go to the bucket (results/<run id>/) after every case, never a
# password: passwords are read from the parameters into memory, handed to
# Windows for a job's logon, and dropped. A case that fails with
# an error is recorded as ERROR and the next one runs; whatever the run
# changed on this computer is put back at the end, also after an error.
param([string]$Bucket, [string]$Region, [string]$Stack, [string]$RunId,
    [string]$AgentSha256, [string]$LauncherSha256, [string]$Agent2Sha256, [string]$Launcher2Sha256)
$ErrorActionPreference = 'Stop'
$Prog = 'C:\Program Files\VettIDTest'
$Prog2 = 'C:\Program Files\VettIDTest2'
$Exe = Join-Path $Prog 'vettid-agent.exe'
$Exe2 = Join-Path $Prog2 'vettid-agent.exe'
$Work = 'C:\vtlab\jobs'
$Out = "C:\vtlab\results-$RunId"
$results = New-Object System.Collections.Generic.List[object]
$tokens = New-Object System.Collections.Generic.List[object]
function Log($m) { Add-Content "$Out\runner.log" "$(Get-Date -Format o) $m" }
function Get-Hash([string]$f) { if (Test-Path $f) { (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant() } else { 'missing' } }

if ($RunId -notmatch '^[0-9]{8}T[0-9]{6}-[0-9a-f]{6}$') { throw "not a run id: $RunId" }
New-Item -ItemType Directory -Force $Prog, $Prog2, $Work, $Out | Out-Null

# The results so far, to the bucket: after every case, and at the end.
$columns = 'case', 'member', 'installer', 'expected', 'result', 'matches', 'exit', 'text', 'while_installed', 'left_after_uninstall', 'note'
function Save-Results {
    try {
        # A fixed list of columns: Export-Csv would take them from the
        # first row, which may be an ERROR row with three.
        $results | Select-Object $columns | Export-Csv "$Out\results.csv" -NoTypeInformation -Encoding UTF8
        $tokens | ConvertTo-Json -Depth 3 | Set-Content "$Out\tokens.json" -Encoding UTF8
        foreach ($f in 'results.csv', 'tokens.json', 'runner.log') {
            if (Test-Path "$Out\$f") { Write-S3Object -BucketName $Bucket -Key "results/$RunId/$f" -File "$Out\$f" -Region $Region | Out-Null }
        }
    } catch { Log "saving the results failed: $($_.Exception.Message)" }
}

# ---- Set-up: the two builds in administrator-only folders. ----
# Each is the one named by its hashes, or nothing runs. The second is
# the same code with another hash, for the upgrade: only with two builds
# can the put-back of the old files be seen.
if ($Agent2Sha256 -eq $AgentSha256) { throw 'the second build has the first one''s hash' }
foreach ($b in @(@('build', $Prog, 'vettid-agent.exe', $AgentSha256), @('build', $Prog, 'vettid-agent-launcher.exe', $LauncherSha256),
        @('build2', $Prog2, 'vettid-agent.exe', $Agent2Sha256), @('build2', $Prog2, 'vettid-agent-launcher.exe', $Launcher2Sha256))) {
    $dst = Join-Path $b[1] $b[2]
    Read-S3Object -BucketName $Bucket -Key "$($b[0])/$($b[2])" -File $dst -Region $Region | Out-Null
    $got = Get-Hash $dst
    if ($b[3] -notmatch '^[0-9a-f]{64}$' -or $got -ne $b[3]) {
        Log "$($b[0])/$($b[2]): sha256 $got, not the $($b[3]) asked for; stopping"
        Write-S3Object -BucketName $Bucket -Key "results/$RunId/hash-mismatch" -Content "$($b[0])/$($b[2]) $got" -Region $Region | Out-Null
        Save-Results
        exit 3
    }
}
Log "run $RunId; build: $AgentSha256 / $LauncherSha256; second build: $Agent2Sha256 / $Launcher2Sha256"
& icacls $Work /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null

# Every start signs the account in as at the console (LogonUser,
# interactive), so that its token has INTERACTIVE as a person's has. The
# elevated start takes the full half of the token User Account Control
# splits, as the consent prompt would; the one not elevated takes the
# token as it is. A scheduled task is no stand-in for either: with
# "highest privileges" its batch logon isn't split (elevation type
# Default, not Full), and the connector refuses it, rightly; and a batch
# logon has no INTERACTIVE, without which a member may not list the
# services (the service manager's access list), so status fails.
Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices;
public static class VtRun {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  struct SI { public int cb; public string res, desktop, title; public int x, y, xs, ys, xc, yc, fill, flags; public short show, cb2; public IntPtr res2, i, o, e; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern bool LogonUser(string u, string d, string p, int type, int prov, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, int len, out int ret);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool DuplicateTokenEx(IntPtr t, uint access, IntPtr sa, int level, int type, out IntPtr n);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern bool CreateProcessAsUser(IntPtr t, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref SI si, out PI pi);
  [DllImport("userenv.dll", SetLastError=true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr t, bool inherit);
  [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  struct PROFILEINFO { public int cb, flags; public string user, profilePath, defaultPath, server, policyPath; public IntPtr profile; }
  [DllImport("userenv.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LoadUserProfile(IntPtr t, ref PROFILEINFO pi);
  [DllImport("userenv.dll", SetLastError=true)] static extern bool UnloadUserProfile(IntPtr t, IntPtr profile);
  [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  static IntPtr Value(IntPtr t, int cls, int size) {
    IntPtr b = Marshal.AllocHGlobal(size); int n;
    try {
      if (!GetTokenInformation(t, cls, b, size, out n)) throw new Win32Exception();
      return size == 4 ? (IntPtr)Marshal.ReadInt32(b) : Marshal.ReadIntPtr(b);
    } finally { Marshal.FreeHGlobal(b); }
  }
  // The exit code, or -1 after the time limit: the job's whole process
  // tree is then ended (taskkill /T), and waited for, so that nothing of
  // it runs on beside the later cases; the case is recorded as a
  // timeout. The user's profile is loaded first, as a sign-in loads it.
  public static long Run(string user, string dom, string pw, string cmd, string dir, int seconds, bool full) {
    IntPtr t, l = IntPtr.Zero, p = IntPtr.Zero, env = IntPtr.Zero;
    PROFILEINFO prof = new PROFILEINFO(); bool loaded = false;
    if (!LogonUser(user, dom, pw, 2, 0, out t)) throw new Win32Exception();
    try {
      if (full) {
        if ((int)Value(t, 18, 4) != 3) throw new InvalidOperationException("the installer's token is not split by User Account Control");
        l = Value(t, 19, IntPtr.Size);
        if (!DuplicateTokenEx(l, 0x02000000, IntPtr.Zero, 2, 1, out p)) throw new Win32Exception();
        if ((int)Value(p, 18, 4) != 2) throw new InvalidOperationException("the linked token is not a full one");
      } else {
        // The token as it is: Default for an ordinary account, the
        // limited half for an administrator; never the full one.
        if ((int)Value(t, 18, 4) == 2) throw new InvalidOperationException("a start not elevated has a full token");
        if (!DuplicateTokenEx(t, 0x02000000, IntPtr.Zero, 2, 1, out p)) throw new Win32Exception();
      }
      prof.cb = Marshal.SizeOf(typeof(PROFILEINFO)); prof.flags = 1; prof.user = user; // PI_NOUI
      if (!LoadUserProfile(p, ref prof)) throw new Win32Exception();
      loaded = true;
      if (!CreateEnvironmentBlock(out env, p, false)) throw new Win32Exception();
      // desktop "": a window station of its own, since this account has
      // no access to SYSTEM's.
      SI si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.desktop = ""; PI pi;
      if (!CreateProcessAsUser(p, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x08000400, env, dir, ref si, out pi)) throw new Win32Exception();
      CloseHandle(pi.t);
      try {
        uint w = WaitForSingleObject(pi.p, (uint)seconds * 1000), code;
        if (w == 258) {
          var k = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("taskkill.exe", "/T /F /PID " + pi.pid) { UseShellExecute = false, CreateNoWindow = true });
          k.WaitForExit(60000);
          if (WaitForSingleObject(pi.p, 60000) != 0) throw new InvalidOperationException("a timed-out job could not be ended (pid " + pi.pid + ")");
          return -1;
        }
        if (w != 0 || !GetExitCodeProcess(pi.p, out code)) throw new Win32Exception();
        return code;
      } finally { CloseHandle(pi.p); }
    } finally {
      if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
      if (loaded) UnloadUserProfile(p, prof.profile);
      if (p != IntPtr.Zero) CloseHandle(p);
      if (l != IntPtr.Zero) CloseHandle(l);
      CloseHandle(t);
    }
  }
}
'@

# The token helper: sign-ins, an S4U token, and their groups and
# privileges (the comparison at the end, and the locked-out case).
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Security.Principal; using System.Text;
public static class VtTok {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern bool LogonUser(string u, string d, string p, int type, int prov, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, int len, out int ret);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern bool LookupPrivilegeName(string sys, IntPtr luid, StringBuilder name, ref int len);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  static IntPtr Info(IntPtr t, int cls) {
    int n; GetTokenInformation(t, cls, IntPtr.Zero, 0, out n);
    if (n == 0) throw new System.ComponentModel.Win32Exception();
    IntPtr b = Marshal.AllocHGlobal(n);
    if (!GetTokenInformation(t, cls, b, n, out n)) { Marshal.FreeHGlobal(b); throw new System.ComponentModel.Win32Exception(); }
    return b;
  }
  // TokenGroups (2): each SID, with "(deny-only)" when it is.
  public static string[] Groups(IntPtr t) {
    IntPtr b = Info(t, 2); var l = new List<string>();
    try {
      int count = Marshal.ReadInt32(b); int size = 2 * IntPtr.Size;
      for (int i = 0; i < count; i++) {
        IntPtr e = b + IntPtr.Size + i * size;
        var sid = new SecurityIdentifier(Marshal.ReadIntPtr(e)).Value;
        uint attr = (uint)Marshal.ReadInt32(e + IntPtr.Size);
        l.Add((attr & 0x10) != 0 ? sid + "(deny-only)" : sid);
      }
    } finally { Marshal.FreeHGlobal(b); }
    return l.ToArray();
  }
  // TokenPrivileges (3): each privilege's name.
  public static string[] Privs(IntPtr t) {
    IntPtr b = Info(t, 3); var l = new List<string>();
    try {
      int count = Marshal.ReadInt32(b);
      for (int i = 0; i < count; i++) {
        var sb = new StringBuilder(64); int len = 64;
        if (LookupPrivilegeName(null, b + 4 + i * 12, sb, ref len)) l.Add(sb.ToString());
      }
    } finally { Marshal.FreeHGlobal(b); }
    return l.ToArray();
  }
  // The full half of a split token (TokenLinkedToken, 19), or t.
  static IntPtr Full(IntPtr t) {
    uint type; int n; IntPtr b = Marshal.AllocHGlobal(4);
    try { if (!GetTokenInformation(t, 18, b, 4, out n)) return t; type = (uint)Marshal.ReadInt32(b); } finally { Marshal.FreeHGlobal(b); }
    if (type != 3) return t; // TokenElevationTypeLimited
    // TOKEN_LINKED_TOKEN is one handle: a buffer of that size, not one
    // sized by a first call.
    IntPtr l = Marshal.AllocHGlobal(IntPtr.Size);
    try {
      if (!GetTokenInformation(t, 19, l, IntPtr.Size, out n)) throw new System.ComponentModel.Win32Exception();
      return Marshal.ReadIntPtr(l);
    } finally { Marshal.FreeHGlobal(l); }
  }
  // An S4U token by the account's UPN (WindowsIdentity's way; the
  // connector's own logon gives the name's two halves instead).
  public static object[] S4U(string upn) {
    using (var id = new WindowsIdentity(upn)) return new object[] { Groups(id.Token), Privs(id.Token) };
  }
  public static object[] SignIn(string user, string dom, string pw, int type) {
    IntPtr t; if (!LogonUser(user, dom, pw, type, 0, out t)) throw new System.ComponentModel.Win32Exception();
    try {
      IntPtr f = Full(t);
      try { return new object[] { Groups(f), Privs(f) }; } finally { if (f != t) CloseHandle(f); }
    } finally { CloseHandle(t); }
  }
  // A failed network sign-in with a wrong password; its Windows error.
  public static int BadSignIn(string user, string dom, string pw) {
    IntPtr t; if (LogonUser(user, dom, pw, 3, 0, out t)) { CloseHandle(t); return 0; }
    return Marshal.GetLastWin32Error();
  }
}
'@

function Get-Pw([string]$name) {
    (Get-SSMParameter -Name "/vtlab/$Stack/pw/$name" -WithDecryption $true -Region $Region).Value
}
function New-RandomPw {
    $b = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
    [Convert]::ToBase64String($b) + 'Aa1!'
}
function Add-ToLocal([string]$sid, [string]$member) {
    try { Add-LocalGroupMember -SID $sid -Member $member } catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
}
function Remove-FromLocal([string]$sid, [string]$member) {
    try { Remove-LocalGroupMember -SID $sid -Member $member } catch [Microsoft.PowerShell.Commands.MemberNotFoundException] { }
}

# Local accounts of this computer for the cases: an installer (in
# Administrators, so its token is split by User Account Control) and a
# local standard member. Their passwords stay in this process. Made, or
# given a new password if an earlier run left them.
$local = @{}
foreach ($u in @(@{ n = 'vtlocaladm'; admin = $true }, @{ n = 'vtlocalstd'; admin = $false })) {
    $pw = New-RandomPw
    $sec = ConvertTo-SecureString $pw -AsPlainText -Force
    if (Get-LocalUser -Name $u.n -ErrorAction SilentlyContinue) { Set-LocalUser -Name $u.n -Password $sec }
    else { New-LocalUser -Name $u.n -Password $sec -PasswordNeverExpires | Out-Null }
    if ($u.admin) { Add-ToLocal S-1-5-32-544 $u.n }
    $local[$u.n] = $pw
}
function Pw-Of([string]$user) {
    if ($user -like 'VTLAB\*') { Get-Pw ($user -replace '^VTLAB\\', '') } else { $local[$user] }
}

# Run a program (the tested build unless named) as $user, signed in
# interactively (VtRun): $elevated with the full half of the
# administrator's split token, as the consent prompt gives it; otherwise
# with the account's token as it is. Returns exit code and output. The
# job's folder is the user's for this job only.
function Invoke-Agent([string]$user, [string]$agentArgs, [bool]$elevated = $true, [string]$program = $Exe, [int]$timeoutSec = 600) {
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $dir = Join-Path $Work $id
    New-Item -ItemType Directory $dir | Out-Null
    & icacls $dir /grant "${user}:(OI)(CI)M" | Out-Null
    $out = Join-Path $dir 'out.txt'
    $cmd = Join-Path $dir 'job.cmd'
    Set-Content $cmd "@`"$program`" $agentArgs > `"$out`" 2>&1`r`n@exit /b %errorlevel%" -Encoding ASCII
    $name = $user; $dom = '.'
    if ($user -like '*\*') { $dom, $name = $user -split '\\', 2 }
    $code = [VtRun]::Run($name, $dom, (Pw-Of $user), "cmd.exe /d /c `"$cmd`"", 'C:\Windows\System32', $timeoutSec, $elevated)
    if ($code -eq -1) { $code = 'timeout'; Start-Sleep 1 }
    $text = if (Test-Path $out) { (Get-Content $out -Raw -Encoding UTF8) } else { '' }
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    [pscustomobject]@{ Code = $code; Text = "$text".Trim() }
}

# What a pairing named $n leaves on this computer.
$notOurs = @()
function Get-Left([string]$n) {
    $left = @()
    if (Get-Service "vettid-agent-$n" -ErrorAction SilentlyContinue) { $left += "service vettid-agent-$n" }
    # A foreign service a case made itself ($script:notOurs) is not left
    # by the connector.
    $left += @(Get-Service 'vettid-agent-member-check-*' -ErrorAction SilentlyContinue | Where-Object { $script:notOurs -notcontains $_.Name } | ForEach-Object { "service $($_.Name)" })
    foreach ($p in "C:\Program Files\VettID\$n", "C:\ProgramData\VettID\agent\$n", "C:\ProgramData\VettID\agent\$n.json") {
        if (Test-Path $p) { $left += $p }
    }
    # Run accounts are vtdr-<hash of the name>-<slot>; any left after an
    # uninstall is listed (only this case's pairing exists at a time).
    $left += @(Get-LocalUser -Name 'vtdr-*' -ErrorAction SilentlyContinue | ForEach-Object { "account $($_.Name)" })
    ($left -join '; ')
}

# An uninstall that went through: exit 0, or exit 1 with the service
# account's profile as the only thing it lists as left (Windows may hold
# the profile for a while; uninstall waits about 2 minutes for it), and
# nothing of the pairing left. Uninstall lists what is left one per line,
# indented by two spaces.
function Test-Uninstalled($u, [string]$leftAfter) {
    $listed = @(("$($u.Text)" -split "`r?`n") | Where-Object { $_ -match '^  \S' })
    $profileOnly = $listed.Count -eq 1 -and $listed[0] -like "  the service account's profile*"
    ("$($u.Code)" -eq '0' -or ("$($u.Code)" -eq '1' -and $profileOnly)) -and -not $leftAfter
}

# One row. $expect: 'pass' (installed, and nothing left once
# uninstalled), 'record' (no expectation), 'text:<words>' (exit 0 and the
# words), 'refused' (a non-zero exit), or the words of a refusal (refused
# with them, and nothing left). $extra, if given, is a further check that
# must hold too, and its reason goes in the note.
function Add-Result($case, $member, $installer, $expect, $r, $leftInstalled, $leftAfter, $note, $uninstall = $null, $extra = $null) {
    $ok = switch -Wildcard ($expect) {
        'pass' { "$($r.Code)" -eq '0' -and ($null -eq $uninstall -or (Test-Uninstalled $uninstall $leftAfter)) }
        'record' { $null }
        'text:*' { "$($r.Code)" -eq '0' -and $r.Text -like "*$($expect.Substring(5))*" }
        'refused' { "$($r.Code)" -ne '0' }
        default { "$($r.Code)" -ne '0' -and $r.Text -like "*$expect*" -and -not $leftAfter }
    }
    if ($null -ne $extra) {
        if (-not $extra.ok) { $ok = $false }
        $note = "$note $($extra.why)".Trim()
    }
    if ($null -ne $uninstall -and "$($uninstall.Code)" -ne '0') { $note = "$note uninstall exit $($uninstall.Code): $($uninstall.Text -replace '\s+', ' ')".Trim() }
    $results.Add([pscustomobject]@{
            case = $case; member = $member; installer = $installer; expected = $expect
            result = if ("$($r.Code)" -eq '0') { 'installed' } else { 'refused' }
            matches = if ($null -eq $ok) { 'n/a' } elseif ($ok) { 'yes' } else { 'NO' }
            exit = $r.Code; text = ($r.Text -replace '\s+', ' '); while_installed = $leftInstalled; left_after_uninstall = $leftAfter; note = $note
        })
    Log "case $case done"
}

# A case run so that an error in it is recorded and the next one runs.
# Get-Agrees: whether the check's first decision for an account ($first,
# a result row) agrees with one of its real sign-in tokens (the row's
# fields for kind $k): a token that is an administrator's, holds a
# refused privilege or holds a take-over group must have been refused
# with the text for one of those it has; one with none of them must have
# installed.
# The refused privileges of a sign-in token of kind $k that the decision
# is judged by. Windows gives every account a service runs under
# SeImpersonatePrivilege, through the group SERVICE (S-1-5-6): expected
# in a service sign-in, so left out there, and only that one.
function Get-RefusedPrivs($privs, $groups, [string]$k, $refusedPrivs) {
    $byService = $k -eq 'service' -and @($groups | Where-Object { ($_ -replace '\(deny-only\)$', '') -eq 'S-1-5-6' }).Count
    @($privs | Where-Object { $refusedPrivs -contains $_ -and -not ($byService -and $_ -eq 'SeImpersonatePrivilege') })
}

function Get-Agrees($row, [string]$k, $first, [string]$account, $exceptions) {
    if (-not $first) { return 'not installed for' }
    if ($exceptions -contains $account) { return 'n/a' }
    $texts = @()
    if ($row["${k}_administrator"]) { $texts += "*$admin*" }
    if ($row["${k}_refused_privileges"]) { $texts += "*$right*" }
    if ($row["${k}_takeover"]) { $texts += "*$takeOver*" }
    if (-not $texts) { return [bool]($first.result -eq 'installed') }
    if ($first.result -ne 'refused') { return $false }
    return [bool]@($texts | Where-Object { $first.text -like $_ }).Count
}

function Invoke-Case([string]$case, [scriptblock]$body) {
    Log "case $case"
    try { & $body } catch {
        $msg = "$($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
        Log "case $case ERROR: $msg"
        $results.Add([pscustomobject]@{ case = $case; matches = 'ERROR'; note = $msg })
    }
    Save-Results
}

function Name-Of([string]$case) {
    $n = 'c-' + ($case -replace '[^a-z0-9-]', '')
    if ($n.Length -gt 32) { $n = $n.Substring(0, 32) }
    $n
}

# One install, then uninstall if it installed.
function Test-Install([string]$case, [string]$member, [string]$installer, [string]$expect, [string]$note = '', $extra = $null) {
    $n = Name-Of $case
    $r = Invoke-Agent $installer "install --name $n --member $member --yes"
    $during = Get-Left $n
    $u = $null
    if ("$($r.Code)" -eq '0') {
        $u = Invoke-Agent $installer "uninstall --name $n --yes"
        $after = Get-Left $n
    } else { $after = $during }
    if ($extra -is [scriptblock]) { $extra = & $extra $r }
    Add-Result $case $member $installer $expect $r $during $after $note $u $extra
}

# What this run changes on the computer, put back at the end whatever
# happened: the firewall rule, the clock, group members, user rights.
$clock = $null
$rightsInf = 'C:\vtlab\rights-orig.inf'
# Each step is tried by itself: one that fails (the controller gone,
# say) is logged and the others still run.
function Restore-Step([string]$what, [scriptblock]$step) {
    try { & $step } catch { Log "putting back $what failed: $($_.Exception.Message)" }
}
function Restore-All {
    Restore-Step 'the firewall rule' { Remove-NetFirewallRule -DisplayName vtlab-no-dc -ErrorAction SilentlyContinue }
    Restore-Step 'the clock' {
        if ($null -ne $script:clock) {
            Set-Date ($script:clock.at + $script:clock.watch.Elapsed) | Out-Null
            $script:clock = $null
            Start-Service w32time; & w32tm.exe /resync /force | Out-Null
        }
    }
    Restore-Step 'INTERACTIVE in Backup Operators' { Remove-FromLocal 'S-1-5-32-551' 'NT AUTHORITY\INTERACTIVE' }
    Restore-Step 'VT-Later in Administrators' { Remove-FromLocal 'S-1-5-32-544' 'VTLAB\VT-Later' }
    Restore-Step 'the user rights' {
        if (Test-Path $rightsInf) {
            secedit /configure /db C:\vtlab\rights-restore.sdb /cfg $rightsInf /areas USER_RIGHTS | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "secedit exit $LASTEXITCODE" }
            Remove-Item $rightsInf, C:\vtlab\rights-restore.sdb -Force -ErrorAction SilentlyContinue
        }
    }
}

$admin = 'is an administrator on this computer'
$right = 'holds a right on this computer'
$noDc = 'no domain controller could be reached'
# A take-over group's refusal, any group (Hyper-V Administrators is
# translated); the case below names docker-users and how.
$takeOver = 'is in the group * on this computer'

$stopped = $null
try {
    # An earlier run stopped part way: what it changed is put back, and
    # its pairings (all named c-...) are uninstalled first.
    Restore-All
    foreach ($s in @(Get-Service 'vettid-agent-c-*' -ErrorAction SilentlyContinue)) {
        $n = $s.Name -replace '^vettid-agent-', ''
        $u = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
        Log "an earlier run's pairing $n uninstalled: exit $($u.Code)"
    }

    # ---- 1. One account per case, installed by a local administrator. ----
    # First: a member whose UPN is not DOMAIN\name's halves. The logon is
    # made with the name's two halves; Windows documents a UPN for it.
    Invoke-Case 'upn-differs' { Test-Install 'upn-differs' 'VTLAB\vt-upn' 'vtlocaladm' 'pass' 'UPN upn.differs@vt.lab' }
    Invoke-Case 'upn-suffix' { Test-Install 'upn-suffix' 'VTLAB\vt-upnsfx' 'vtlocaladm' 'pass' 'UPN vt-upnsfx@corp.example' }
    # vt-b, an administrator here, has the UPN vt-a@vt.lab: the check of
    # vt-a must never be made with vt-b's token (a refusal as an
    # administrator would say it was).
    Invoke-Case 'name-is-upn-prefix' { Test-Install 'name-is-upn-prefix' 'VTLAB\vt-a' 'vtlocaladm' 'pass' 'vt-b (an administrator) has the UPN vt-a@vt.lab' }
    Invoke-Case 'std' { Test-Install 'std' 'VTLAB\vt-std' 'vtlocaladm' 'pass' }
    Invoke-Case 'direct-admin' { Test-Install 'direct-admin' 'VTLAB\vt-ladm' 'vtlocaladm' $admin }
    Invoke-Case 'group-admin' { Test-Install 'group-admin' 'VTLAB\vt-g1' 'vtlocaladm' $admin }
    Invoke-Case 'nested-admin' { Test-Install 'nested-admin' 'VTLAB\vt-nest' 'vtlocaladm' $admin 'global VT-Inner in universal VT-Outer in Administrators' }
    Invoke-Case 'domlocal-admin' { Test-Install 'domlocal-admin' 'VTLAB\vt-dl' 'vtlocaladm' $admin 'domain local group in Administrators' }
    Invoke-Case 'domain-admins' { Test-Install 'domain-admins' 'VTLAB\vt-dadm' 'vtlocaladm' $admin }
    Invoke-Case 'backup-operators' { Test-Install 'backup-operators' 'VTLAB\vt-backup' 'vtlocaladm' $right }
    Invoke-Case 'debug-right' { Test-Install 'debug-right' 'VTLAB\vt-debug' 'vtlocaladm' $right 'SeDebugPrivilege through its group' }
    Invoke-Case 'docker-users-group' { Test-Install 'docker-users-group' 'VTLAB\vt-dock' 'vtlocaladm' 'is in the group docker-users on this computer (through one of its groups)' 'global VT-Docker in the member''s own docker-users' }
    Invoke-Case 'rdp-users' { Test-Install 'rdp-users' 'VTLAB\vt-rdu' 'vtlocaladm' 'pass' 'Remote Desktop Users is not an administrator' }
    Invoke-Case 'protected-users' { Test-Install 'protected-users' 'VTLAB\vt-prot' 'vtlocaladm' 'record' }
    Invoke-Case 'disabled' { Test-Install 'disabled' 'VTLAB\vt-off' 'vtlocaladm' 'the account is disabled' }
    Invoke-Case 'no-logon-hours' { Test-Install 'no-logon-hours' 'VTLAB\vt-hours' 'vtlocaladm' 'record' 'expected: refused, outside its logon hours' }
    Invoke-Case 'expired' { Test-Install 'expired' 'VTLAB\vt-expired' 'vtlocaladm' 'the account has expired' }
    Invoke-Case 'locked-out' {
        # Six wrong passwords lock it (the lab's threshold is 5).
        $codes = foreach ($i in 1..6) { [VtTok]::BadSignIn('vt-locked', 'VTLAB', (New-RandomPw)) }
        Test-Install 'locked-out' 'VTLAB\vt-locked' 'vtlocaladm' 'the account is locked out' "wrong-password sign-ins: $($codes -join ',')"
    }
    Invoke-Case 'deny-network' { Test-Install 'deny-network' 'VTLAB\vt-denynet' 'vtlocaladm' 'may not access this computer from the network' }
    Invoke-Case 'deny-local' { Test-Install 'deny-local' 'VTLAB\vt-denyloc' 'vtlocaladm' 'record' 'denied local sign-in only: expected to install' }
    # A sign-in group in a local group holding a refused privilege: every
    # signed-in member holds it, which neither its groups nor the token
    # show.
    Invoke-Case 'interactive-in-backup' {
        Add-ToLocal S-1-5-32-551 'NT AUTHORITY\INTERACTIVE'
        try { Test-Install 'interactive-in-backup' 'VTLAB\vt-std' 'vtlocaladm' $right 'INTERACTIVE put in Backup Operators' }
        finally { Remove-FromLocal S-1-5-32-551 'NT AUTHORITY\INTERACTIVE' }
    }
    Invoke-Case 'upn-name' { Test-Install 'upn-name' 'vt-std@vt.lab' 'vtlocaladm' 'record' 'the member named by UPN' }
    Invoke-Case 'local-std' { Test-Install 'local-std' 'vtlocalstd' 'vtlocaladm' 'pass' 'a local member: no check service' }

    # ---- 2. Other installers. ----
    Invoke-Case 'installer-domain' { Test-Install 'installer-domain' 'VTLAB\vt-std' 'VTLAB\vt-inst' 'pass' 'installed by a domain account that administers this computer' }

    # ---- 3. The domain out of reach, then back. ----
    Invoke-Case 'dc-unreachable' {
        New-NetFirewallRule -DisplayName vtlab-no-dc -Direction Outbound -RemoteAddress 10.77.1.10 -Action Block | Out-Null
        try {
            & klist.exe -li 0x3e7 purge | Out-Null
            Test-Install 'dc-unreachable' 'VTLAB\vt-std' 'vtlocaladm' $noDc 'outbound to the controller blocked, SYSTEM tickets purged'
        } finally { Remove-NetFirewallRule -DisplayName vtlab-no-dc }
    }
    # The retry, the controller back: nothing of the refused run is in the
    # way.
    Invoke-Case 'dc-back' { Test-Install 'dc-back' 'VTLAB\vt-std' 'vtlocaladm' 'pass' 'the retry once the controller is reachable again' }
    # An upgrade with the controller out of reach: refused before
    # anything is stopped, since the upgrade first asks whether a domain
    # controller answers. The service still running as the same process,
    # its program as it was, and no file in its folder renamed.
    Invoke-Case 'dc-unreachable-upgrade' {
        $n = Name-Of 'dc-upgrade'
        $dir = "C:\Program Files\VettID\$n"
        $svc = "vettid-agent-$n"
        $r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-std --yes"
        if ("$($r.Code)" -ne '0') { throw "the install failed: exit $($r.Code): $($r.Text)" }
        try {
            # An unpaired connector's service stops itself after 5 idle
            # minutes (defaultIdleStop): its state is read again just
            # before the upgrade, and a service already stopped then is
            # its own reason, not the upgrade's.
            Start-Service $svc
            $started = Get-Date
            $w = New-Object System.IO.FileSystemWatcher $dir
            $w.IncludeSubdirectories = $false
            Register-ObjectEvent $w Renamed -SourceIdentifier vtlab-renamed-dc | Out-Null
            $w.EnableRaisingEvents = $true
            New-NetFirewallRule -DisplayName vtlab-no-dc -Direction Outbound -RemoteAddress 10.77.1.10 -Action Block | Out-Null
            try {
                & klist.exe -li 0x3e7 purge | Out-Null
                $before = Get-CimInstance Win32_Service -Filter "Name='$svc'"
                if ($before.State -ne 'Running') { throw "service not running before the upgrade ($($before.State), $([int]((Get-Date) - $started).TotalSeconds) s after it was started)" }
                $u = Invoke-Agent 'vtlocaladm' "install --upgrade --name $n" $true $Exe2
            } finally {
                Remove-NetFirewallRule -DisplayName vtlab-no-dc
                Start-Sleep 1
                $w.EnableRaisingEvents = $false
                $renames = @(Get-Event -SourceIdentifier vtlab-renamed-dc -ErrorAction SilentlyContinue | ForEach-Object { "$($_.SourceEventArgs.OldName)>$($_.SourceEventArgs.Name)" })
                Get-Event -SourceIdentifier vtlab-renamed-dc -ErrorAction SilentlyContinue | Remove-Event
                Unregister-Event -SourceIdentifier vtlab-renamed-dc; $w.Dispose()
            }
            $after = Get-CimInstance Win32_Service -Filter "Name='$svc'"
            $prog = Get-Hash "$dir\vettid-agent.exe"
            $same = $after.State -eq 'Running' -and $after.ProcessId -eq $before.ProcessId -and $after.StartMode -eq $before.StartMode
            $ok = $prog -eq $AgentSha256 -and $same -and $renames.Count -eq 0
            $took = [int]((Get-Date) - $started).TotalSeconds
            $idleNote = if (-not $same -and $after.State -ne 'Running' -and $took -ge 290) { "; $took s since the start, past the service's 5-minute idle stop" } else { '' }
            Add-Result 'dc-unreachable-upgrade' 'VTLAB\vt-std' 'vtlocaladm' $noDc $u (Get-Left $n) '' 'controller blocked; upgrade to the second build' $null `
                @{ ok = $ok; why = "program $prog; service $($before.State) pid $($before.ProcessId) start $($before.StartMode), after $($after.State) pid $($after.ProcessId) start $($after.StartMode)$idleNote; renames: $($renames -join ', ')" }
        } finally {
            try { Stop-Service $svc -Force } catch { }
            $x = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
            Log "dc-unreachable-upgrade: uninstall exit $($x.Code)"
        }
    }

    # ---- 4. Upgrade and repair check the member again. Installed with
    # the tested build for vt-upg; then VT-Later, a group vt-upg is in, is
    # put in Administrators, which only the token check sees: the
    # upgrade to the second build must be refused there, after the swap,
    # with the old files put back and the service able to start. A repair
    # is refused before anything changes, and passes once the group is
    # out again. ----
    $n = Name-Of 'upgrade'
    $upPath = "C:\Program Files\VettID\$n"
    $svc = "vettid-agent-$n"
    $installed = $false
    Invoke-Case 'upgrade-refused' {
        $r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-upg --yes"
        if ("$($r.Code)" -ne '0') { throw "the install for the upgrade failed: exit $($r.Code): $($r.Text)" }
        $script:installed = $true
        $before = Get-Hash "$upPath\vettid-agent.exe"
        # The renames in the program's folder during the upgrade: the swap
        # (the program to .old, the new one in) and the put-back (.old
        # over it again), seen rather than inferred.
        $w = New-Object System.IO.FileSystemWatcher $upPath
        $w.IncludeSubdirectories = $false
        Register-ObjectEvent $w Renamed -SourceIdentifier vtlab-renamed | Out-Null
        $w.EnableRaisingEvents = $true
        Add-ToLocal S-1-5-32-544 'VTLAB\VT-Later'
        try { $u = Invoke-Agent 'vtlocaladm' "install --upgrade --name $n" $true $Exe2 }
        finally {
            Remove-FromLocal S-1-5-32-544 'VTLAB\VT-Later'
            Start-Sleep 1
            $w.EnableRaisingEvents = $false
            $renames = @(Get-Event -SourceIdentifier vtlab-renamed -ErrorAction SilentlyContinue | ForEach-Object { "$($_.SourceEventArgs.OldName)>$($_.SourceEventArgs.Name)" })
            Get-Event -SourceIdentifier vtlab-renamed -ErrorAction SilentlyContinue | Remove-Event
            Unregister-Event -SourceIdentifier vtlab-renamed; $w.Dispose()
        }
        $swappedOut = $renames -contains 'vettid-agent.exe>vettid-agent.exe.old'
        $swappedIn = $renames -contains 'vettid-agent.exe.new>vettid-agent.exe'
        $putBack = $renames -contains 'vettid-agent.exe.old>vettid-agent.exe'
        # Swapped in, and put back after.
        $order = $swappedIn -and $putBack -and ([array]::LastIndexOf($renames, 'vettid-agent.exe.old>vettid-agent.exe') -gt [array]::IndexOf($renames, 'vettid-agent.exe.new>vettid-agent.exe'))
        $prog = Get-Hash "$upPath\vettid-agent.exe"; $launch = Get-Hash "$upPath\vettid-agent-launcher.exe"
        $mode = (Get-CimInstance Win32_Service -Filter "Name='$svc'").StartMode
        $started = $false
        try {
            Start-Service $svc
            $started = (Get-Service $svc).Status -eq 'Running'
        } catch { $started = "error: $($_.Exception.Message)" }
        try { Stop-Service $svc -Force } catch { }
        $ok = $before -eq $AgentSha256 -and $prog -eq $AgentSha256 -and $launch -eq $LauncherSha256 -and
        $u.Text -like '*its program is as it was*' -and $mode -ne 'Disabled' -and $started -eq $true -and $swappedOut -and $order
        Add-Result 'upgrade-refused' 'VTLAB\vt-upg' 'vtlocaladm' $admin $u (Get-Left $n) '' 'VT-Later in Administrators; upgrade to the second build' $null `
            @{ ok = $ok; why = "program before $before, after $prog; launcher after $launch; start $mode; started: $started; renames: $($renames -join ', ')" }
    }
    Invoke-Case 'repair-refused' {
        if (-not $installed) { throw 'no pairing to repair: the upgrade case did not install' }
        $before = Get-Hash "$upPath\vettid-agent.exe"
        Add-ToLocal S-1-5-32-544 'VTLAB\VT-Later'
        try { $u = Invoke-Agent 'vtlocaladm' "install --repair --name $n" $true "$upPath\vettid-agent.exe" }
        finally { Remove-FromLocal S-1-5-32-544 'VTLAB\VT-Later' }
        $after = Get-Hash "$upPath\vettid-agent.exe"
        Add-Result 'repair-refused' 'VTLAB\vt-upg' 'vtlocaladm' $admin $u (Get-Left $n) '' 'VT-Later in Administrators' $null `
            @{ ok = ($after -eq $before -and $u.Text -like '*no password or file was changed*'); why = "program before $before, after $after" }
    }
    Invoke-Case 'repair-passes' {
        if (-not $installed) { throw 'no pairing to repair: the upgrade case did not install' }
        $u = Invoke-Agent 'vtlocaladm' "install --repair --name $n" $true "$upPath\vettid-agent.exe"
        Add-Result 'repair-passes' 'VTLAB\vt-upg' 'vtlocaladm' 'text:Repaired pairing' $u (Get-Left $n) '' 'VT-Later out again'
    }
    Invoke-Case 'upgrade-uninstall' {
        if (-not $installed) { return }
        $x = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
        $after = Get-Left $n
        Add-Result 'upgrade-uninstall' 'VTLAB\vt-upg' 'vtlocaladm' 'pass' ([pscustomobject]@{ Code = 0; Text = '' }) '' $after 'the upgrade cases'' pairing removed' $x
    }

    # ---- 5. Leftover check services, as an interrupted install leaves
    # them: status names one, uninstall removes it, and so does the next
    # install. A foreign service of that name is left alone, and the
    # install refused. ----
    function New-CheckName { 'vettid-agent-member-check-' + -join ((1..16) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) }
    # A leftover as the connector makes it, its stored command line
    # checked to be exactly that.
    function New-Leftover([string]$pairing) {
        $name = New-CheckName
        $bin = "`"C:\Program Files\VettID\$pairing\vettid-agent.exe`" member-check --sid S-1-5-18"
        New-Service -Name $name -BinaryPathName $bin -StartupType Manual | Out-Null
        $stored = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$name").ImagePath
        if ($stored -ne $bin) { throw "the leftover $name was stored as [$stored], not [$bin]" }
        $name
    }
    Invoke-Case 'leftover-check-service' {
        $n = Name-Of 'leftover'
        $r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-std --yes"
        if ("$($r.Code)" -ne '0') { throw "the install failed: exit $($r.Code): $($r.Text)" }
        $lo = New-Leftover $n
        $st = Invoke-Agent 'vtlocaladm' "status --name $n"
        $during = Get-Left $n
        $u = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
        $gone1 = -not (Get-Service $lo -ErrorAction SilentlyContinue)
        # And the next install removes one.
        $n2 = Name-Of 'leftover-next'
        $lo2 = New-Leftover $n2
        $r2 = Invoke-Agent 'vtlocaladm' "install --name $n2 --member VTLAB\vt-std --yes"
        $gone2 = -not (Get-Service $lo2 -ErrorAction SilentlyContinue)
        $u2 = Invoke-Agent 'vtlocaladm' "uninstall --name $n2 --yes"
        $after = (@((Get-Left $n), (Get-Left $n2)) | Where-Object { $_ }) -join '; '
        $ok = $st.Text -like "*$lo*" -and $gone1 -and "$($r2.Code)" -eq '0' -and $gone2 -and (Test-Uninstalled $u2 (Get-Left $n2))
        Add-Result 'leftover-check-service' 'VTLAB\vt-std' 'vtlocaladm' 'pass' $r $during $after "status: $($st.Text -replace '\s+',' ')" $u `
            @{ ok = $ok; why = "status names $lo`: $($st.Text -like "*$lo*"); removed by uninstall: $gone1; next install exit $($r2.Code), removed $lo2`: $gone2" }
    }
    Invoke-Case 'foreign-check-name' {
        $fo = New-CheckName
        New-Service -Name $fo -BinaryPathName 'C:\Windows\System32\cmd.exe /c exit' -StartupType Manual | Out-Null
        $script:notOurs = @($fo)
        try {
            Test-Install 'foreign-check-name' 'VTLAB\vt-std' 'vtlocaladm' 'left alone' "a service $fo that is not the check" {
                param($r) @{ ok = ($r.Text -like "*$fo*" -and [bool](Get-Service $fo -ErrorAction SilentlyContinue)); why = "named and still there" }
            }
        } finally { $script:notOurs = @(); & sc.exe delete $fo | Out-Null }
    }

    # ---- 6. The member uses its pairing; another user can't (both signed
    # in interactively, as every start is). Then the token comparison,
    # which needs sign-ins as a batch job and as a service: granted to the
    # accounts here, and taken back at the end. ----
    $compared = 'vt-std', 'vt-upn', 'vt-upnsfx', 'vt-a', 'vt-ladm', 'vt-g1', 'vt-nest', 'vt-dl', 'vt-dadm', 'vt-backup', 'vt-debug', 'vt-rdu', 'vt-dock', 'vt-prot', 'vt-inst', 'vt-denynet', 'vt-denyloc'
    Invoke-Case 'sign-in-rights' {
        $db = 'C:\vtlab\rights.sdb'; $inf = 'C:\vtlab\rights.inf'
        secedit /export /cfg $rightsInf /areas USER_RIGHTS | Out-Null
        $sids = foreach ($a in $compared) { '*' + (New-Object System.Security.Principal.NTAccount("VTLAB\$a")).Translate([System.Security.Principal.SecurityIdentifier]).Value }
        $lines = [System.Collections.Generic.List[string]](Get-Content $rightsInf)
        foreach ($r in 'SeBatchLogonRight', 'SeServiceLogonRight') {
            $i = $lines.FindIndex([Predicate[string]] { param($l) $l -like "$r *" })
            if ($i -ge 0) { $lines[$i] += ',' + ($sids -join ',') } else { $lines.Insert($lines.IndexOf('[Privilege Rights]') + 1, "$r = " + ($sids -join ',')) }
        }
        Set-Content $inf $lines -Encoding Unicode
        secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "granting the sign-in rights failed: $LASTEXITCODE" }
        Remove-Item $inf, $db -Force
    }

    Invoke-Case 'member-status' {
        $n = Name-Of 'use'
        $r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-std --yes"
        if ("$($r.Code)" -ne '0') { throw "the install failed: exit $($r.Code): $($r.Text)" }
        try {
            $m = Invoke-Agent 'VTLAB\vt-std' "status --name $n" $false
            $o = Invoke-Agent 'VTLAB\vt-rdu' "status --name $n" $false
        } finally { $u = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes" }
        $after = Get-Left $n
        Add-Result 'member-status' 'VTLAB\vt-std' 'VTLAB\vt-std' 'text:Not paired.' $m '' $after 'its own pairing, not elevated'
        Add-Result 'other-user-status' 'VTLAB\vt-rdu' 'VTLAB\vt-rdu' 'refused' $o '' $after 'another user, not elevated' $u `
            @{ ok = ($o.Text -like '*vettid-agent status:*' -and $o.Text -notlike '*Not paired*'); why = 'refused by the connector itself, telling nothing of the pairing' }
    }

    # ---- 7. The clock 10 minutes fast: set back by a stopwatch, and
    # checked. ----
    Invoke-Case 'clock-10min-fast' {
        Stop-Service w32time
        $script:clock = @{ at = Get-Date; watch = [System.Diagnostics.Stopwatch]::StartNew() }
        Set-Date $script:clock.at.AddMinutes(10) | Out-Null
        & klist.exe -li 0x3e7 purge | Out-Null
        try { Test-Install 'clock-10min-fast' 'VTLAB\vt-std' 'vtlocaladm' 'record' 'Kerberos allows 5 minutes: expected refused, either text' }
        finally {
            $want = $script:clock.at + $script:clock.watch.Elapsed
            Set-Date $want | Out-Null
            $script:clock = $null
            Start-Service w32time; & w32tm.exe /resync /force | Out-Null
            $skew = [math]::Abs(((Get-Date) - ($want + [timespan]::FromSeconds(1))).TotalSeconds)
            $last = $results[$results.Count - 1]
            if ($last.case -eq 'clock-10min-fast') { $last.note = "$($last.note) clock set back, off by about $([int]$skew) s".Trim() }
            if ($skew -gt 60) { throw "the clock is $([int]$skew) s off after the case" }
        }
    }

    # ---- 8. The token Windows builds for S4U (by UPN: WindowsIdentity's
    # way; the connector's own logon uses the name's two halves, which the
    # cases above test) against real sign-ins (interactive, batch,
    # service), per account, and the check's decision against the full
    # sign-in token: groups (deny-only ones marked) and privileges only in
    # the sign-in token, any of them in Administrators, and whether the
    # full token is an administrator's or holds a refused privilege (in a
    # service sign-in, not SeImpersonatePrivilege: Get-RefusedPrivs). A
    # split token (User Account Control) is compared by its full half. A
    # sign-in that fails is "not shown", never agreement. ----
    Invoke-Case 'token-comparison' {
        $refusedPrivs = 'SeDebugPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege',
        'SeTcbPrivilege', 'SeImpersonatePrivilege', 'SeCreateTokenPrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeManageVolumePrivilege', 'SeRelabelPrivilege'
        $adminSids = @(Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { $_.SID.Value })
        # The groups whose members can take over the computer: Hyper-V
        # Administrators by its SID, and this computer's own docker-users.
        $takeOverSids = @('S-1-5-32-578')
        $dg = Get-LocalGroup -Name 'docker-users' -ErrorAction SilentlyContinue
        if ($dg) { $takeOverSids += $dg.SID.Value }
        $upns = @{ 'vt-upn' = 'upn.differs@vt.lab'; 'vt-upnsfx' = 'vt-upnsfx@corp.example'; 'vt-a' = 'a.real@vt.lab' }
        # Accounts whose decision is not about their token's groups: the
        # network sign-in is denied to vt-denynet, and Protected Users may
        # refuse the S4U logon.
        $exceptions = 'vt-denynet', 'vt-prot'
        foreach ($a in $compared) {
            $row = [ordered]@{ account = $a }
            $upn = if ($upns[$a]) { $upns[$a] } else { "$a@vt.lab" }
            try { $s4u = [VtTok]::S4U($upn) } catch { $s4u = $null; $row.s4u_error = $_.Exception.GetBaseException().Message }
            $first = $results | Where-Object { $_.member -eq "VTLAB\$a" -and $_.installer -eq 'vtlocaladm' -and $_.matches -ne 'ERROR' } | Select-Object -First 1
            $row.check = if ($first) { "$($first.result): $($first.text)" } else { 'not installed for' }
            $pw = Get-Pw $a
            foreach ($kind in @(@('interactive', 2), @('batch', 4), @('service', 5))) {
                $k = $kind[0]
                try {
                    $si = [VtTok]::SignIn($a, 'VTLAB', $pw, $kind[1])
                    $groups, $privs = $si[0], $si[1]
                    $row["${k}_shown"] = 'yes'
                    $plain = @($groups | ForEach-Object { $_ -replace '\(deny-only\)$', '' })
                    $row["${k}_deny_only"] = (@($groups | Where-Object { $_ -like '*(deny-only)' }) -join ' ')
                    $row["${k}_administrator"] = ($plain -contains 'S-1-5-32-544') -or [bool]@($plain | Where-Object { $adminSids -contains $_ }).Count
                    $row["${k}_refused_privileges"] = ((Get-RefusedPrivs $privs $groups $k $refusedPrivs) -join ' ')
                    if ($k -eq 'service') { $row.service_impersonate_by_service = $privs -contains 'SeImpersonatePrivilege' }
                    $row["${k}_takeover"] = (@($plain | Where-Object { $takeOverSids -contains $_ }) -join ' ')
                    if ($s4u) {
                        $s4uPlain = @($s4u[0] | ForEach-Object { $_ -replace '\(deny-only\)$', '' })
                        $only = @($plain | Where-Object { $s4uPlain -notcontains $_ })
                        $row["only_in_$k"] = ($only -join ' ')
                        $row["only_in_${k}_in_admins"] = (@($only | Where-Object { $adminSids -contains $_ }) -join ' ')
                        $row["privileges_only_in_$k"] = (@($privs | Where-Object { $s4u[1] -notcontains $_ }) -join ' ')
                    }
                    # The decision against the full sign-in token
                    # (Get-Agrees).
                    $row["${k}_agrees"] = Get-Agrees $row $k $first $a $exceptions
                } catch {
                    $row["${k}_shown"] = 'no'
                    $row["${k}_agrees"] = 'not shown'
                    $row["${k}_error"] = $_.Exception.GetBaseException().Message
                }
            }
            Remove-Variable pw
            $tokens.Add([pscustomobject]$row)
            Save-Results
        }
        # One row in results.csv for the whole comparison: NO when any
        # decision disagrees with the sign-in token, or a sign-in that
        # should work is not shown. Expected not shown: vt-denyloc's
        # interactive sign-in (denied), and vt-prot's batch and service
        # sign-ins (Protected Users). vt-inst is never a member.
        $mayFail = @{ 'vt-denyloc' = @('interactive'); 'vt-prot' = @('batch', 'service') }
        $problems = @(foreach ($t in $tokens) {
                if ($t.s4u_error -and $exceptions -notcontains $t.account) { "$($t.account): no S4U token" }
                foreach ($k in 'interactive', 'batch', 'service') {
                    $shown = $t."${k}_shown"; $agrees = $t."${k}_agrees"
                    if ($shown -eq 'no') { if ($mayFail[$t.account] -notcontains $k) { "$($t.account) $k`: not shown" } }
                    elseif ($agrees -is [bool] -and -not $agrees) { "$($t.account) $k`: disagrees" }
                    elseif ($agrees -is [string] -and $agrees -eq 'not installed for' -and $t.account -ne 'vt-inst') { "$($t.account): its install case did not run" }
                }
            }) | Select-Object -Unique
        $results.Add([pscustomobject]@{
                case = 'token-comparison'; member = "$($tokens.Count) accounts"; expected = 'agrees'; result = 'compared'
                matches = if ($tokens.Count -eq $compared.Count -and -not $problems) { 'yes' } else { 'NO' }
                note = if ($problems) { $problems -join '; ' } else { "$($tokens.Count) of $($compared.Count) accounts compared; see tokens.json" }
            })
    }
} catch {
    # A stop outside a case: recorded, and the run's status is a failure.
    $stopped = "$($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    Log "the run stopped: $stopped"
} finally {
    Restore-All
    foreach ($u in @($local.Keys)) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue }
    $local.Clear()
    Log "run $RunId ended"
    Save-Results
    # "done" only for a run that went through to its end.
    if (-not $stopped) { Write-S3Object -BucketName $Bucket -Key "results/$RunId/done" -Content (Get-Date -Format o) -Region $Region | Out-Null }
}
# The run's own status, not the last native command's.
if ($stopped) { exit 1 }
exit 0
