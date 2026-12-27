# The cases, on the member computer, as SYSTEM (run.sh sends it as one
# Run Command). For each: install a pairing for an account as an
# elevated administrator, record exit code and text, see what is there,
# uninstall, record what was left. Then the token comparison per account.
# Results go to the bucket (results/), never a password: passwords are
# read from the parameters into memory, handed to Task Scheduler for a
# job's logon, and dropped.
param([string]$Bucket, [string]$Region, [string]$Stack, [string]$AgentSha256, [string]$LauncherSha256)
$ErrorActionPreference = 'Stop'
$Prog = 'C:\Program Files\VettIDTest'
$Exe = Join-Path $Prog 'vettid-agent.exe'
$Work = 'C:\vtlab\jobs'
$results = New-Object System.Collections.Generic.List[object]
function Log($m) { Add-Content C:\vtlab\runner.log "$(Get-Date -Format o) $m" }

# ---- Set-up: the build in an administrator-only folder. ----
New-Item -ItemType Directory -Force $Prog, $Work | Out-Null
# The build is the one named by its hashes, or nothing runs.
foreach ($b in @(@('vettid-agent.exe', $AgentSha256), @('vettid-agent-launcher.exe', $LauncherSha256))) {
    $dst = Join-Path $Prog $b[0]
    Read-S3Object -BucketName $Bucket -Key "build/$($b[0])" -File $dst -Region $Region | Out-Null
    $got = (Get-FileHash $dst -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($b[1] -notmatch '^[0-9a-f]{64}$' -or $got -ne $b[1]) {
        Log "$($b[0]): sha256 $got, not the $($b[1]) asked for; stopping"
        Write-S3Object -BucketName $Bucket -Key 'results/hash-mismatch' -Content "$($b[0]) $got" -Region $Region | Out-Null
        exit 3
    }
}
Log "build: vettid-agent.exe $AgentSha256, vettid-agent-launcher.exe $LauncherSha256"
& icacls $Work /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null

function Get-Pw([string]$name) {
    (Get-SSMParameter -Name "/vtlab/$Stack/pw/$name" -WithDecryption $true -Region $Region).Value
}
function New-RandomPw {
    $b = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
    [Convert]::ToBase64String($b) + 'Aa1!'
}

# Local accounts of this computer for the cases: an installer (in
# Administrators, so its token is split by User Account Control) and a
# local standard member. Their passwords stay in this process.
$local = @{}
foreach ($u in @(@{ n = 'vtlocaladm'; admin = $true }, @{ n = 'vtlocalstd'; admin = $false })) {
    $pw = New-RandomPw
    New-LocalUser -Name $u.n -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -PasswordNeverExpires | Out-Null
    if ($u.admin) { Add-LocalGroupMember -SID S-1-5-32-544 -Member $u.n }
    $local[$u.n] = $pw
}
function Pw-Of([string]$user) {
    if ($user -like 'VTLAB\*') { Get-Pw ($user -replace '^VTLAB\\', '') } else { $local[$user] }
}

# Run the agent as $user through a one-off scheduled task: $elevated gives
# "run with highest privileges" (the administrator's full token, as a
# consent prompt would); otherwise the account's ordinary token. Returns
# exit code and output. The job's folder is the user's for this job only.
function Invoke-Agent([string]$user, [string]$agentArgs, [bool]$elevated = $true, [int]$timeoutSec = 600) {
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $dir = Join-Path $Work $id
    New-Item -ItemType Directory $dir | Out-Null
    & icacls $dir /grant "${user}:(OI)(CI)M" | Out-Null
    $out = Join-Path $dir 'out.txt'
    $cmd = Join-Path $dir 'job.cmd'
    Set-Content $cmd "@`"$Exe`" $agentArgs > `"$out`" 2>&1`r`n@exit /b %errorlevel%" -Encoding ASCII
    $level = if ($elevated) { 'Highest' } else { 'Limited' }
    $task = "vtlab-job-$id"
    $pw = Pw-Of $user
    Register-ScheduledTask -TaskName $task -User $user -Password $pw -RunLevel $level `
        -Action (New-ScheduledTaskAction -Execute cmd.exe -Argument "/c `"$cmd`"") | Out-Null
    Remove-Variable pw
    Start-ScheduledTask -TaskName $task
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    do { Start-Sleep 2; $t = Get-ScheduledTask -TaskName $task } while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
    $info = Get-ScheduledTaskInfo -TaskName $task
    $timedOut = $t.State -eq 'Running'
    if ($timedOut) { Stop-ScheduledTask -TaskName $task }
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
    $text = if (Test-Path $out) { (Get-Content $out -Raw) } else { '' }
    Remove-Item $dir -Recurse -Force
    [pscustomobject]@{ Code = if ($timedOut) { 'timeout' } else { $info.LastTaskResult }; Text = "$text".Trim() }
}

# What a pairing named $n leaves on this computer.
function Get-Left([string]$n) {
    $left = @()
    if (Get-Service "vettid-agent-$n" -ErrorAction SilentlyContinue) { $left += "service vettid-agent-$n" }
    $left += @(Get-Service 'vettid-agent-member-check-*' -ErrorAction SilentlyContinue | ForEach-Object { "service $($_.Name)" })
    foreach ($p in "C:\Program Files\VettID\$n", "C:\ProgramData\VettID\agent\$n", "C:\ProgramData\VettID\agent\$n.json") {
        if (Test-Path $p) { $left += $p }
    }
    # Run accounts are vtdr-<hash of the name>-<slot>; any left after an
    # uninstall is listed (only this case's pairing exists at a time).
    $left += @(Get-LocalUser -Name 'vtdr-*' -ErrorAction SilentlyContinue | ForEach-Object { "account $($_.Name)" })
    ($left -join '; ')
}

function Add-Result($case, $member, $installer, $expect, $r, $leftInstalled, $leftAfter, $note) {
    $ok = switch -Wildcard ($expect) {
        'pass' { "$($r.Code)" -eq '0' }
        'record' { $null }
        default { "$($r.Code)" -ne '0' -and $r.Text -like "*$expect*" }
    }
    $results.Add([pscustomobject]@{
            case = $case; member = $member; installer = $installer; expected = $expect
            result = if ("$($r.Code)" -eq '0') { 'installed' } else { 'refused' }
            matches = if ($null -eq $ok) { 'n/a' } elseif ($ok) { 'yes' } else { 'NO' }
            exit = $r.Code; text = ($r.Text -replace '\s+', ' '); while_installed = $leftInstalled; left_after_uninstall = $leftAfter; note = $note
        })
    Log "case $case done"
}

# One install, then uninstall if it installed.
function Test-Install([string]$case, [string]$member, [string]$installer, [string]$expect, [string]$note = '', [string]$extra = '') {
    # A pairing name: 1 to 32 lowercase letters, digits or hyphens.
    $n = 'c-' + ($case -replace '[^a-z0-9-]', '')
    if ($n.Length -gt 32) { $n = $n.Substring(0, 32) }
    $r = Invoke-Agent $installer "install --name $n --member $member --yes $extra"
    $during = Get-Left $n
    $after = ''
    if ("$($r.Code)" -eq '0') {
        $u = Invoke-Agent $installer "uninstall --name $n --yes"
        if ("$($u.Code)" -ne '0') { $note = "$note uninstall exit $($u.Code): $($u.Text)".Trim() }
        $after = Get-Left $n
    } else { $after = $during }
    Add-Result $case $member $installer $expect $r $during $after $note
}

$admin = 'is an administrator on this computer'
$right = 'holds a right on this computer'
$noDc = 'no domain controller could be reached'
$refused = 'and Windows refused'

# ---- 1. One account per case, installed by a local administrator. ----
# First: a member whose UPN is not DOMAIN\name's halves. The logon is
# made with the name's two halves; Windows documents a UPN for it.
Test-Install 'upn-differs' 'VTLAB\vt-upn' 'vtlocaladm' 'pass' 'UPN upn.differs@vt.lab'
Test-Install 'upn-suffix' 'VTLAB\vt-upnsfx' 'vtlocaladm' 'pass' 'UPN vt-upnsfx@corp.example'
Test-Install 'std' 'VTLAB\vt-std' 'vtlocaladm' 'pass'
Test-Install 'direct-admin' 'VTLAB\vt-ladm' 'vtlocaladm' $admin
Test-Install 'group-admin' 'VTLAB\vt-g1' 'vtlocaladm' $admin
Test-Install 'nested-admin' 'VTLAB\vt-nest' 'vtlocaladm' $admin 'global VT-Inner in universal VT-Outer in Administrators'
Test-Install 'domlocal-admin' 'VTLAB\vt-dl' 'vtlocaladm' $admin 'domain local group in Administrators'
Test-Install 'domain-admins' 'VTLAB\vt-dadm' 'vtlocaladm' $admin
Test-Install 'backup-operators' 'VTLAB\vt-backup' 'vtlocaladm' $right
Test-Install 'debug-right' 'VTLAB\vt-debug' 'vtlocaladm' $right 'SeDebugPrivilege through its group'
Test-Install 'rdp-users' 'VTLAB\vt-rdu' 'vtlocaladm' 'pass' 'Remote Desktop Users is not an administrator'
Test-Install 'protected-users' 'VTLAB\vt-prot' 'vtlocaladm' 'record'
Test-Install 'disabled' 'VTLAB\vt-off' 'vtlocaladm' 'the account is disabled'
Test-Install 'no-logon-hours' 'VTLAB\vt-hours' 'vtlocaladm' 'record' 'expected: refused, outside its logon hours'
Test-Install 'expired' 'VTLAB\vt-expired' 'vtlocaladm' 'the account has expired'
Test-Install 'deny-network' 'VTLAB\vt-denynet' 'vtlocaladm' 'may not access this computer from the network'
Test-Install 'deny-local' 'VTLAB\vt-denyloc' 'vtlocaladm' 'record' 'denied local sign-in only: expected to install'
# A sign-in group in a local group holding a refused privilege: every
# signed-in member holds it, which neither its groups nor the token show.
Add-LocalGroupMember -SID S-1-5-32-551 -Member 'NT AUTHORITY\INTERACTIVE'
Test-Install 'interactive-in-backup' 'VTLAB\vt-std' 'vtlocaladm' $right 'INTERACTIVE put in Backup Operators'
Remove-LocalGroupMember -SID S-1-5-32-551 -Member 'NT AUTHORITY\INTERACTIVE'
Test-Install 'upn-name' 'vt-std@vt.lab' 'vtlocaladm' 'record' 'the member named by UPN'
Test-Install 'local-std' 'vtlocalstd' 'vtlocaladm' 'pass' 'a local member: no check service'

# ---- 2. Other installers. ----
Test-Install 'installer-domain' 'VTLAB\vt-std' 'VTLAB\vt-inst' 'pass' 'installed by a domain account that administers this computer'

# ---- 3. The domain out of reach, and the clock wrong. ----
New-NetFirewallRule -DisplayName vtlab-no-dc -Direction Outbound -RemoteAddress 10.77.1.10 -Action Block | Out-Null
& klist.exe -li 0x3e7 purge | Out-Null
Test-Install 'dc-unreachable' 'VTLAB\vt-std' 'vtlocaladm' $noDc 'outbound to the controller blocked, SYSTEM tickets purged'
Remove-NetFirewallRule -DisplayName vtlab-no-dc
# The retry, the controller back: nothing of the refused run is in the way.
Test-Install 'dc-back' 'VTLAB\vt-std' 'vtlocaladm' 'pass' 'the retry once the controller is reachable again'
Stop-Service w32time
Set-Date (Get-Date).AddMinutes(10) | Out-Null
& klist.exe -li 0x3e7 purge | Out-Null
Test-Install 'clock-10min-fast' 'VTLAB\vt-std' 'vtlocaladm' 'record' 'Kerberos allows 5 minutes: expected refused, either text'
Start-Service w32time
& w32tm.exe /resync /force | Out-Null

# ---- 4. Upgrade checks the member again. ----
$n = 'cupgrade'
$r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-std --yes"
Add-LocalGroupMember -SID S-1-5-32-544 -Member 'VTLAB\vt-std'
$u = Invoke-Agent 'vtlocaladm' "install --upgrade --name $n --yes"
Remove-LocalGroupMember -SID S-1-5-32-544 -Member 'VTLAB\vt-std'
Add-Result 'upgrade-after-admin' 'VTLAB\vt-std' 'vtlocaladm' "no longer passes install's checks" $u (Get-Left $n) '' "install exit $($r.Code)"
$x = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
$results[$results.Count - 1].left_after_uninstall = Get-Left $n

# ---- 5. A leftover check service, as an interrupted install leaves it:
# status names it, the next install removes it. A foreign service of
# that name is left alone, and the install refused. ----
function New-CheckName { 'vettid-agent-member-check-' + -join ((1..16) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) }
$n = 'cleftover'
$lo = New-CheckName
& sc.exe create $lo binPath= "`"C:\Program Files\VettID\$n\vettid-agent.exe`" member-check --sid S-1-5-18" start= demand | Out-Null
$st = Invoke-Agent 'vtlocaladm' "status --name $n"
$r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-std --yes"
$during = Get-Left $n
$x = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
Add-Result 'leftover-check-service' 'VTLAB\vt-std' 'vtlocaladm' 'pass' $r $during (Get-Left $n) "status before: $($st.Text -replace '\s+',' ')"
$fo = New-CheckName
& sc.exe create $fo binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand | Out-Null
Test-Install 'foreign-check-name' 'VTLAB\vt-std' 'vtlocaladm' 'left alone' "a service $fo that is not the check"
& sc.exe delete $fo | Out-Null

# ---- 6. The member uses its pairing; another user can't. Logons as a
# batch job are granted to the two accounts for this case only. ----
$n = 'cuse'
$r = Invoke-Agent 'vtlocaladm' "install --name $n --member VTLAB\vt-std --yes"
$inf = 'C:\vtlab\batch.inf'; $db = 'C:\vtlab\batch.sdb'
secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
$orig = Get-Content $inf
$sids = foreach ($a in 'VTLAB\vt-std', 'VTLAB\vt-rdu') { '*' + (New-Object System.Security.Principal.NTAccount($a)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
$lines = $orig | ForEach-Object { if ($_ -like 'SeBatchLogonRight*') { $_ + ',' + ($sids -join ',') } else { $_ } }
Set-Content $inf $lines -Encoding Unicode; secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
$m = Invoke-Agent 'VTLAB\vt-std' "status --name $n" $false
$o = Invoke-Agent 'VTLAB\vt-rdu' "status --name $n" $false
Set-Content $inf $orig -Encoding Unicode; secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
Remove-Item $inf, $db -Force
Add-Result 'member-status' 'VTLAB\vt-std' 'VTLAB\vt-std' 'record' $m '' '' 'expected: Not paired'
Add-Result 'other-user-status' 'VTLAB\vt-rdu' 'VTLAB\vt-rdu' 'record' $o '' '' 'expected: refused'
$x = Invoke-Agent 'vtlocaladm' "uninstall --name $n --yes"
$results[$results.Count - 1].left_after_uninstall = Get-Left $n

# ---- 7. The token Windows builds for S4U (what the check reads) against
# a real sign-in's, per account, and the check's decision against the
# full sign-in token: groups (deny-only ones marked) and privileges only
# in the sign-in token, any of them in Administrators, and whether the
# full token is an administrator's or holds a refused privilege. A
# split token (User Account Control) is compared by its full half. ----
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
    IntPtr l = Info(t, 19); try { return Marshal.ReadIntPtr(l); } finally { Marshal.FreeHGlobal(l); }
  }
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
}
'@
$refusedPrivs = 'SeDebugPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege',
'SeTcbPrivilege', 'SeImpersonatePrivilege', 'SeCreateTokenPrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeManageVolumePrivilege', 'SeRelabelPrivilege'
$adminSids = @(Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { $_.SID.Value })
$upns = @{ 'vt-upn' = 'upn.differs@vt.lab'; 'vt-upnsfx' = 'vt-upnsfx@corp.example' }
$tokens = New-Object System.Collections.Generic.List[object]
foreach ($a in 'vt-std', 'vt-upn', 'vt-upnsfx', 'vt-ladm', 'vt-g1', 'vt-nest', 'vt-dl', 'vt-dadm', 'vt-backup', 'vt-debug', 'vt-rdu', 'vt-prot', 'vt-inst', 'vt-denynet', 'vt-denyloc') {
    $row = [ordered]@{ account = $a }
    $upn = if ($upns[$a]) { $upns[$a] } else { "$a@vt.lab" }
    try { $s4u = [VtTok]::S4U($upn) } catch { $s4u = $null; $row.s4u_error = $_.Exception.GetBaseException().Message }
    $first = $results | Where-Object { $_.member -eq "VTLAB\$a" -and $_.installer -eq 'vtlocaladm' } | Select-Object -First 1
    $row.check = if ($first) { "$($first.result): $($first.text)" } else { 'not installed for' }
    $pw = Get-Pw $a
    foreach ($kind in @(@('interactive', 2), @('batch', 4))) {
        try {
            $si = [VtTok]::SignIn($a, 'VTLAB', $pw, $kind[1])
            $groups, $privs = $si[0], $si[1]
            $plain = @($groups | ForEach-Object { $_ -replace '\(deny-only\)$', '' })
            $row["$($kind[0])_deny_only"] = (@($groups | Where-Object { $_ -like '*(deny-only)' }) -join ' ')
            $row["$($kind[0])_administrator"] = ($plain -contains 'S-1-5-32-544') -or [bool]@($plain | Where-Object { $adminSids -contains $_ }).Count
            $row["$($kind[0])_refused_privileges"] = (@($privs | Where-Object { $refusedPrivs -contains $_ }) -join ' ')
            if ($s4u) {
                $s4uPlain = @($s4u[0] | ForEach-Object { $_ -replace '\(deny-only\)$', '' })
                $only = @($plain | Where-Object { $s4uPlain -notcontains $_ })
                $row["only_in_$($kind[0])"] = ($only -join ' ')
                $row["only_in_$($kind[0])_in_admins"] = (@($only | Where-Object { $adminSids -contains $_ }) -join ' ')
                $row["privileges_only_in_$($kind[0])"] = (@($privs | Where-Object { $s4u[1] -notcontains $_ }) -join ' ')
            }
            # The decision against the full sign-in token: one that is an
            # administrator's or holds a refused privilege must have been
            # refused; one that is neither, not refused for that.
            $bad = $row["$($kind[0])_administrator"] -or $row["$($kind[0])_refused_privileges"]
            if ($first) {
                $row["$($kind[0])_agrees"] = if ($bad) { $first.result -eq 'refused' } else { $first.result -eq 'installed' -or ($first.text -notlike "*$admin*" -and $first.text -notlike "*$right*") }
            }
        } catch { $row["$($kind[0])_error"] = $_.Exception.GetBaseException().Message }
    }
    Remove-Variable pw
    $tokens.Add([pscustomobject]$row)
}

# ---- Clean-up and results. ----
foreach ($u in $local.Keys) { Remove-LocalUser -Name $u }
$local.Clear()
$csv = 'C:\vtlab\results.csv'; $tok = 'C:\vtlab\tokens.json'
$results | Export-Csv $csv -NoTypeInformation -Encoding UTF8
$tokens | ConvertTo-Json -Depth 3 | Set-Content $tok -Encoding UTF8
$stamp = Get-Date -Format 'yyyyMMddTHHmmss'
Write-S3Object -BucketName $Bucket -Key "results/$stamp/results.csv" -File $csv -Region $Region | Out-Null
Write-S3Object -BucketName $Bucket -Key "results/$stamp/tokens.json" -File $tok -Region $Region | Out-Null
Write-S3Object -BucketName $Bucket -Key "results/$stamp/runner.log" -File C:\vtlab\runner.log -Region $Region | Out-Null
Write-S3Object -BucketName $Bucket -Key 'results/latest' -Content $stamp -Region $Region | Out-Null
Log "results/$stamp written"
