# Tests of runner.ps1's rules, in Windows PowerShell 5.1 on any Windows
# computer (no domain, no AWS): its functions and its token-comparison
# summary are taken from runner.ps1 itself and given made-up outcomes.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File test\runner-rules.ps1
#
# Any error stops it with a non-zero exit (a function gone, a helper that
# doesn't compile), as a failed check does.
$ErrorActionPreference = 'Stop'
$Kit = Split-Path $PSScriptRoot
$Runner = Join-Path $Kit runner.ps1
$src = Get-Content $Runner -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Runner, [ref]$null, [ref]$null)
$fns = $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in 'Add-Result', 'Test-Uninstalled' }, $true)
foreach ($f in $fns) { . ([scriptblock]::Create($f.Extent.Text)) }
function Log($m) { }
$bad = 0
function Check($name, $got, $want) { if ($got -ne $want) { "FAIL $name`: $got, want $want"; $script:bad++ } else { "ok   $name" } }
function New-R($code, $text) { [pscustomobject]@{ Code = $code; Text = $text } }
# R0: the scripts themselves. Each parses with no error; both C# helpers
# of runner.ps1 compile; stack.yaml's end-time line runs and gives that
# time in UTC; and the functions tested below are defined in runner.ps1
# and called there.
foreach ($name in 'dc.ps1', 'member.ps1', 'runner.ps1') {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Kit $name), [ref]$null, [ref]$errs)
    Check "$name parses" @($errs).Count 0
}
$blocks = [regex]::Matches($src, "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@")
Check 'two C# helpers' $blocks.Count 2
foreach ($b in $blocks) {
    $cls = [regex]::Match($b.Groups[1].Value, 'public static class (\w+)').Groups[1].Value
    $ok = try { Add-Type -TypeDefinition $b.Groups[1].Value; $true } catch { "$($_.Exception.Message)" }
    Check "$cls compiles" $ok $true
}
$endLines = [regex]::Matches((Get-Content (Join-Path $Kit stack.yaml) -Raw), '(?m)^\s*(\$at = \[datetime\]::ParseExact\(.*)$')
Check 'two end-time lines' $endLines.Count 2
$EndAt = '2027-01-02T12:00:00'
foreach ($l in $endLines) {
    . ([scriptblock]::Create($l.Groups[1].Value))
    Check 'end time in UTC' $at.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') $EndAt
}
foreach ($fn in 'Add-Result', 'Test-Uninstalled', 'Get-Agrees', 'Get-RefusedPrivs') {
    $defs = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $fn }, $true)).Count
    $calls = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] -and $a.GetCommandName() -eq $fn }, $true)).Count
    Check "$fn defined once" $defs 1
    Check "$fn called" ([bool]$calls) $true
}
# The verdict of one row.
$results = New-Object System.Collections.Generic.List[object]
$admin = 'is an administrator on this computer'
function New-R($code, $text) { [pscustomobject]@{ Code = $code; Text = $text } }
$cases = @(
  @('pass, nothing left', 'pass', (New-R 0 'Installed'), '', (New-R 0 ''), $null, 'yes'),
  @('pass, profile only', 'pass', (New-R 0 'Installed'), '', (New-R 1 "vettid-agent uninstall: x:`n  the service account's profile (in use)"), $null, 'yes'),
  @('pass, service left', 'pass', (New-R 0 'Installed'), 'service vettid-agent-c-x', (New-R 0 ''), $null, 'NO'),
  @('pass, uninstall failed otherwise', 'pass', (New-R 0 'Installed'), '', (New-R 1 'the shared folder'), $null, 'NO'),
  @('refusal right text', $admin, (New-R 1 "DOM\x $admin."), '', $null, $null, 'yes'),
  @('refusal other text', $admin, (New-R 1 'not elevated'), '', $null, $null, 'NO'),
  @('refusal leaves something', $admin, (New-R 1 "DOM\x $admin."), 'account vtdr-1', $null, $null, 'NO'),
  @('text ok', 'text:Not paired.', (New-R 0 'Not paired. An admin'), '', $null, $null, 'yes'),
  @('text exit 1', 'text:Not paired.', (New-R 1 'Not paired.'), '', $null, $null, 'NO'),
  @('refused any', 'refused', (New-R 1 'x'), '', $null, @{ ok = $true; why = 'w' }, 'yes'),
  @('extra fails', $admin, (New-R 1 "x $admin"), '', $null, @{ ok = $false; why = 'hash' }, 'NO'),
  @('record', 'record', (New-R 1 'x'), '', $null, $null, 'n/a')
)
foreach ($c in $cases) {
  Add-Result 'c' 'm' 'i' $c[1] $c[2] '' $c[3] '' $c[4] $c[5]
  $got = $results[$results.Count - 1].matches
  if ($got -ne $c[6]) { "FAIL $($c[0]): $got, want $($c[6])"; $script:bad++ } else { "ok   $($c[0])" }
}
# N3
$p = "vettid-agent uninstall: some things were left:`n  the service account's profile (in use)`nAn administrator removes"
$p2 = "vettid-agent uninstall: x:`n  the service account's profile (in use)`n  the event source (denied)`nAn administrator"
Check 'uninstall exit 1, profile only' (Test-Uninstalled (New-R 1 $p) '') $true
Check 'uninstall exit 1, profile and more' (Test-Uninstalled (New-R 1 $p2) '') $false
Check 'uninstall exit 0, something left' (Test-Uninstalled (New-R 0 '') 'service x') $false
# R1: the columns survive an ERROR row first.
$m = [regex]::Match($src, "(?m)^\`$columns = .*$")
. ([scriptblock]::Create($m.Value))
$results = New-Object System.Collections.Generic.List[object]
$results.Add([pscustomobject]@{ case = 'first'; matches = 'ERROR'; note = 'boom' })
Add-Result 'second' 'm' 'i' 'pass' (New-R 0 'Installed it') '' '' 'n'
$csv = $results | Select-Object $columns | ConvertTo-Csv -NoTypeInformation
Check 'csv keeps text of later rows' ([bool]($csv[2] -like '*Installed it*')) $true
# R4: the summary, as runner.ps1 has it.
$m = [regex]::Match($src, '(?s)        \$mayFail = .*?\n            \}\)\r?\n')
if (-not $m.Success) { 'FAIL summary not found'; exit 1 }
$summary = [scriptblock]::Create($m.Value)
$exceptions = 'vt-denynet', 'vt-prot'
function Tok($a, $i, $b, $s) {
    $o = [ordered]@{ account = $a }
    foreach ($k in @(@('interactive', $i), @('batch', $b), @('service', $s))) {
        if ($k[1] -is [string] -and $k[1] -eq 'no') { $o["$($k[0])_shown"] = 'no'; $o["$($k[0])_agrees"] = 'not shown' } else { $o["$($k[0])_shown"] = 'yes'; $o["$($k[0])_agrees"] = $k[1] }
    }
    [pscustomobject]$o
}
function Summ($toks, $cmp) {
    $script:results = New-Object System.Collections.Generic.List[object]
    $script:tokens = $toks; $script:compared = $cmp
    . $summary
    $results[0]
}
$ok = Summ @((Tok 'vt-std' $true $true $true), (Tok 'vt-denyloc' 'no' $true $true), (Tok 'vt-prot' 'n/a' 'no' 'no'), (Tok 'vt-inst' 'not installed for' 'not installed for' 'not installed for')) @('vt-std', 'vt-denyloc', 'vt-prot', 'vt-inst')
Check 'summary all good' $ok.matches 'yes'
$r = Summ @((Tok 'vt-std' $true $false $true)) @('vt-std')
Check 'summary a disagreement' "$($r.matches) $($r.note)" 'NO vt-std batch: disagrees'
$r = Summ @((Tok 'vt-std' $true 'no' $true)) @('vt-std')
Check 'summary not shown' "$($r.matches) $($r.note)" 'NO vt-std batch: not shown'
$r = Summ @((Tok 'vt-g1' 'not installed for' 'not installed for' 'not installed for')) @('vt-g1')
Check 'summary install case missing' "$($r.matches) $($r.note)" 'NO vt-g1: its install case did not run'
$r = Summ @((Tok 'vt-std' $true $true $true)) @('vt-std', 'vt-g1')
Check 'summary account missing' $r.matches 'NO'
# R5: a sign-in token's decision (Get-Agrees), take-over groups too.
$f = $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Get-Agrees' }, $true)
foreach ($x in $f) { . ([scriptblock]::Create($x.Extent.Text)) }
foreach ($v in 'right', 'takeOver') {
    $m = [regex]::Match($src, "(?m)^\`$$v = .*$")
    . ([scriptblock]::Create($m.Value))
}
$dockRow = @{ batch_administrator = $false; batch_refused_privileges = ''; batch_takeover = 'S-1-5-21-1-2-3-1001' }
$refusedTo = [pscustomobject]@{ result = 'refused'; text = 'VTLAB\vt-dock is in the group docker-users on this computer (through one of its groups).' }
$refusedAdmin = [pscustomobject]@{ result = 'refused'; text = "VTLAB\vt-dock $admin." }
$installed = [pscustomobject]@{ result = 'installed'; text = 'Installed' }
Check 'take-over group, refused with its text' (Get-Agrees $dockRow 'batch' $refusedTo 'vt-dock' @()) $true
Check 'take-over group, installed' (Get-Agrees $dockRow 'batch' $installed 'vt-dock' @()) $false
Check 'take-over group, the administrator text' (Get-Agrees $dockRow 'batch' $refusedAdmin 'vt-dock' @()) $false
$plainRow = @{ batch_administrator = $false; batch_refused_privileges = ''; batch_takeover = '' }
Check 'nothing, installed' (Get-Agrees $plainRow 'batch' $installed 'vt-std' @()) $true
Check 'nothing, refused' (Get-Agrees $plainRow 'batch' $refusedTo 'vt-std' @()) $false
$adminRow = @{ batch_administrator = $true; batch_refused_privileges = ''; batch_takeover = '' }
Check 'administrator, its text' (Get-Agrees $adminRow 'batch' $refusedAdmin 'vt-g1' @()) $true
Check 'administrator, the take-over text' (Get-Agrees $adminRow 'batch' $refusedTo 'vt-g1' @()) $false
Check 'no first decision' (Get-Agrees $dockRow 'batch' $null 'vt-dock' @()) 'not installed for'
# A service sign-in's SeImpersonatePrivilege, given through SERVICE, is
# expected there and only there; any other refused privilege counts.
$f = $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Get-RefusedPrivs' }, $true)
foreach ($x in $f) { . ([scriptblock]::Create($x.Extent.Text)) }
$rp = 'SeDebugPrivilege', 'SeImpersonatePrivilege', 'SeBackupPrivilege'
$svcGroups = 'S-1-5-6', 'S-1-5-11'
Check 'service: impersonate through SERVICE left out' ((Get-RefusedPrivs @('SeImpersonatePrivilege', 'SeChangeNotifyPrivilege') $svcGroups 'service' $rp) -join ' ') ''
Check 'service: another refused privilege counts' ((Get-RefusedPrivs @('SeImpersonatePrivilege', 'SeBackupPrivilege') $svcGroups 'service' $rp) -join ' ') 'SeBackupPrivilege'
Check 'service without SERVICE: impersonate counts' ((Get-RefusedPrivs @('SeImpersonatePrivilege') @('S-1-5-11') 'service' $rp) -join ' ') 'SeImpersonatePrivilege'
Check 'batch: impersonate counts' ((Get-RefusedPrivs @('SeImpersonatePrivilege') $svcGroups 'batch' $rp) -join ' ') 'SeImpersonatePrivilege'
Check 'an exception' (Get-Agrees $dockRow 'batch' $installed 'vt-prot' @('vt-prot')) 'n/a'
"failed: $bad"
if ($bad) { exit 1 }
exit 0
