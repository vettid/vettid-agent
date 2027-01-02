# The member computer (VTMEMBER in vt.lab), run by the user data at every
# boot (as the local administrator or as SYSTEM, as EC2Launch decides;
# the logs name which). Stages, recorded in C:\vtlab\stage:
#   1. Waits for the controller's join file; points DNS at the controller;
#      joins offline; deletes the file here and in the bucket (reboots).
#   2. Waits for the domain; puts the test groups where the cases need
#      them; writes "member-ready". Run again after a stop part way, it
#      finds what is there and goes on.
# The log, the bootstrap log and any error go to status/ in the bucket at
# each stage and on failure, so that run.sh can show them.
param([string]$Bucket, [string]$Region, [string]$Stack)
$ErrorActionPreference = 'Stop'
$stageFile = 'C:\vtlab\stage'
function Log($m) { Add-Content C:\vtlab\member.log "$(Get-Date -Format o) $m" }
function Stage { if (Test-Path $stageFile) { [int](Get-Content $stageFile) } else { 0 } }
function Done($n) { Set-Content $stageFile $n }
# Restarts now. Restart-Computer failed on the member right after its
# offline join ("One or more errors occurred"); shutdown.exe doesn't.
function Restart-Now {
    & shutdown.exe /r /f /t 5 /c 'vtlab: next stage' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "shutdown /r failed: $LASTEXITCODE" }
}
# -StageDone: a stage finished, so an error an earlier try left is
# deleted (run.sh stops at one).
function Send-Status([string]$err = '', [switch]$StageDone) {
    try {
        foreach ($f in @(@('member.log', 'C:\vtlab\member.log'), @('member-bootstrap.log', 'C:\vtlab\bootstrap.log'))) {
            if (Test-Path $f[1]) { Write-S3Object -BucketName $Bucket -Key "status/$($f[0])" -File $f[1] -Region $Region | Out-Null }
        }
        if ($err) { Write-S3Object -BucketName $Bucket -Key 'status/member-error' -Content $err -Region $Region | Out-Null }
        if ($StageDone) { Remove-S3Object -BucketName $Bucket -Key 'status/member-error' -Region $Region -Force | Out-Null }
    } catch { Log "status upload failed: $($_.Exception.Message)" }
}
# Adds members to a local group by SID; one already there is no error.
function Add-ToLocal([string]$sid, [string[]]$members) {
    foreach ($m in $members) {
        try { Add-LocalGroupMember -SID $sid -Member $m } catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
    }
}

$at = ''   # set only for the restart, so that a failure names it
try {
    Log "running as $(whoami), stage $(Stage)"
    if ((Stage) -lt 1) {
        Log 'stage 1: waiting for the join file'
        Send-Status
        $blob = 'C:\vtlab\odj.txt'
        $deadline = (Get-Date).AddMinutes(90)
        while ($true) {
            try { Read-S3Object -BucketName $Bucket -Key odj/blob.txt -File $blob -Region $Region | Out-Null; break } catch {
                if ((Get-Date) -gt $deadline) { throw "no join file from the controller within 90 minutes: $($_.Exception.Message)" }
                Start-Sleep 20
            }
        }
        $if = (Get-NetIPConfiguration | Where-Object { $_.IPv4Address.IPAddress -eq '10.77.1.20' }).InterfaceIndex
        Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 10.77.1.10, 10.77.0.2
        & djoin.exe /requestODJ /loadfile $blob /windowspath C:\Windows /localos | Out-Null
        $rc = $LASTEXITCODE
        Remove-Item $blob -Force
        Remove-S3Object -BucketName $Bucket -Key odj/blob.txt -Region $Region -Force | Out-Null
        if ($rc -ne 0) { throw "djoin requestODJ failed: $rc" }
        Done 1
        Log 'stage 1 done, rebooting'
        Send-Status -StageDone
        $at = 'the restart after stage 1'
        Restart-Now
        exit
    }

    if ((Stage) -lt 2) {
        Log 'stage 2: waiting for the domain'
        $deadline = (Get-Date).AddMinutes(30)
        while (-not (Test-ComputerSecureChannel -ErrorAction SilentlyContinue)) {
            if ((Get-Date) -gt $deadline) { throw 'no secure channel to the domain within 30 minutes' }
            Start-Sleep 15
        }
        # Where the domain groups go on this computer (see the case list).
        Add-ToLocal S-1-5-32-544 'VTLAB\vt-ladm', 'VTLAB\VT-LocalAdmins', 'VTLAB\VT-Outer', 'VTLAB\VT-DomLocal', 'VTLAB\VT-Installers'
        Add-ToLocal S-1-5-32-551 'VTLAB\VT-BackupOps'       # Backup Operators
        Add-ToLocal S-1-5-32-555 'VTLAB\VT-RDP'          # Remote Desktop Users
        # docker-users as Docker Desktop makes it: this computer's own
        # group, here without Docker; a domain group in it.
        if (-not (Get-LocalGroup -Name 'docker-users' -ErrorAction SilentlyContinue)) {
            New-LocalGroup -Name 'docker-users' -Description 'vtlab: as Docker Desktop makes it' | Out-Null
        }
        try { Add-LocalGroupMember -Name 'docker-users' -Member 'VTLAB\VT-Docker' } catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
        # Rights through the LSA, as a policy would: SeDebugPrivilege for
        # VT-DebugRight; access from the network denied to vt-denynet (the S4U
        # logon is a network logon); local sign-in denied to vt-denyloc.
        $inf = 'C:\vtlab\rights.inf'; $db = 'C:\vtlab\rights.sdb'
        secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
        $lines = [System.Collections.Generic.List[string]](Get-Content $inf)
        foreach ($x in @(@('SeDebugPrivilege', 'VTLAB\VT-DebugRight'), @('SeDenyNetworkLogonRight', 'VTLAB\vt-denynet'),
                @('SeDenyInteractiveLogonRight', 'VTLAB\vt-denyloc'))) {
            $sid = (New-Object System.Security.Principal.NTAccount($x[1])).Translate([System.Security.Principal.SecurityIdentifier]).Value
            $i = $lines.FindIndex([Predicate[string]] { param($l) $l -like "$($x[0]) *" })
            if ($i -ge 0) {
                if ($lines[$i] -notlike "*$sid*") { $lines[$i] += ",*$sid" }
            } else { $lines.Insert($lines.IndexOf('[Privilege Rights]') + 1, "$($x[0]) = *$sid") }
        }
        Set-Content $inf $lines -Encoding Unicode
        secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit configure failed: $LASTEXITCODE" }
        Remove-Item $inf, $db -Force
        Write-S3Object -BucketName $Bucket -Key status/member-ready -Content (Get-Date -Format o) -Region $Region | Out-Null
        Done 2
        Log 'stage 2 done: member-ready'
        Send-Status -StageDone
    }
} catch {
    # The stage that failed: the one after the last done, or the restart.
    $where = if ($at) { $at } else { "stage $((Stage) + 1)" }
    $msg = "${where}: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    Log "FAILED: $msg"
    Send-Status $msg
    exit 1
}
