# The domain controller (vt.lab), run by the user data at every boot (as
# the local administrator or as SYSTEM, as EC2Launch decides; the logs
# name which). After the promotion EC2Launch doesn't run the user data
# again, so stage 1 also registers a task that runs this script as SYSTEM
# at boot, removed after stage 2; one run at a time (a mutex), so the two
# never both run it. Stages, each recorded in C:\vtlab\stage so a reboot
# goes on:
#   1. AD DS and DNS installed, the forest made (reboots).
#   2. DNS forwards to the VPC resolver; the lockout policy set; the test
#      groups and accounts made, each password generated here, set, and
#      stored only as a SecureString parameter the member computer may
#      read; the member's offline join file provisioned to the bucket;
#      "dc-ready" written. Run again after a stop part way, it finds what
#      is there and goes on.
# Nothing here prints or logs a password: the log has step names only.
# The log, the bootstrap log and any error go to status/ in the bucket at
# each stage and on failure, so that run.sh can show them.
param([string]$Bucket, [string]$Region, [string]$Stack)
$ErrorActionPreference = 'Stop'
$stageFile = 'C:\vtlab\stage'
function Log($m) { Add-Content C:\vtlab\dc.log "$(Get-Date -Format o) $m" }
function Stage { if (Test-Path $stageFile) { [int](Get-Content $stageFile) } else { 0 } }
function Done($n) { Set-Content $stageFile $n }
# Restarts now. Restart-Computer failed on the member right after its
# offline join ("One or more errors occurred"); shutdown.exe doesn't.
function Restart-Now {
    & shutdown.exe /r /f /t 5 /c 'vtlab: next stage' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "shutdown /r failed: $LASTEXITCODE" }
}
# The logs to the bucket; a failure to upload is only logged.
# -StageDone: a stage finished, so an error an earlier try left is
# deleted (run.sh stops at one).
function Send-Status([string]$err = '', [switch]$StageDone) {
    try {
        foreach ($f in @(@('dc.log', 'C:\vtlab\dc.log'), @('dc-bootstrap.log', 'C:\vtlab\bootstrap.log'))) {
            if (Test-Path $f[1]) { Write-S3Object -BucketName $Bucket -Key "status/$($f[0])" -File $f[1] -Region $Region | Out-Null }
        }
        if ($err) { Write-S3Object -BucketName $Bucket -Key 'status/dc-error' -Content $err -Region $Region | Out-Null }
        if ($StageDone) { Remove-S3Object -BucketName $Bucket -Key 'status/dc-error' -Region $Region -Force | Out-Null }
    } catch { Log "status upload failed: $($_.Exception.Message)" }
}

# A password of 24 random bytes plus a fixed tail for the complexity rule;
# returned as a SecureString, never as text that could be logged.
function New-Password {
    $b = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
    $s = New-Object System.Security.SecureString
    foreach ($c in ([Convert]::ToBase64String($b) + 'Aa1!').ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    $s
}

$one = New-Object System.Threading.Mutex($false, 'Global\vtlab-dc')
if (-not $one.WaitOne(0)) { Log "already running; this start ($(whoami)) ends"; exit 0 }

$at = ''   # set only for the restart, so that a failure names it
try {
    Log "running as $(whoami), stage $(Stage)"
    if ((Stage) -lt 1) {
        Log 'stage 1: AD DS'
        # The next start, whether or not EC2Launch runs the user data:
        # before the promotion, so that a promotion that fails part way
        # still has one.
        $arg = "-NoProfile -ExecutionPolicy Bypass -File C:\vtlab\dc.ps1 -Bucket $Bucket -Region $Region -Stack $Stack"
        Register-ScheduledTask -TaskName vtlab-boot -User SYSTEM -RunLevel Highest -Force -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument $arg) | Out-Null
        Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
        # The DSRM password is never needed again; it is not kept.
        Install-ADDSForest -DomainName vt.lab -DomainNetbiosName VTLAB -SafeModeAdministratorPassword (New-Password) `
            -InstallDns -Force -NoRebootOnCompletion | Out-Null
        Done 1
        Log 'stage 1 done, rebooting'
        Send-Status -StageDone
        $at = 'the restart after stage 1'
        Restart-Now
        exit
    }

    if ((Stage) -lt 2) {
        Log 'stage 2: waiting for the directory and DNS'
        # At boot the task may start before either service answers.
        $deadline = (Get-Date).AddMinutes(30)
        while ($true) {
            try { Get-ADDomain | Out-Null; $fwd = @((Get-DnsServerForwarder).IPAddress | ForEach-Object { "$_" }); break } catch {
                if ((Get-Date) -gt $deadline) { throw "the directory or DNS did not answer within 30 minutes: $($_.Exception.Message)" }
                Start-Sleep 15
            }
        }
        if ($fwd -notcontains '10.77.0.2') { Add-DnsServerForwarder -IPAddress 10.77.0.2 }
        # Lockout after 5 bad passwords, for the locked-out case; the
        # other accounts never see a bad one.
        Set-ADDefaultDomainPasswordPolicy -Identity vt.lab -LockoutThreshold 5 -LockoutDuration 02:00:00 -LockoutObservationWindow 02:00:00
        $ou = Get-ADOrganizationalUnit -Filter "Name -eq 'VTTest'"
        if (-not $ou) { $ou = New-ADOrganizationalUnit -Name VTTest -PassThru -ProtectedFromAccidentalDeletion $false }
        # A second UPN suffix, for a member whose UPN is not <name>@vt.lab.
        if ((Get-ADForest).UPNSuffixes -notcontains 'corp.example') { Set-ADForest -Identity vt.lab -UPNSuffixes @{ Add = 'corp.example' } }

        # Groups. VT-Outer is universal so that a global group can nest in
        # it; VT-DomLocal is domain local (its SID is in a token on a
        # computer of this domain only); VT-Later goes in the member's
        # Administrators only for the upgrade and repair cases.
        foreach ($x in @(
                @('VT-LocalAdmins', 'Global'), @('VT-Inner', 'Global'), @('VT-Outer', 'Universal'),
                @('VT-DomLocal', 'DomainLocal'), @('VT-BackupOps', 'Global'), @('VT-DebugRight', 'Global'),
                @('VT-RDP', 'Global'), @('VT-Docker', 'Global'), @('VT-Installers', 'Global'), @('VT-Later', 'Global'))) {
            if (-not (Get-ADGroup -Filter "Name -eq '$($x[0])'")) {
                New-ADGroup -Name $x[0] -GroupScope $x[1] -GroupCategory Security -Path $ou.DistinguishedName | Out-Null
            }
        }
        Add-ADGroupMember VT-Outer -Members VT-Inner

        # Accounts: name, groups, extra settings; upn when it is not
        # <name>@vt.lab. Which member-side group or right each one gets is
        # member.ps1's.
        $users = @(
            @{ n = 'vt-std' }
            @{ n = 'vt-upn'; upn = 'upn.differs@vt.lab' }      # UPN's name part differs
            @{ n = 'vt-upnsfx'; upn = 'vt-upnsfx@corp.example' } # UPN's suffix differs
            @{ n = 'vt-a'; upn = 'a.real@vt.lab' }              # its name is vt-b's UPN prefix
            @{ n = 'vt-b'; upn = 'vt-a@vt.lab'; g = @('VT-LocalAdmins') } # an administrator, UPN vt-a@vt.lab
            @{ n = 'vt-denynet' }                                # denied access from the network on the member
            @{ n = 'vt-denyloc' }                                # denied local sign-in on the member
            @{ n = 'vt-ladm' }                                   # put directly in the member's Administrators
            @{ n = 'vt-g1'; g = @('VT-LocalAdmins') }
            @{ n = 'vt-nest'; g = @('VT-Inner') }                # Inner -> Outer -> Administrators
            @{ n = 'vt-dl'; g = @('VT-DomLocal') }
            @{ n = 'vt-dadm'; g = @('Domain Admins') }
            @{ n = 'vt-backup'; g = @('VT-BackupOps') }
            @{ n = 'vt-debug'; g = @('VT-DebugRight') }
            @{ n = 'vt-rdu'; g = @('VT-RDP') }
            @{ n = 'vt-dock'; g = @('VT-Docker') }               # VT-Docker in the member's own docker-users
            @{ n = 'vt-prot'; g = @('Protected Users') }
            @{ n = 'vt-off'; disabled = $true }
            @{ n = 'vt-hours'; hours = $true }
            @{ n = 'vt-expired'; expired = $true }
            @{ n = 'vt-locked' }                                 # locked out by the runner, just before its case
            @{ n = 'vt-upg'; g = @('VT-Later') }                 # the upgrade's and repair's member
            @{ n = 'vt-inst'; g = @('VT-Installers') }           # an installer: an administrator of the member
        )
        foreach ($u in $users) {
            $pw = New-Password
            $upn = if ($u.upn) { $u.upn } else { "$($u.n)@vt.lab" }
            if (Get-ADUser -Filter "SamAccountName -eq '$($u.n)'") {
                Set-ADAccountPassword $u.n -Reset -NewPassword $pw
            } else {
                New-ADUser -Name $u.n -SamAccountName $u.n -UserPrincipalName $upn -Path $ou.DistinguishedName `
                    -AccountPassword $pw -Enabled (-not $u.disabled) -PasswordNeverExpires $true
            }
            foreach ($grp in @($u.g)) { if ($grp) { Add-ADGroupMember $grp -Members $u.n } }
            if ($u.hours) { Set-ADUser $u.n -Replace @{ logonHours = [byte[]](New-Object byte[] 21) } }
            if ($u.expired) { Set-ADAccountExpiration $u.n -DateTime (Get-Date).AddDays(-1) }
            # The parameter is written from the SecureString's text only
            # here, straight into the call.
            $plain = [System.Net.NetworkCredential]::new('', $pw).Password
            Write-SSMParameter -Name "/vtlab/$Stack/pw/$($u.n)" -Type SecureString -Value $plain -Overwrite $true -Region $Region | Out-Null
            Remove-Variable plain
            Log "account $($u.n) made"
        }
        Send-Status

        # The member's offline join: the computer account made here, its
        # blob handed over through the bucket and deleted by the member
        # once used.
        $blob = 'C:\vtlab\odj.txt'
        if (Test-Path $blob) { Remove-Item $blob -Force }
        & djoin.exe /provision /domain vt.lab /machine VTMEMBER /savefile $blob /reuse | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "djoin provision failed: $LASTEXITCODE" }
        Write-S3Object -BucketName $Bucket -Key odj/blob.txt -File $blob -Region $Region | Out-Null
        Remove-Item $blob -Force
        Write-S3Object -BucketName $Bucket -Key status/dc-ready -Content (Get-Date -Format o) -Region $Region | Out-Null
        Done 2
        Log 'stage 2 done: dc-ready'
        Send-Status -StageDone
    }
    Unregister-ScheduledTask -TaskName vtlab-boot -Confirm:$false -ErrorAction SilentlyContinue
} catch {
    # The stage that failed: the one after the last done, or the restart.
    $where = if ($at) { $at } else { "stage $((Stage) + 1)" }
    $msg = "${where}: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    Log "FAILED: $msg"
    Send-Status $msg
    exit 1
}
