# The domain controller (vt.lab), run as SYSTEM by the user data at every
# boot. Stages, each recorded in C:\vtlab\stage so a reboot goes on:
#   1. AD DS and DNS installed, the forest made (reboots).
#   2. DNS forwards to the VPC resolver; the test groups and accounts made,
#      each password generated here, set, and stored only as a SecureString
#      parameter the member computer may read; the member's offline join
#      file provisioned to the bucket; "dc-ready" written.
# Nothing here prints or logs a password: the log has step names only.
param([string]$Bucket, [string]$Region, [string]$Stack)
$ErrorActionPreference = 'Stop'
$stageFile = 'C:\vtlab\stage'
function Log($m) { Add-Content C:\vtlab\dc.log "$(Get-Date -Format o) $m" }
function Stage { if (Test-Path $stageFile) { [int](Get-Content $stageFile) } else { 0 } }
function Done($n) { Set-Content $stageFile $n }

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

if ((Stage) -lt 1) {
    Log 'stage 1: AD DS'
    Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
    # The DSRM password is never needed again; it is not kept.
    Install-ADDSForest -DomainName vt.lab -DomainNetbiosName VTLAB -SafeModeAdministratorPassword (New-Password) `
        -InstallDns -Force -NoRebootOnCompletion | Out-Null
    Done 1
    Log 'stage 1 done, rebooting'
    Restart-Computer -Force
    exit
}

if ((Stage) -lt 2) {
    Log 'stage 2: waiting for the directory'
    while ($true) { try { Get-ADDomain | Out-Null; break } catch { Start-Sleep 15 } }
    Add-DnsServerForwarder -IPAddress 10.77.0.2 -ErrorAction SilentlyContinue
    $ou = New-ADOrganizationalUnit -Name VTTest -PassThru -ProtectedFromAccidentalDeletion $false
    # A second UPN suffix, for a member whose UPN is not <name>@vt.lab.
    Set-ADForest -Identity vt.lab -UPNSuffixes @{ Add = 'corp.example' }

    # Groups. VT-Outer is universal so that a global group can nest in it;
    # VT-DomLocal is domain local (its SID is in a token on a computer of
    # this domain only).
    $g = @{}
    foreach ($x in @(
            @('VT-LocalAdmins', 'Global'), @('VT-Inner', 'Global'), @('VT-Outer', 'Universal'),
            @('VT-DomLocal', 'DomainLocal'), @('VT-Backup', 'Global'), @('VT-Debug', 'Global'),
            @('VT-RDP', 'Global'), @('VT-Installers', 'Global'))) {
        $g[$x[0]] = New-ADGroup -Name $x[0] -GroupScope $x[1] -GroupCategory Security -Path $ou.DistinguishedName -PassThru
    }
    Add-ADGroupMember VT-Outer -Members VT-Inner

    # Accounts: name, groups, extra settings; upn when it is not
    # <name>@vt.lab. Which member-side group or right each one gets is
    # member.ps1's.
    $users = @(
        @{ n = 'vt-std' }
        @{ n = 'vt-upn'; upn = 'upn.differs@vt.lab' }      # UPN's name part differs
        @{ n = 'vt-upnsfx'; upn = 'vt-upnsfx@corp.example' } # UPN's suffix differs
        @{ n = 'vt-denynet' }                                # denied access from the network on the member
        @{ n = 'vt-denyloc' }                                # denied local sign-in on the member
        @{ n = 'vt-ladm' }                                   # put directly in the member's Administrators
        @{ n = 'vt-g1'; g = @('VT-LocalAdmins') }
        @{ n = 'vt-nest'; g = @('VT-Inner') }                # Inner -> Outer -> Administrators
        @{ n = 'vt-dl'; g = @('VT-DomLocal') }
        @{ n = 'vt-dadm'; g = @('Domain Admins') }
        @{ n = 'vt-backup'; g = @('VT-Backup') }
        @{ n = 'vt-debug'; g = @('VT-Debug') }
        @{ n = 'vt-rdu'; g = @('VT-RDP') }
        @{ n = 'vt-prot'; g = @('Protected Users') }
        @{ n = 'vt-off'; disabled = $true }
        @{ n = 'vt-hours'; hours = $true }
        @{ n = 'vt-expired'; expired = $true }
        @{ n = 'vt-inst'; g = @('VT-Installers') }           # an installer: an administrator of the member
    )
    foreach ($u in $users) {
        $pw = New-Password
        $upn = if ($u.upn) { $u.upn } else { "$($u.n)@vt.lab" }
        New-ADUser -Name $u.n -SamAccountName $u.n -UserPrincipalName $upn -Path $ou.DistinguishedName `
            -AccountPassword $pw -Enabled (-not $u.disabled) -PasswordNeverExpires $true
        foreach ($grp in @($u.g)) { if ($grp) { Add-ADGroupMember $grp -Members $u.n } }
        if ($u.hours) { Set-ADUser $u.n -Replace @{ logonHours = [byte[]](New-Object byte[] 21) } }
        if ($u.expired) { Set-ADAccountExpiration $u.n -DateTime (Get-Date).AddDays(-1) }
        # The parameter is written from the SecureString's text only here,
        # straight into the call.
        $plain = [System.Net.NetworkCredential]::new('', $pw).Password
        Write-SSMParameter -Name "/vtlab/$Stack/pw/$($u.n)" -Type SecureString -Value $plain -Overwrite $true -Region $Region | Out-Null
        Remove-Variable plain
        Log "account $($u.n) made"
    }

    # The member's offline join: the computer account made here, its blob
    # handed over through the bucket and deleted by the member once used.
    $blob = 'C:\vtlab\odj.txt'
    & djoin.exe /provision /domain vt.lab /machine VTMEMBER /savefile $blob /reuse | Out-Null
    if ($LASTEXITCODE -ne 0) { Log "djoin provision failed: $LASTEXITCODE"; exit 1 }
    Write-S3Object -BucketName $Bucket -Key odj/blob.txt -File $blob -Region $Region | Out-Null
    Remove-Item $blob -Force
    Write-S3Object -BucketName $Bucket -Key status/dc-ready -Content (Get-Date -Format o) -Region $Region | Out-Null
    Done 2
    Log 'stage 2 done: dc-ready'
}
