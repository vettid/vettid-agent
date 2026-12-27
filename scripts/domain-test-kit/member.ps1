# The member computer (VTMEMBER in vt.lab), run as SYSTEM by the user data
# at every boot. Stages, recorded in C:\vtlab\stage:
#   1. Waits for the controller's join file; points DNS at the controller;
#      joins offline; deletes the file here and in the bucket (reboots).
#   2. Waits for the domain; puts the test groups where the cases need
#      them; writes "member-ready".
param([string]$Bucket, [string]$Region, [string]$Stack)
$ErrorActionPreference = 'Stop'
$stageFile = 'C:\vtlab\stage'
function Log($m) { Add-Content C:\vtlab\member.log "$(Get-Date -Format o) $m" }
function Stage { if (Test-Path $stageFile) { [int](Get-Content $stageFile) } else { 0 } }
function Done($n) { Set-Content $stageFile $n }

if ((Stage) -lt 1) {
    Log 'stage 1: waiting for the join file'
    $blob = 'C:\vtlab\odj.txt'
    while ($true) { try { Read-S3Object -BucketName $Bucket -Key odj/blob.txt -File $blob -Region $Region | Out-Null; break } catch { Start-Sleep 20 } }
    $if = (Get-NetIPConfiguration | Where-Object { $_.IPv4Address.IPAddress -eq '10.77.1.20' }).InterfaceIndex
    Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 10.77.1.10, 10.77.0.2
    & djoin.exe /requestODJ /loadfile $blob /windowspath C:\Windows /localos | Out-Null
    $rc = $LASTEXITCODE
    Remove-Item $blob -Force
    Remove-S3Object -BucketName $Bucket -Key odj/blob.txt -Region $Region -Force | Out-Null
    if ($rc -ne 0) { Log "djoin requestODJ failed: $rc"; exit 1 }
    Done 1
    Log 'stage 1 done, rebooting'
    Restart-Computer -Force
    exit
}

if ((Stage) -lt 2) {
    Log 'stage 2: waiting for the domain'
    while (-not (Test-ComputerSecureChannel -ErrorAction SilentlyContinue)) { Start-Sleep 15 }
    # Where the domain groups go on this computer (see the case list).
    Add-LocalGroupMember -SID S-1-5-32-544 -Member 'VTLAB\vt-ladm', 'VTLAB\VT-LocalAdmins', 'VTLAB\VT-Outer', 'VTLAB\VT-DomLocal', 'VTLAB\VT-Installers'
    Add-LocalGroupMember -SID S-1-5-32-551 -Member 'VTLAB\VT-Backup'       # Backup Operators
    Add-LocalGroupMember -SID S-1-5-32-555 -Member 'VTLAB\VT-RDP'          # Remote Desktop Users
    # Rights through the LSA, as a policy would: SeDebugPrivilege for
    # VT-Debug; access from the network denied to vt-denynet (the S4U
    # logon is a network logon); local sign-in denied to vt-denyloc.
    $inf = 'C:\vtlab\rights.inf'; $db = 'C:\vtlab\rights.sdb'
    secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
    $lines = [System.Collections.Generic.List[string]](Get-Content $inf)
    foreach ($x in @(@('SeDebugPrivilege', 'VTLAB\VT-Debug'), @('SeDenyNetworkLogonRight', 'VTLAB\vt-denynet'),
            @('SeDenyInteractiveLogonRight', 'VTLAB\vt-denyloc'))) {
        $sid = (New-Object System.Security.Principal.NTAccount($x[1])).Translate([System.Security.Principal.SecurityIdentifier]).Value
        $i = $lines.FindIndex([Predicate[string]] { param($l) $l -like "$($x[0]) *" })
        if ($i -ge 0) { $lines[$i] += ",*$sid" } else { $lines.Insert($lines.IndexOf('[Privilege Rights]') + 1, "$($x[0]) = *$sid") }
    }
    Set-Content $inf $lines -Encoding Unicode
    secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
    Remove-Item $inf, $db -Force
    Write-S3Object -BucketName $Bucket -Key status/member-ready -Content (Get-Date -Format o) -Region $Region | Out-Null
    Done 2
    Log 'stage 2 done: member-ready'
}
