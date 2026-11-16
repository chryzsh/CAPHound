<#
.SYNOPSIS
    AD part of the CAPHound lab (query 10). Run on a domain controller.

.DESCRIPTION
    Setup creates two users:
      - SyncedUser (default demo.dave) in an OU that Entra Connect syncs. In Entra
        it goes into the MFA exclusion group (caphound_lab.py --synced-user).
      - ControlUser (default demo.helpdesk), a regular user outside the sync
        scope, with Reset Password (ForceChangePassword) on the
        synced user.
    Teardown removes both users and the OU if this script created it.
    Passwords are random and not printed.

.EXAMPLE
    .\caphound_lab_ad.ps1 -Mode Setup -SyncedOU "OU=Lab,DC=contoso,DC=com"
    .\caphound_lab_ad.ps1 -Mode Teardown -SyncedOU "OU=Lab,DC=contoso,DC=com"
#>
param(
    [Parameter(Mandatory)][ValidateSet('Setup', 'Teardown', 'Check')][string]$Mode,
    [Parameter(Mandatory)][string]$SyncedOU,
    [string]$ChildOU = 'CAPHoundDemo',
    [string]$ControlOU = '',
    [string]$SyncedUser = 'demo.dave',
    [string]$ControlUser = 'demo.helpdesk'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$demoOU = "OU=$ChildOU,$SyncedOU"
if (-not $ControlOU) { $ControlOU = (Get-ADDomain).UsersContainer }

function New-RandomPassword {
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-_'
    $bytes = New-Object byte[] 28
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $s = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    ConvertTo-SecureString ("Lab-" + $s + "9a!") -AsPlainText -Force
}

function Get-UserOrNull($sam) {
    Get-ADUser -Filter "SamAccountName -eq '$sam'" -Properties nTSecurityDescriptor, userPrincipalName
}

if ($Mode -eq 'Setup') {
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$demoOU'")) {
        New-ADOrganizationalUnit -Name $ChildOU -Path $SyncedOU -Description 'CAPHound lab demo' `
            -ProtectedFromAccidentalDeletion $false
        Write-Output "created OU $demoOU"
    }
    foreach ($u in @(@{Sam = $SyncedUser; Path = $demoOU}, @{Sam = $ControlUser; Path = $ControlOU})) {
        if (-not (Get-UserOrNull $u.Sam)) {
            New-ADUser -Name $u.Sam -SamAccountName $u.Sam -Path $u.Path -Enabled $true `
                -AccountPassword (New-RandomPassword) -Description 'CAPHound lab demo'
            Write-Output "created user $($u.Sam) in $($u.Path)"
        } else {
            Write-Output "user $($u.Sam) exists"
        }
    }
    $target = Get-UserOrNull $SyncedUser
    $control = Get-UserOrNull $ControlUser
    $sid = [Security.Principal.SecurityIdentifier]$control.SID
    $resetPwd = [Guid]'00299570-246d-11d0-a768-00aa006e0529'
    $path = "AD:$($target.DistinguishedName)"
    $acl = Get-Acl $path
    $account = $sid.Translate([Security.Principal.NTAccount]).Value
    # Only Reset Password, so BloodHound draws ForceChangePassword (GenericAll would hide it).
    $mine = @($acl.Access | Where-Object { $_.IdentityReference.Value -eq $account -and -not $_.IsInherited })
    $wanted = $mine | Where-Object { $_.ActiveDirectoryRights -eq 'ExtendedRight' -and $_.ObjectType -eq $resetPwd }
    $extra = $mine | Where-Object { -not ($_.ActiveDirectoryRights -eq 'ExtendedRight' -and $_.ObjectType -eq $resetPwd) }
    foreach ($ace in $extra) { [void]$acl.RemoveAccessRuleSpecific($ace) }
    if (-not $wanted) {
        $acl.AddAccessRule((New-Object DirectoryServices.ActiveDirectoryAccessRule(
            $sid, 'ExtendedRight', 'Allow', $resetPwd)))
    }
    if ($extra -or -not $wanted) {
        Set-Acl -Path $path -AclObject $acl
        Write-Output "set $ControlUser to ForceChangePassword only on $SyncedUser (removed $(@($extra).Count) other ACEs)"
    } else {
        Write-Output "ACL for $ControlUser on $SyncedUser already correct"
    }
}

if ($Mode -in 'Setup', 'Check') {
    $target = Get-UserOrNull $SyncedUser
    $control = Get-UserOrNull $ControlUser
    if (-not $target -or -not $control) { Write-Output 'demo users missing'; exit 1 }
    $sid = [Security.Principal.SecurityIdentifier]$control.SID
    (Get-Acl "AD:$($target.DistinguishedName)").Access |
        Where-Object { $_.IdentityReference.Value -eq $sid.Translate([Security.Principal.NTAccount]).Value } |
        Select-Object IdentityReference, ActiveDirectoryRights, ObjectType, AccessControlType |
        Format-Table -AutoSize | Out-String -Width 200
    Write-Output "synced user: $($target.DistinguishedName) objectSid=$($target.SID)"
}

if ($Mode -eq 'Teardown') {
    foreach ($sam in @($SyncedUser, $ControlUser)) {
        $u = Get-UserOrNull $sam
        if ($u) { Remove-ADUser -Identity $u -Confirm:$false; Write-Output "removed $sam" }
    }
    $ou = Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$demoOU'"
    if ($ou) {
        if (Get-ADObject -SearchBase $demoOU -SearchScope OneLevel -Filter *) {
            Write-Output "OU $demoOU not empty, left in place"
        } else {
            Remove-ADOrganizationalUnit -Identity $demoOU -Confirm:$false
            Write-Output "removed OU $demoOU"
        }
    }
}
