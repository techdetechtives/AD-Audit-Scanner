#Requires -Version 5.1
<#
    Excel review export (AD_Audit_Export.xlsx). Read-only LDAP; builds the sheet data
    that lib/Xlsx.ps1 writes. Layout follows the PingCastle-style review workbook:

      Inactive Users              enabled users with no logon in -InactiveDays (or never, if older),
                                  plus empty Remarks / Status columns for the reviewer
      Password_Never_expired      enabled users with 'Password never expires'
      Inactive_Computer_Accounts  enabled computers with no logon in -InactiveDays
      AD Group Memebership        per privileged group: members and how many are enabled,
                                  inactive, password never expires, smart card, service, delegable,
                                  external (foreign principals), in Protected Users
      Domain Admins / Enterprise Admins / Built-IN AD Administartors
                                  every user member (nested and via primaryGroupID)

    Tab names are kept exactly as in the reference workbook so existing review processes
    keep working. Dates are UTC text 'yyyy-MM-dd HH:mm:ssZ'; never = empty.
#>

$script:ADAuditExportGroups = @(
    # Label (as in the review workbook), how to find the group
    @{ Label = 'Account Operators'; Sid = 'S-1-5-32-548' }
    @{ Label = 'Administrators'; Sid = 'S-1-5-32-544' }
    @{ Label = 'Backup Operators'; Sid = 'S-1-5-32-551' }
    @{ Label = 'Certificate Operators'; Name = 'Certificate Operators' }
    @{ Label = 'Certificate Publishers'; Rid = 517 }
    @{ Label = 'Dns Admins'; Name = 'DnsAdmins' }
    @{ Label = 'Domain Administrators'; Rid = 512 }
    @{ Label = 'Enterprise Administrators'; Rid = 519; Root = $true }
    @{ Label = 'Enterprise Key Administrators'; Rid = 527; Root = $true }
    @{ Label = 'Key Administrators'; Rid = 526 }
    @{ Label = 'Print Operators'; Sid = 'S-1-5-32-550' }
    @{ Label = 'Replicator'; Sid = 'S-1-5-32-552' }
    @{ Label = 'Schema Administrators'; Rid = 518; Root = $true }
    @{ Label = 'Server Operators'; Sid = 'S-1-5-32-549' }
)

function ConvertTo-ADAuditExportDate {
    # FILETIME (Int64/string) or LDAP GeneralizedTime (DateTime, UTC but Kind=Unspecified) -> 'yyyy-MM-dd HH:mm:ssZ'
    param($Value)
    if ($null -eq $Value) { return '' }
    $d = $null
    if ($Value -is [DateTime]) { $d = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
    else { $d = ConvertFrom-ADAuditFileTime $Value }
    if (-not $d -or $d.Year -le 1601) { return '' }
    return $d.ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
}

function Get-ADAuditExportData {
    <# Returns an ordered list of sheets: Name, Columns, Rows (object[][]), Widths, StatusColumn #>
    [CmdletBinding()]
    param([string]$Server, [string]$SearchBase, [pscredential]$Credential, [int]$InactiveDays = 180)

    $rootDse = Get-ADAuditRootDse -Server $Server -Credential $Credential
    $nc = $rootDse.DefaultNamingContext
    $now = [DateTime]::UtcNow
    $cutoff = $now.AddDays(-$InactiveDays)
    if (-not $SearchBase) { $SearchBase = $nc }

    $dom = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Scope Base -Filter '(objectClass=*)' -Properties 'objectSid', 'lockoutDuration' | Select-Object -First 1
    $domainSid = ConvertTo-ADAuditSidString $dom.objectSid
    $rootSid = $domainSid
    if ($rootDse.RootDomainNamingContext -and $rootDse.RootDomainNamingContext -ne $nc) {
        try { $rootSid = ConvertTo-ADAuditSidString (Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $rootDse.RootDomainNamingContext -Scope Base -Filter '(objectClass=*)' -Properties 'objectSid' | Select-Object -First 1).objectSid } catch { }
    }
    $lockTicks = 0; if ($null -ne $dom.lockoutDuration) { $lockTicks = [math]::Abs([Int64]"$($dom.lockoutDuration)") }

    $userProps = 'sAMAccountName', 'distinguishedName', 'whenCreated', 'lastLogonTimestamp', 'pwdLastSet', 'userAccountControl', 'lockoutTime', 'servicePrincipalName', 'objectSid'

    function ConvertTo-Account($u) {
        $uac = 0; if ($null -ne $u.userAccountControl) { $uac = [int]$u.userAccountControl }
        $last = ConvertFrom-ADAuditFileTime $u.lastLogonTimestamp
        $created = $null; if ($u.whenCreated -is [DateTime]) { $created = [DateTime]::SpecifyKind($u.whenCreated, [DateTimeKind]::Utc) }
        $inactive = $(if ($last) { $last -lt $cutoff } else { (-not $created) -or ($created -lt $cutoff) })
        $lockAt = ConvertFrom-ADAuditFileTime $u.lockoutTime
        $locked = [bool]$lockAt -and (($lockTicks -eq 0) -or ($lockAt.AddTicks($lockTicks) -gt $now))
        [pscustomobject]@{
            Sam          = [string]$u.sAMAccountName
            Dn           = [string]$u.distinguishedName
            Enabled      = (($uac -band 0x2) -eq 0)
            Active       = -not $inactive
            PwdNever     = (($uac -band 0x10000) -ne 0)
            Locked       = $locked
            SmartCard    = (($uac -band 0x40000) -ne 0)
            Service      = (@($u.servicePrincipalName | Where-Object { $_ }).Count -gt 0)
            NotDelegated = (($uac -band 0x100000) -ne 0)
            Created      = (ConvertTo-ADAuditExportDate $u.whenCreated)
            LastLogon    = (ConvertTo-ADAuditExportDate $u.lastLogonTimestamp)
            PwdLastSet   = (ConvertTo-ADAuditExportDate $u.pwdLastSet)
        }
    }
    function YN([bool]$b) { if ($b) { 'YES' } else { 'NO' } }

    # ---- Users and computers ----
    $users = @(Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $SearchBase -Filter '(&(objectCategory=person)(objectClass=user))' -Properties $userProps | ForEach-Object { ConvertTo-Account $_ } | Sort-Object Sam)
    $computers = @(Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $SearchBase -Filter '(objectCategory=computer)' -Properties $userProps | ForEach-Object { ConvertTo-Account $_ } | Sort-Object Sam)

    # Protected Users (RID 525), nested
    $protected = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($domainSid) {
        $pu = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter "(objectSid=$domainSid-525)" -Properties 'distinguishedName' | Select-Object -First 1
        if ($pu) {
            foreach ($m in (Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter ('(memberOf:1.2.840.113556.1.4.1941:={0})' -f (ConvertTo-ADAuditLdapFilterValue ([string]$pu.distinguishedName))) -Properties 'distinguishedName')) { [void]$protected.Add([string]$m.distinguishedName) }
        }
    }

    $sheets = New-Object System.Collections.Generic.List[object]
    $acctCols = @('Name', 'Creation', 'Last logon', 'Pwd Last Set', 'Distinguished name')
    $acctWidths = @(28, 22, 22, 22, 70)

    $inactiveUsers = @($users | Where-Object { $_.Enabled -and -not $_.Active })
    $sheets.Add([pscustomobject]@{
            Name = 'Inactive Users'; Columns = ($acctCols + @('Remarks', 'Status')); Widths = ($acctWidths + @(36, 28)); StatusColumn = 7
            Rows = @($inactiveUsers | ForEach-Object { , @($_.Sam, $_.Created, $_.LastLogon, $_.PwdLastSet, $_.Dn, '', '') })
        })
    $sheets.Add([pscustomobject]@{
            Name = 'Password_Never_expired'; Columns = $acctCols; Widths = $acctWidths; StatusColumn = 0
            Rows = @($users | Where-Object { $_.Enabled -and $_.PwdNever } | ForEach-Object { , @($_.Sam, $_.Created, $_.LastLogon, $_.PwdLastSet, $_.Dn) })
        })
    $sheets.Add([pscustomobject]@{
            Name = 'Inactive_Computer_Accounts'; Columns = $acctCols; Widths = $acctWidths; StatusColumn = 0
            Rows = @($computers | Where-Object { $_.Enabled -and -not $_.Active } | ForEach-Object { , @($_.Sam, $_.Created, $_.LastLogon, $_.PwdLastSet, $_.Dn) })
        })

    # ---- Privileged groups ----
    $byDn = @{}; foreach ($u in $users) { $byDn[$u.Dn] = $u }
    $summary = New-Object System.Collections.Generic.List[object]
    $memberSheets = [ordered]@{ 'Domain Administrators' = 'Domain Admins'; 'Enterprise Administrators' = 'Enterprise Admins'; 'Administrators' = 'Built-IN AD Administartors' }
    $memberRows = @{}
    foreach ($spec in $script:ADAuditExportGroups) {
        $g = $null; $rid = $null
        try {
            if ($spec.Sid) { $g = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter "(objectSid=$($spec.Sid))" -Properties 'distinguishedName' | Select-Object -First 1 }
            elseif ($spec.Rid) {
                $sidBase = $(if ($spec.Root) { $rootSid } else { $domainSid })
                $g = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter "(objectSid=$sidBase-$($spec.Rid))" -Properties 'distinguishedName' | Select-Object -First 1
                if ($sidBase -eq $domainSid) { $rid = $spec.Rid }
            }
            else { $g = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter "(&(objectCategory=group)(sAMAccountName=$(ConvertTo-ADAuditLdapFilterValue $spec.Name)))" -Properties 'distinguishedName' | Select-Object -First 1 }
        }
        catch { $g = $null }

        $members = New-Object System.Collections.Generic.List[object]
        $external = 0
        if ($g) {
            $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $filters = @('(memberOf:1.2.840.113556.1.4.1941:={0})' -f (ConvertTo-ADAuditLdapFilterValue ([string]$g.distinguishedName)))
            if ($rid) { $filters += "(primaryGroupID=$rid)" }
            foreach ($f in $filters) {
                foreach ($m in (Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter $f -Properties 'distinguishedName', 'objectClass')) {
                    $dn = [string]$m.distinguishedName
                    if (-not $seen.Add($dn)) { continue }
                    $cls = @($m.objectClass | ForEach-Object { [string]$_ })
                    if ($cls -contains 'foreignSecurityPrincipal') { $external++ }
                    elseif ($byDn.ContainsKey($dn)) { $members.Add($byDn[$dn]) }
                }
            }
        }
        $en = @($members | Where-Object { $_.Enabled })
        $summary.Add(@($spec.Label, $members.Count, $en.Count, ($members.Count - $en.Count),
                @($en | Where-Object { -not $_.Active }).Count, @($en | Where-Object { $_.PwdNever }).Count,
                @($en | Where-Object { $_.SmartCard }).Count, @($en | Where-Object { $_.Service }).Count,
                @($en | Where-Object { -not $_.NotDelegated }).Count, $external,
                @($members | Where-Object { $protected.Contains($_.Dn) }).Count))
        if ($memberSheets.Contains($spec.Label)) {
            $memberRows[$spec.Label] = @($members | Sort-Object Sam | ForEach-Object {
                    , @($_.Sam, (YN $_.Enabled), (YN $_.Active), (YN $_.PwdNever), (YN $_.Locked), (YN $_.SmartCard), (YN $_.Service), (YN $_.NotDelegated),
                        $_.Created, $_.LastLogon, $_.PwdLastSet, (YN $protected.Contains($_.Dn)), $_.Dn)
                })
        }
    }
    $sheets.Add([pscustomobject]@{
            Name = 'AD Group Memebership'; StatusColumn = 0
            Columns = @('Group Name', 'Nb Admins', 'Nb Enabled', 'Nb Disabled', 'Nb Inactive', 'Nb PWd never expire', 'Nb Smart Card required', 'Nb Service accounts', 'Nb can be delegated', 'Nb external users', 'Nb protected users')
            Widths = @(30, 12, 12, 12, 12, 20, 22, 20, 20, 18, 19)
            Rows = $summary.ToArray()
        })
    $memberCols = @('SamAccountName', 'Enabled', 'Active', 'Pwd never Expired', 'Locked', 'Smart Card required', 'Service account', 'Flag Cannot be delegated present', 'Creation date', 'Last login', 'Password last set', 'In Protected Users', 'Distinguished name')
    $memberWidths = @(22, 9, 8, 18, 8, 20, 16, 31, 22, 22, 22, 18, 70)
    foreach ($label in $memberSheets.Keys) {
        $sheets.Add([pscustomobject]@{ Name = $memberSheets[$label]; Columns = $memberCols; Widths = $memberWidths; StatusColumn = 0; Rows = @($memberRows[$label]) })
    }
    return $sheets.ToArray()
}
