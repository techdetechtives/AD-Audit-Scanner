#Requires -Version 5.1
<#
    GroupMembership
    AD-only inventory of EVERY group in the domain (custom and built-in, security and
    distribution) with its members. Written to GroupMembership.csv: one row per
    (group, member), plus one row for each empty group.

      Direct members      from the members' memberOf back-links (one LDAP query for all
                          members, so groups larger than 1,500 members are not truncated)
      Primary-group       users/computers whose primaryGroupID points at the group
                          (e.g. every user in Domain Users) - AD never lists these in
                          member/memberOf, but ADUC shows them
      Nested (optional)   with -IncludeNestedMembers, members inherited through nested
                          groups, with the group they come through (Via)

    Members from trusted domains show as foreign security principals and are resolved
    to DOMAIN\name where possible. These rows are inventory (Severity OK): they are not
    findings and are not scored. With -Baseline, membership changes in any group are
    reported (privileged groups are reported by the Groups scanner as well).
#>

function ConvertFrom-ADAuditGroupType {
    param($GroupType)
    $t = 0; if ($null -ne $GroupType) { $t = [int64]$GroupType }
    $scope = $(if ($t -band 0x8) { 'Universal' } elseif ($t -band 0x4) { 'DomainLocal' } elseif ($t -band 0x2) { 'Global' } else { 'Other' })
    if ($t -band 0x1) { $scope = 'BuiltinLocal' }
    $kind = $(if ($t -band 0x80000000) { 'Security' } else { 'Distribution' })
    [pscustomobject]@{ Scope = $scope; Type = $kind }
}

function Invoke-ADAuditGroupMembershipScan {
    [CmdletBinding()]
    param(
        [string]$Server,
        [string]$SearchBase,
        [pscredential]$Credential,
        $Privileged,
        [switch]$IncludeNestedMembers
    )

    # ---- All groups ----
    $groups = [ordered]@{}   # DN (lower) -> info
    $byRid = @{}            # RID -> group DN (lower), for primaryGroupID
    $gProps = 'distinguishedName', 'sAMAccountName', 'groupType', 'description', 'managedBy', 'objectSid', 'whenCreated', 'mail', 'member'
    foreach ($g in (Invoke-ADAuditLdapQuery -Server $Server -SearchBase $SearchBase -Credential $Credential -Filter '(objectCategory=group)' -Properties $gProps)) {
        $dn = [string]$g.distinguishedName
        $sid = ConvertTo-ADAuditSidString $g.objectSid
        $gt = ConvertFrom-ADAuditGroupType $g.groupType
        $key = $dn.ToLowerInvariant()
        $groups[$key] = [pscustomobject]@{
            DN = $dn; Name = [string]$g.sAMAccountName; Sid = $sid; Scope = $gt.Scope; Type = $gt.Type
            Description = [string]$g.description; ManagedBy = [string]$g.managedBy; Mail = [string]$g.mail
            WhenCreated = $g.whenCreated; Members = New-Object System.Collections.Generic.List[object]
            MemberDNs = @($g.member | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
        if ($sid -match '-(\d+)$') { $byRid[$Matches[1]] = $key }
    }

    # ---- Direct members via memberOf back-links ----
    $resolver = $null
    $mProps = 'distinguishedName', 'sAMAccountName', 'name', 'objectClass', 'memberOf', 'userAccountControl', 'objectSid'
    $memberInfo = @{}   # member DN (lower) -> info, reused for nesting
    foreach ($m in (Invoke-ADAuditLdapQuery -Server $Server -SearchBase $SearchBase -Credential $Credential -Filter '(memberOf=*)' -Properties $mProps)) {
        $dn = [string]$m.distinguishedName
        $class = [string](@($m.objectClass)[-1])
        $name = $(if ($m.sAMAccountName) { [string]$m.sAMAccountName } else { [string]$m.name })
        if ($class -eq 'foreignSecurityPrincipal') {
            if (-not $resolver) { $resolver = New-ADAuditSidResolver -Server $Server -Credential $Credential }
            $name = Resolve-ADAuditSid -Resolver $resolver -Sid $name
        }
        $enabled = $null
        if ($null -ne $m.userAccountControl) { $enabled = (([int]$m.userAccountControl) -band 0x2) -eq 0 }
        $info = [pscustomobject]@{ DN = $dn; Name = $name; Class = $class; Enabled = $enabled }
        $memberInfo[$dn.ToLowerInvariant()] = $info
        foreach ($gdn in @($m.memberOf | Where-Object { $_ })) {
            $g = $groups[([string]$gdn).ToLowerInvariant()]
            if ($g) { $g.Members.Add([pscustomobject]@{ Info = $info; Membership = 'Direct'; Via = $null }) }
        }
    }

    # ---- Direct members from each group's own member attribute ----
    # Catches members whose memberOf the scanning account can't read (e.g. user objects that only
    # grant Authenticated Users a few property sets). A group's member attribute returns up to
    # 1,500 values in one search; larger groups rely on the memberOf pass above.
    foreach ($g in @($groups.Values)) {
        if (-not $g.MemberDNs.Count) { continue }
        $have = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($x in $g.Members) { [void]$have.Add([string]$x.Info.DN) }
        foreach ($mdn in $g.MemberDNs) {
            if (-not $have.Add($mdn)) { continue }
            $info = $memberInfo[$mdn.ToLowerInvariant()]
            if (-not $info) {
                $o = $null
                try { $o = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $mdn -Scope Base -Filter '(objectClass=*)' -Properties 'distinguishedName', 'sAMAccountName', 'name', 'objectClass', 'userAccountControl' | Select-Object -First 1 } catch { }
                $class = $(if ($o -and $o.objectClass) { [string](@($o.objectClass)[-1]) } else { '' })
                $name = $(if ($o -and $o.sAMAccountName) { [string]$o.sAMAccountName } elseif ($o -and $o.name) { [string]$o.name } else { ($mdn -replace '^CN=((?:[^,\\]|\\.)*),.*$', '$1') -replace '\\(.)', '$1' })
                if ($class -eq 'foreignSecurityPrincipal') {
                    if (-not $resolver) { $resolver = New-ADAuditSidResolver -Server $Server -Credential $Credential }
                    $name = Resolve-ADAuditSid -Resolver $resolver -Sid $name
                }
                $enabled = $null
                if ($o -and $null -ne $o.userAccountControl) { $enabled = (([int]$o.userAccountControl) -band 0x2) -eq 0 }
                $info = [pscustomobject]@{ DN = $mdn; Name = $name; Class = $class; Enabled = $enabled }
                $memberInfo[$mdn.ToLowerInvariant()] = $info
            }
            $g.Members.Add([pscustomobject]@{ Info = $info; Membership = 'Direct'; Via = $null })
        }
    }

    # ---- Primary-group members (not in member/memberOf) ----
    $pgFilter = '(&(|(objectCategory=person)(objectCategory=computer)(objectClass=msDS-GroupManagedServiceAccount))(primaryGroupID=*))'
    foreach ($o in (Invoke-ADAuditLdapQuery -Server $Server -SearchBase $SearchBase -Credential $Credential -Filter $pgFilter -Properties 'distinguishedName', 'sAMAccountName', 'objectClass', 'primaryGroupID', 'userAccountControl')) {
        $gk = $byRid[[string]$o.primaryGroupID]
        if (-not $gk) { continue }
        $enabled = $null
        if ($null -ne $o.userAccountControl) { $enabled = (([int]$o.userAccountControl) -band 0x2) -eq 0 }
        $info = [pscustomobject]@{ DN = [string]$o.distinguishedName; Name = [string]$o.sAMAccountName; Class = [string](@($o.objectClass)[-1]); Enabled = $enabled }
        $groups[$gk].Members.Add([pscustomobject]@{ Info = $info; Membership = 'PrimaryGroup'; Via = $null })
    }

    # ---- Nested (effective) members, optional ----
    if ($IncludeNestedMembers) {
        foreach ($g in @($groups.Values)) {
            # Breadth-first walk over nested groups; direct/primary members first, so a member
            # reachable both directly and through nesting is only listed once (as Direct)
            $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $toVisit = New-Object 'System.Collections.Generic.List[string]'
            foreach ($d in $g.Members.ToArray()) {
                [void]$seen.Add([string]$d.Info.DN)
                if ($d.Info.Class -eq 'group') { $toVisit.Add([string]$d.Info.DN) }
            }
            $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            [void]$visited.Add([string]$g.DN)
            for ($i = 0; $i -lt $toVisit.Count; $i++) {
                $childDn = $toVisit[$i]
                if (-not $visited.Add($childDn)) { continue }   # loops are reported by the Groups scanner
                $child = $groups[$childDn.ToLowerInvariant()]
                if (-not $child) { continue }
                foreach ($cm in $child.Members.ToArray()) {
                    if ($cm.Membership -eq 'Nested') { continue }
                    if ($seen.Add([string]$cm.Info.DN)) { $g.Members.Add([pscustomobject]@{ Info = $cm.Info; Membership = 'Nested'; Via = $child.Name }) }
                    if ($cm.Info.Class -eq 'group') { $toVisit.Add([string]$cm.Info.DN) }
                }
            }
        }
    }

    # ---- Output ----
    $privDns = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($Privileged) { foreach ($pg in $Privileged.Groups) { [void]$privDns.Add($pg.DistinguishedName) } }

    foreach ($g in ($groups.Values | Sort-Object Name)) {
        $direct = @($g.Members | Where-Object { $_.Membership -ne 'Nested' }).Count
        $common = [ordered]@{
            Check = 'Membership'; Group = $g.Name; GroupScope = $g.Scope; GroupType = $g.Type
            PrivilegedGroup = $privDns.Contains($g.DN); DirectMemberCount = $direct
        }
        if ($g.Members.Count -eq 0) {
            $row = [ordered]@{}; foreach ($k in $common.Keys) { $row[$k] = $common[$k] }
            $row.Member = $null; $row.MemberType = $null; $row.MemberEnabled = $null; $row.Membership = '(empty)'; $row.Via = $null
            $row.MemberDN = $null; $row.Description = $g.Description; $row.ManagedBy = $g.ManagedBy; $row.Mail = $g.Mail; $row.GroupDN = $g.DN
            New-ADAuditResult -Scanner 'GroupMembership' -Target $g.Name -Severity 'OK' -Finding '' -Data $row
            continue
        }
        foreach ($m in ($g.Members | Sort-Object @{ Expression = { @{ Direct = 0; PrimaryGroup = 1; Nested = 2 }[$_.Membership] } }, @{ Expression = { $_.Info.Name } })) {
            $row = [ordered]@{}; foreach ($k in $common.Keys) { $row[$k] = $common[$k] }
            $row.Member = $m.Info.Name; $row.MemberType = $m.Info.Class; $row.MemberEnabled = $m.Info.Enabled; $row.Membership = $m.Membership; $row.Via = $m.Via
            $row.MemberDN = $m.Info.DN; $row.Description = $g.Description; $row.ManagedBy = $g.ManagedBy; $row.Mail = $g.Mail; $row.GroupDN = $g.DN
            New-ADAuditResult -Scanner 'GroupMembership' -Target $g.Name -Severity 'OK' -Finding '' -Data $row
        }
    }
}
