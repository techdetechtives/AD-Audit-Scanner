#Requires -Version 5.1
<#
    GpoSettings (PingCastle equivalents: A-DCLdapSign, A-DCLdapsChannelBinding, S-OldNtlm,
    S-KerberosArmoringDC, S-KerberosArmoring, S-WSUS-HTTP, S-DefenderASR, A-NoNetSessionHardening,
    S-TerminalServicesGPO, S-FirewallScript, S-FolderOptions)

    AD + SYSVOL, read-only. Reads the GPOs linked in the domain (domain root, OUs, sites) and
    parses their files in SYSVOL (never changes them):

      Machine\Registry.pol, User\Registry.pol                 Administrative Templates
      Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf       Security Options ([Registry Values])
      {Machine,User}\Preferences\Registry\Registry.xml       GPP registry items
      {Machine,User}\Preferences\FolderOptions\FolderOptions.xml  GPP file associations

    Domain controller settings use the GPOs that apply to OU=Domain Controllers (link order,
    enforced links, block inheritance). Client settings count when ANY linked GPO sets them.

    Limits: settings pushed by Intune / SCCM / local policy / scripts are not visible here.
    SYSVOL is read over SMB with the current Windows logon, not -Credential.
#>

$script:ADAuditAsrRules = [ordered]@{
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Abuse of exploited vulnerable signed drivers'
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Adobe Reader creating child processes'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office apps creating child processes'
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Credential stealing from LSASS'
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Executable content from email / webmail'
    '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'Executables unless they meet prevalence/age/trust'
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Obfuscated scripts'
    'd3e037e1-3eb8-44c8-a917-57927947596d' = 'JavaScript/VBScript launching downloaded executables'
    '3b576869-a4ec-4529-8536-b80a7769e899' = 'Office apps creating executable content'
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Office apps injecting code into other processes'
    '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Office communication app creating child processes'
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Persistence through WMI event subscription'
    'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Process creations from PSExec and WMI commands'
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Untrusted and unsigned processes from USB'
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Win32 API calls from Office macros'
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Advanced protection against ransomware'
}
$script:ADAuditScriptExtensions = @('js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta')

function ConvertFrom-ADAuditRegistryPol {
    <#
        Parses a Registry.pol (PReg v1) file: [key;value;type;size;data] entries, UTF-16LE.
        Returns Key, Name, Type, Value. Entries whose name starts with '**' (delete markers,
        e.g. '**del.X', '**DeleteValues') are returned with Deleted = $true.
    #>
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 8) { return }
    if ([BitConverter]::ToUInt32($Bytes, 0) -ne 0x67655250) { throw 'Not a Registry.pol file (bad signature)' }
    $n = $Bytes.Length
    $p = 8
    $uni = [System.Text.Encoding]::Unicode
    while ($p + 2 -le $n) {
        if ($Bytes[$p] -ne 0x5B -or $Bytes[$p + 1] -ne 0) { break }   # '['
        $p += 2
        $s = $p; while ($p + 1 -lt $n -and ($Bytes[$p] -ne 0 -or $Bytes[$p + 1] -ne 0)) { $p += 2 }
        $key = $uni.GetString($Bytes, $s, $p - $s); $p += 4             # NUL + ';'
        $s = $p; while ($p + 1 -lt $n -and ($Bytes[$p] -ne 0 -or $Bytes[$p + 1] -ne 0)) { $p += 2 }
        $name = $uni.GetString($Bytes, $s, $p - $s); $p += 4            # NUL + ';'
        if ($p + 10 -gt $n) { break }
        $type = [BitConverter]::ToUInt32($Bytes, $p); $p += 6           # type + ';'
        $size = [int][BitConverter]::ToUInt32($Bytes, $p); $p += 6      # size + ';'
        if ($size -lt 0 -or $p + $size -gt $n) { break }
        $value = $null
        if ($size -gt 0) {
            switch ($type) {
                { $_ -in 1, 2 } { $value = $uni.GetString($Bytes, $p, $size).TrimEnd([char]0) }                # REG_SZ / EXPAND_SZ
                4 { if ($size -ge 4) { $value = [BitConverter]::ToUInt32($Bytes, $p) } }                       # REG_DWORD
                7 { $value = @($uni.GetString($Bytes, $p, $size).Split([char]0) | Where-Object { $_ }) }       # REG_MULTI_SZ
                11 { if ($size -ge 8) { $value = [BitConverter]::ToUInt64($Bytes, $p) } }                      # REG_QWORD
                default { $value = [BitConverter]::ToString($Bytes, $p, $size) }
            }
        }
        $p += $size + 2                                                  # data + ']'
        [pscustomobject]@{ Key = $key; Name = $name; Type = $type; Value = $value; Deleted = $name.StartsWith('**') }
    }
}

function Get-ADAuditGpoFileData {
    <# One GPO's policy files from SYSVOL (read-only). #>
    param([Parameter(Mandatory)][string]$FileSysPath)
    $pol = New-Object System.Collections.Generic.List[object]
    $regValues = @{}; $prefText = ''; $folderText = ''; $errs = @()
    foreach ($side in 'Machine', 'User') {
        $f = Join-Path $FileSysPath "$side\Registry.pol"
        try {
            if (Test-Path -LiteralPath $f) {
                foreach ($e in (ConvertFrom-ADAuditRegistryPol -Bytes ([System.IO.File]::ReadAllBytes($f)))) {
                    $e | Add-Member -NotePropertyName Side -NotePropertyValue $side
                    $pol.Add($e)
                }
            }
        }
        catch { $errs += "$side Registry.pol: $($_.Exception.Message)" }
        foreach ($rel in 'Preferences\Registry\Registry.xml', 'Preferences\FolderOptions\FolderOptions.xml') {
            $x = Join-Path $FileSysPath "$side\$rel"
            try {
                if (Test-Path -LiteralPath $x) {
                    $t = Get-Content -LiteralPath $x -Raw
                    if ($rel -like '*FolderOptions*') { $folderText += $t } else { $prefText += $t }
                }
            }
            catch { $errs += "$side\$rel`: $($_.Exception.Message)" }
        }
    }
    $inf = Join-Path $FileSysPath 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    try {
        if (Test-Path -LiteralPath $inf) {
            $rv = Read-ADAuditIniSection -Lines (Get-Content -LiteralPath $inf) -Section 'Registry Values'
            foreach ($k in $rv.Keys) {
                # MACHINE\...\Name=4,2  -> value after the type
                $v = [string]$rv[$k]
                if ($v -match '^\d+,(.*)$') { $v = $Matches[1] }
                $regValues[$k.ToUpperInvariant()] = $v.Trim('"')
            }
        }
    }
    catch { $errs += "GptTmpl.inf: $($_.Exception.Message)" }
    [pscustomobject]@{ Pol = $pol.ToArray(); RegistryValues = $regValues; PrefText = $prefText; FolderOptionsText = $folderText; Error = ($errs -join '; ') }
}

function Get-ADAuditGpoPolValue {
    # Value of a Registry.pol setting in one GPO's data ($null if not set or deleted)
    param($Data, [string]$Key, [string]$Name, [string]$Side = 'Machine')
    $hit = $null
    foreach ($e in $Data.Pol) {
        if ($e.Side -eq $Side -and $e.Key -ieq $Key -and $e.Name -ieq $Name) { $hit = $e }
    }
    if ($hit -and -not $hit.Deleted) { return $hit.Value }
    return $null
}

function Get-ADAuditGpoMachineSetting {
    <#
        A machine registry setting from either GptTmpl.inf [Registry Values]
        (MACHINE\<key>\<name>) or Machine\Registry.pol (<key>, <name>).
    #>
    param($Data, [string]$Key, [string]$Name)
    $inf = "MACHINE\$Key\$Name".ToUpperInvariant()
    if ($Data.RegistryValues.ContainsKey($inf)) { return $Data.RegistryValues[$inf] }
    return (Get-ADAuditGpoPolValue -Data $Data -Key $Key -Name $Name)
}

function Get-ADAuditDcGpoChain {
    <#
        GPOs applying to OU=Domain Controllers, lowest -> highest precedence, as
        objects: Name, Scope, Dn, Path. Skips disabled links and GPOs with computer
        settings disabled.
    #>
    param([string]$Server, [pscredential]$Credential, [string]$NamingContext, [hashtable]$Gpos)
    $dcOu = "OU=Domain Controllers,$NamingContext"
    $domObj = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $NamingContext -Scope Base -Filter '(objectClass=*)' -Properties 'gPLink' | Select-Object -First 1
    $ouObj = Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $dcOu -Scope Base -Filter '(objectClass=*)' -Properties 'gPLink', 'gPOptions' | Select-Object -First 1
    $block = ($null -ne $ouObj.gPOptions) -and (([int]$ouObj.gPOptions -band 1) -ne 0)
    $domLinks = @(ConvertFrom-ADAuditGpLink ([string]$domObj.gPLink))
    $ouLinks = @(ConvertFrom-ADAuditGpLink ([string]$ouObj.gPLink))
    $ordered = @()
    if (-not $block) { $ordered += $domLinks | Where-Object { -not $_.Enforced } | ForEach-Object { @{ L = $_; S = 'Domain' } } }
    $ordered += $ouLinks | Where-Object { -not $_.Enforced } | ForEach-Object { @{ L = $_; S = 'Domain Controllers OU' } }
    $ordered += $ouLinks | Where-Object { $_.Enforced } | ForEach-Object { @{ L = $_; S = 'Domain Controllers OU (enforced)' } }
    $ordered += $domLinks | Where-Object { $_.Enforced } | ForEach-Object { @{ L = $_; S = 'Domain (enforced)' } }
    foreach ($o in $ordered) {
        if ($o.L.Disabled) { continue }
        $g = $Gpos[$o.L.GpoDN.ToLowerInvariant()]
        if (-not $g) { continue }
        $flags = 0; if ($null -ne $g.flags) { $flags = [int]$g.flags }
        if (($flags -band 2) -ne 0) { continue }
        [pscustomobject]@{ Name = [string]$g.displayName; Scope = $o.S; Dn = $o.L.GpoDN.ToLowerInvariant(); Path = [string]$g.gPCFileSysPath }
    }
}

function Invoke-ADAuditGpoSettingsScan {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential)

    $rootDse = Get-ADAuditRootDse -Server $Server -Credential $Credential
    $nc = $rootDse.DefaultNamingContext
    $domain = ConvertTo-ADAuditDnsName $nc

    function Out-Gpo([string]$Target, [string]$Severity, [string]$Finding, [System.Collections.IDictionary]$Data) {
        New-ADAuditResult -Scanner 'GpoSettings' -Target $Target -Severity $Severity -Finding $Finding -Data $Data
    }

    # ---- GPO objects and every place they are linked ----
    $gpos = @{}
    foreach ($g in (Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase "CN=Policies,CN=System,$nc" -Filter '(objectClass=groupPolicyContainer)' -Properties 'distinguishedName', 'displayName', 'gPCFileSysPath', 'flags')) {
        $gpos[([string]$g.distinguishedName).ToLowerInvariant()] = $g
    }
    $linkHolders = @(Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Filter '(&(gPLink=*)(|(objectClass=domainDNS)(objectCategory=organizationalUnit)))' -Properties 'gPLink')
    try { $linkHolders += @(Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase "CN=Sites,$($rootDse.ConfigurationNamingContext)" -Filter '(&(objectClass=site)(gPLink=*))' -Properties 'gPLink') } catch { }
    $linked = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($h in $linkHolders) { foreach ($l in (ConvertFrom-ADAuditGpLink ([string]$h.gPLink))) { if (-not $l.Disabled) { [void]$linked.Add($l.GpoDN.ToLowerInvariant()) } } }

    # Read each linked GPO's files once
    $data = @{}
    foreach ($dn in $linked) {
        $g = $gpos[$dn]
        if (-not $g) { continue }
        $flags = 0; if ($null -ne $g.flags) { $flags = [int]$g.flags }
        if ($flags -eq 3) { continue }   # all settings disabled
        $d = Get-ADAuditGpoFileData -FileSysPath ([string]$g.gPCFileSysPath)
        $d | Add-Member -NotePropertyName Name -NotePropertyValue ([string]$g.displayName)
        $d | Add-Member -NotePropertyName ComputerDisabled -NotePropertyValue (($flags -band 2) -ne 0)
        $data[$dn] = $d
        if ($d.Error) { Out-Gpo ([string]$g.displayName) 'Info' "Could not read GPO files: $($d.Error)" ([ordered]@{ Check = 'GPO'; Path = [string]$g.gPCFileSysPath }) }
    }
    $machineData = @($data.Values | Where-Object { -not $_.ComputerDisabled })
    Out-Gpo $domain 'Info' "$($data.Count) linked GPOs read from SYSVOL (of $($gpos.Count) GPOs)" ([ordered]@{ Check = 'Scope' })

    # ---- Domain controller settings: winning value across the DC GPO chain ----
    $chain = @(Get-ADAuditDcGpoChain -Server $Server -Credential $Credential -NamingContext $nc -Gpos $gpos)
    foreach ($c in $chain) {
        if (-not $data.ContainsKey($c.Dn)) {
            $d = Get-ADAuditGpoFileData -FileSysPath $c.Path
            $d | Add-Member -NotePropertyName Name -NotePropertyValue $c.Name
            $d | Add-Member -NotePropertyName ComputerDisabled -NotePropertyValue $false
            $data[$c.Dn] = $d
        }
    }
    function Get-DcSetting([string]$Key, [string]$Name) {
        $val = $null; $by = $null
        foreach ($c in $chain) {
            $v = Get-ADAuditGpoMachineSetting -Data $data[$c.Dn] -Key $Key -Name $Name
            if ($null -ne $v -and "$v" -ne '') { $val = $v; $by = $c.Name }
        }
        @{ Value = $val; By = $by }
    }
    function ConvertTo-IntOrNull($v) { if ("$v" -match '^\s*(\d+)\s*$') { return [int]$Matches[1] } return $null }

    $ntds = 'System\CurrentControlSet\Services\NTDS\Parameters'
    # LDAP signing (Domain controller: LDAP server signing requirements) 2 = require
    $s = Get-DcSetting $ntds 'LDAPServerIntegrity'; $v = ConvertTo-IntOrNull $s.Value
    if ($v -eq 2) { Out-Gpo 'LDAP signing' 'OK' '' ([ordered]@{ Check = 'DC'; Setting = 'LDAPServerIntegrity'; Value = $v; SetBy = $s.By }) }
    else {
        Out-Gpo 'LDAP signing' 'Medium' $(if ($null -eq $v) { 'LDAP signing not required on DCs (not set by any DC GPO; unsigned simple/SASL binds are accepted - LDAP relay)' } else { "LDAP signing not required on DCs (LDAPServerIntegrity = $v; 2 = require)" }) ([ordered]@{ Check = 'DC'; Setting = 'LDAPServerIntegrity'; Value = $v; SetBy = $s.By })
    }
    # LDAPS channel binding 2 = always
    $s = Get-DcSetting $ntds 'LdapEnforceChannelBinding'; $v = ConvertTo-IntOrNull $s.Value
    if ($v -eq 2) { Out-Gpo 'LDAPS channel binding' 'OK' '' ([ordered]@{ Check = 'DC'; Setting = 'LdapEnforceChannelBinding'; Value = $v; SetBy = $s.By }) }
    else {
        Out-Gpo 'LDAPS channel binding' 'Medium' $(if ($null -eq $v) { 'LDAPS channel binding not enforced on DCs (not set by any DC GPO - LDAPS relay)' } else { "LDAPS channel binding not enforced on DCs (LdapEnforceChannelBinding = $v; 2 = always)" }) ([ordered]@{ Check = 'DC'; Setting = 'LdapEnforceChannelBinding'; Value = $v; SetBy = $s.By })
    }
    # LAN Manager authentication level: 5 = refuse LM and NTLMv1
    $s = Get-DcSetting 'System\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'; $v = ConvertTo-IntOrNull $s.Value
    if ($v -eq 5) { Out-Gpo 'LAN Manager auth level' 'OK' '' ([ordered]@{ Check = 'DC'; Setting = 'LmCompatibilityLevel'; Value = $v; SetBy = $s.By }) }
    elseif ($null -ne $v -and $v -le 2) { Out-Gpo 'LAN Manager auth level' 'High' "DCs send and accept LM / NTLMv1 (LmCompatibilityLevel = $v)" ([ordered]@{ Check = 'DC'; Setting = 'LmCompatibilityLevel'; Value = $v; SetBy = $s.By }) }
    else {
        Out-Gpo 'LAN Manager auth level' 'Low' "DCs still accept NTLMv1 / LM responses (LmCompatibilityLevel = $(if ($null -eq $v) { 'not set, default 3' } else { $v }); 5 refuses them)" ([ordered]@{ Check = 'DC'; Setting = 'LmCompatibilityLevel'; Value = $v; SetBy = $s.By })
    }

    # Kerberos armoring (FAST) needs domain functional level 2012+
    $fl = 0
    try { $fl = [int](Invoke-ADAuditLdapQuery -Server $Server -Credential $Credential -SearchBase $nc -Scope Base -Filter '(objectClass=*)' -Properties 'msDS-Behavior-Version' | Select-Object -First 1).'msDS-Behavior-Version' } catch { }
    $kdcKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters'
    $kdc = $null; $kdcBy = $null
    foreach ($c in $chain) { $x = Get-ADAuditGpoPolValue -Data $data[$c.Dn] -Key $kdcKey -Name 'EnableCbacAndArmor'; if ($null -ne $x) { $kdc = [int]$x; $kdcBy = $c.Name } }
    if ($fl -ge 5) {
        Out-Gpo 'Kerberos armoring (DCs)' $(if ($kdc -eq 1) { 'OK' } else { 'Low' }) $(if ($kdc -eq 1) { '' } else { "Kerberos armoring (FAST) not enabled on DCs by GPO ('KDC support for claims, compound authentication and Kerberos armoring')" }) ([ordered]@{ Check = 'DC'; Setting = 'KDC EnableCbacAndArmor'; Value = $kdc; SetBy = $kdcBy })
    }

    # ---- Client / domain-wide settings (any linked GPO) ----
    $kc = @($machineData | Where-Object { (Get-ADAuditGpoPolValue -Data $_ -Key 'Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' -Name 'EnableCbacAndArmor') -eq 1 })
    if ($fl -ge 5) {
        Out-Gpo 'Kerberos armoring (clients)' $(if ($kc) { 'OK' } else { 'Low' }) $(if ($kc) { '' } else { "No GPO enables Kerberos armoring on clients ('Kerberos client support for claims, compound authentication and Kerberos armoring')" }) ([ordered]@{ Check = 'Client'; Setting = 'Kerberos EnableCbacAndArmor'; SetBy = (@($kc | ForEach-Object { $_.Name }) -join ', ') })
    }

    # WSUS over HTTP
    $wuKey = 'Software\Policies\Microsoft\Windows\WindowsUpdate'
    $wsus = 0
    foreach ($d in $machineData) {
        foreach ($n in 'WUServer', 'WUStatusServer') {
            $u = Get-ADAuditGpoPolValue -Data $d -Key $wuKey -Name $n
            if (-not $u) { continue }
            $wsus++
            if ("$u" -match '^(?i)http://') {
                Out-Gpo $d.Name 'Medium' "WSUS server uses unencrypted HTTP: $u ($n) - update traffic can be tampered with" ([ordered]@{ Check = 'Client'; Setting = $n; Value = "$u"; SetBy = $d.Name })
            }
            else { Out-Gpo $d.Name 'OK' '' ([ordered]@{ Check = 'Client'; Setting = $n; Value = "$u"; SetBy = $d.Name }) }
        }
    }
    if ($wsus -eq 0) { Out-Gpo 'WSUS' 'Info' 'No GPO sets a WSUS server' ([ordered]@{ Check = 'Client'; Setting = 'WUServer' }) }

    # Defender ASR rules
    $asrKey = 'Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
    $asr = @{}; $asrBy = @{}
    foreach ($d in $machineData) {
        foreach ($e in @($d.Pol | Where-Object { $_.Side -eq 'Machine' -and $_.Key -ieq $asrKey -and -not $_.Deleted })) {
            $asr[$e.Name.ToLowerInvariant()] = "$($e.Value)"; $asrBy[$d.Name] = $true
        }
    }
    if ($asr.Count -eq 0) {
        Out-Gpo 'Defender ASR' 'Low' 'No GPO configures Microsoft Defender ASR (attack surface reduction) rules' ([ordered]@{ Check = 'Client'; Setting = 'ASR Rules' })
    }
    else {
        $weak = @(); foreach ($g in $script:ADAuditAsrRules.Keys) { if ($asr[$g] -notin '1', '6') { $weak += $script:ADAuditAsrRules[$g] } }
        Out-Gpo 'Defender ASR' $(if ($weak) { 'Low' } else { 'OK' }) $(if ($weak) { "Defender ASR: $($weak.Count) of $($script:ADAuditAsrRules.Count) standard rules not in Block/Warn mode: $($weak -join ', ')" } else { '' }) ([ordered]@{ Check = 'Client'; Setting = 'ASR Rules'; Value = "$($asr.Count) rules configured"; SetBy = (@($asrBy.Keys) -join ', ') })
    }

    # NetCease (restrict NetSessionEnum)
    $nc1 = @($data.Values | Where-Object { $_.PrefText -match '(?i)SrvsvcSessionInfo' -or @($_.Pol | Where-Object { $_.Name -ieq 'SrvsvcSessionInfo' -and -not $_.Deleted }).Count -gt 0 })
    Out-Gpo 'Session enumeration' $(if ($nc1) { 'OK' } else { 'Low' }) $(if ($nc1) { '' } else { 'No GPO restricts NetSessionEnum (NetCease / SrvsvcSessionInfo): any user can list who is logged on to servers' }) ([ordered]@{ Check = 'Client'; Setting = 'SrvsvcSessionInfo'; SetBy = (@($nc1 | ForEach-Object { $_.Name }) -join ', ') })

    # RDP session time limits
    $tsKey = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
    $ts = @($data.Values | Where-Object { $d = $_; @('Machine', 'User' | Where-Object { (Get-ADAuditGpoPolValue -Data $d -Key $tsKey -Name 'MaxIdleTime' -Side $_) -or (Get-ADAuditGpoPolValue -Data $d -Key $tsKey -Name 'MaxDisconnectionTime' -Side $_) }).Count -gt 0 })
    Out-Gpo 'RDP session limits' $(if ($ts) { 'OK' } else { 'Low' }) $(if ($ts) { '' } else { 'No GPO sets RDP idle / disconnected session time limits (sessions and their credentials stay on servers)' }) ([ordered]@{ Check = 'Client'; Setting = 'MaxIdleTime / MaxDisconnectionTime'; SetBy = (@($ts | ForEach-Object { $_.Name }) -join ', ') })

    # Outbound firewall block for script engines
    $fwKey = 'Software\Policies\Microsoft\WindowsFirewall\FirewallRules'
    $fw = @($machineData | Where-Object { @($_.Pol | Where-Object { $_.Key -ieq $fwKey -and -not $_.Deleted -and "$($_.Value)" -match '(?i)Action=Block' -and "$($_.Value)" -match '(?i)Dir=Out' -and "$($_.Value)" -match '(?i)(wscript|cscript|mshta|powershell|pwsh)\.exe' }).Count -gt 0 })
    Out-Gpo 'Script engine Internet access' $(if ($fw) { 'OK' } else { 'Low' }) $(if ($fw) { '' } else { 'No GPO firewall rule blocks outbound Internet access for script engines (wscript, cscript, mshta, PowerShell)' }) ([ordered]@{ Check = 'Client'; Setting = 'FirewallRules'; SetBy = (@($fw | ForEach-Object { $_.Name }) -join ', ') })

    # Script file associations (double-click should open an editor, not run the script)
    $assoc = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $data.Values) {
        foreach ($m in [regex]::Matches($d.FolderOptionsText, '(?i)(?:fileExt(?:ension)?="|<FileExt\b[^>]*\bname=")\.?([a-z0-9]+)"')) { [void]$assoc.Add($m.Groups[1].Value) }
    }
    $missing = @($script:ADAuditScriptExtensions | Where-Object { -not $assoc.Contains($_) })
    Out-Gpo 'Script file associations' $(if ($missing) { 'Low' } else { 'OK' }) $(if ($missing) { "Script files still run with Windows Script Host on double-click: no GPO re-associates .$($missing -join ', .')" } else { '' }) ([ordered]@{ Check = 'Client'; Setting = 'FolderOptions'; Value = (@($assoc) -join ', ') })
}
