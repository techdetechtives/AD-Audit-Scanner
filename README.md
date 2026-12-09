# AD Audit Scanner

Read-only PowerShell AD audit scanners, modeled on PingCastle's health-check rules and `--scanner` modules. No module dependencies (uses `System.DirectoryServices` and netapi32), Windows PowerShell 5.1 or PowerShell 7 on Windows.

## Simple usage

The simplest way, no install needed:

1. Copy **`dist/AD-Audit.ps1`** to any domain-joined Windows machine.
2. Open PowerShell in that folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\AD-Audit.ps1 -Preset ADOnly -OpenReport
```

The report opens when the run finishes. All results are saved in a new `ADAudit-<date>` folder next to the script.

**Common runs:**

| You want | Command |
|---|---|
| AD checks only (safest, nothing sent to member computers) | `.\AD-Audit.ps1 -Preset ADOnly -OpenReport` |
| Everything | `.\AD-Audit.ps1 -OpenReport` |
| Only the domain controllers | `.\AD-Audit.ps1 -Preset DCsOnly -OpenReport` |
| What changed since last time | `.\AD-Audit.ps1 -Preset ADOnly -Baseline .\ADAudit-20261104-1200` |

**What you get in the report folder:**

- **Summary.html:** the risk score (0–100, lower is better) and each issue with how to fix it.
- **AllFindings.csv:** every issue, ready to sort and filter in Excel.
- **GroupMembership.csv:** every group in AD (built-in and custom, security and distribution) with its members, one row per member. Add `-IncludeNestedMembers` to also list members that come in through nested groups.
- **AD-Groups-Members-list.csv:** the same groups as an easy-to-read list: one row per group (built-in and custom) with its scope, type and member count, followed by its members listed under it.
- **AD_Audit_Export.xlsx:** review workbook: inactive users and computers, passwords that never expire, privileged group counts and members. See [Excel review workbook](#excel-review-workbook).

Run it as a normal domain user; that's enough for the ADOnly run. It only reads, so nothing in AD or on any computer is changed.

Once the module is on the PowerShell Gallery, you can skip the file copy: run `Install-Module AD-Audit` once, then just `ad-audit -Preset ADOnly -OpenReport`.

**Read-only: nothing is written to Active Directory, DCs or scanned hosts.** The only files written are the reports in `-OutputPath`, which must be a local folder.

### What touches other systems

| Target | Calls | Writes |
|---|---|---|
| AD | LDAP searches only (signed + sealed bind, `ReadonlyServer`), owner + DACL of security descriptors | None |
| DC Security log | `Get-WinEvent` queries | None |
| SYSVOL | `Get-Content`, `Import-Csv`, `Get-Acl` on GPO files/folders | None |
| Scanned hosts | TCP connect, SMB NEGOTIATE (no session), spooler pipe attributes, `NetLocalGroupGetMembers`, `NetShareEnum`, `LookupAccountSid`, one directory listing per share | None |

`tests/Test-ReadOnly.ps1` enforces this, including for the packaged files in `dist/` (each line is mapped back to its source file). It parses every script and fails on any command outside a read-only allowlist (including external tools such as auditpol or net), any ADSI/registry/WMI/file write method, any assignment to directory entry properties, unexpected native APIs, or a DirectoryEntry created outside `lib/Common.ps1`. Run it before merging changes: `pwsh -File tests/Test-ReadOnly.ps1` (with Windows PowerShell 5.1, pass the repo folder: `powershell -File tests\Test-ReadOnly.ps1 -Root .`).

Side effects that every authenticated read causes: logon/Kerberos events on DCs and hosts, a bad-password count if `-Credential` is mistyped, and SMB1 audit event 3000 when that audit is on (`-SkipSmb1` avoids it).

## Quick start

Pick one. All three run the same tool; parameters are identical.

**1. One file (easiest, works offline).** Copy `dist/AD-Audit.ps1` to a domain-joined machine and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\AD-Audit.ps1 -Preset ADOnly -OpenReport
```

**2. Download and run (machine with internet access):**

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
irm https://raw.githubusercontent.com/techdetechtives/AD-Audit-Scanner/main/dist/AD-Audit.ps1 -OutFile AD-Audit.ps1
(Get-FileHash .\AD-Audit.ps1).Hash      # compare with dist/SHA256SUMS
powershell -ExecutionPolicy Bypass -File .\AD-Audit.ps1 -Preset ADOnly -OpenReport
```

**3. PowerShell module.** Copy the `dist/AD-Audit` folder into a module path (e.g. `C:\Program Files\WindowsPowerShell\Modules`), then from any prompt:

```powershell
ad-audit -Preset ADOnly -OpenReport          # ad-audit is an alias of Invoke-ADAudit
Get-Help Invoke-ADAudit -Full
```

**4. From the PowerShell Gallery** (once published):

```powershell
Install-Module AD-Audit -Scope CurrentUser
ad-audit -Preset ADOnly -OpenReport
```

From a clone of this repo, `.\Invoke-ADAudit.ps1` works the same way.

### Presets

| Preset | Runs | Traffic |
|---|---|---|
| `Full` (default) | Every scanner | LDAP/SYSVOL, DC event logs, TCP 445 to active computers |
| `ADOnly` | DomainPolicy, Accounts, Groups, GroupMembership, OSInventory, LapsBitLocker, DomainControllers, AuditPolicy, GpoSettings, Permissions | LDAP + SYSVOL only, nothing sent to member hosts |
| `DCsOnly` | AD checks + Events, Spooler, SMB on domain controllers only | DCs only |
| `HostsOnly` | Spooler, Smb, LocalAdmin, Share | TCP 445 to active computers |

`-Scanners` overrides the preset. More examples:

```powershell
.\AD-Audit.ps1                                                    # everything
.\AD-Audit.ps1 -Preset DCsOnly -EventDays 30                      # DCs, plus 30 days of account/group changes
.\AD-Audit.ps1 -Baseline .\ADAudit-20261101-090000               # what changed since that run
.\AD-Audit.ps1 -Server dc01.corp.local -Credential (Get-Credential)   # LDAP as another account
.\AD-Audit.ps1 -Scanners Smb,Spooler -ComputerName srv01,srv02
```

Output goes to `.\ADAudit-<timestamp>\`:

| File | Contents |
|---|---|
| `<Scanner>.csv` | All rows from that scanner |
| `AD-Groups-Members-list.csv` | With GroupMembership: each group as a heading row (GroupName, scope, type, privileged, MemberCount), its members on the rows under it (Member, type, enabled, Direct / PrimaryGroup / Nested, DN). Empty groups show `(no members)` |
| `AllFindings.csv` | One row per issue that isn't OK, with Severity, Category, Rule and Remediation |
| `results.json` | All results plus run metadata, for a later `-Baseline` or for pushing into a SIEM/platform |
| `Changes.csv` | Only with `-Baseline`: what changed since the earlier run |
| `Summary.html` | Risk score per category, rules triggered with remediation, changes since baseline, High/Medium findings, recent DC changes |
| `AD_Audit_Export.xlsx` | Review workbook (when any AD scanner runs; `-NoExcel` turns it off). See [Excel review workbook](#excel-review-workbook) |

## Risk score

Every finding is mapped to a rule (e.g. *DCSync rights for non-DC accounts*, *Password never expires*) with remediation text, and each rule belongs to one of eight categories: Privileged Access, Permissions, Kerberos & Delegation, Passwords & Credentials, Host Hardening, Monitoring & Audit, Backup & Recovery, Stale Objects & Hygiene.

Scoring works like PingCastle: lower is better, 0–100 per category. Each triggered rule counts **once**, at the highest severity seen (High 15, Medium 8, Low 3 points), so 2,000 stale accounts don't outweigh one DCSync finding. The overall score is the worst category. Info findings and Events (activity, not posture) aren't scored. Scores are also stored in `results.json` (`Meta.Score`), so you can track them over time.

## Comparing runs (`-Baseline`)

Point `-Baseline` at an earlier output folder (or its `results.json`). Changes are reported as:

- **Added / Removed:** members of privileged groups (direct or nested). Every Added row is High.
- **Changed:** DomainPolicy settings whose value changed, e.g. MachineAccountQuota 10 → 0.
- **New / Resolved:** individual findings, e.g. an account newly set to *password never expires*, a new SPN on a user, new delegation, a host where SMBv1 was turned off.

Numbers and dates inside findings are normalised, so "password is 400 days old" and "401 days old" count as the same finding. Host findings are only marked Resolved when the host was actually scanned again, so an unreachable host doesn't look fixed. Only scanners that ran in both runs are compared. Events are time-windowed and aren't compared.

A simple routine: run weekly as a scheduled task with `-Baseline` pointing at the previous week's folder, and review `Changes.csv`.

When you compare a 1.4.0 run against an older baseline, the new checks show up as **New** findings even though nothing changed in AD. They are new checks, not new problems.

## Excel review workbook

Every run with at least one AD scanner also writes `AD_Audit_Export.xlsx`, a workbook for account reviews. It is built in PowerShell with no Excel or extra modules needed, from the same read-only LDAP queries. Tab names and columns follow the review workbook layout many teams already use, so they are kept as they are, including the original spelling.

| Tab | Rows | Columns |
|---|---|---|
| Inactive Users | Enabled users with no logon in `-InactiveDays` (default 180), including never-used accounts older than that | Name, Creation, Last logon, Pwd Last Set, Distinguished name, **Remarks**, **Status** (empty, for the reviewer; Status has a drop-down) |
| Password_Never_expired | Enabled users with *password never expires* | Name, Creation, Last logon, Pwd Last Set, Distinguished name |
| Inactive_Computer_Accounts | Enabled computers with no logon in `-InactiveDays` | same as above |
| AD Group Memebership | One row per privileged group: Account Operators, Administrators, Backup Operators, Certificate Operators, Certificate Publishers, Dns Admins, Domain / Enterprise / Enterprise Key / Key / Schema Administrators, Print Operators, Replicator, Server Operators | Nb Admins (user members, nested and via primary group), Nb Enabled, Nb Disabled, then counts among enabled members: Nb Inactive, Nb PWd never expire, Nb Smart Card required, Nb Service accounts (has an SPN), Nb can be delegated; plus Nb external users (foreign security principals) and Nb protected users |
| Domain Admins, Enterprise Admins, Built-IN AD Administartors | Every user member of that group (nested included) | SamAccountName, Enabled, Active, Pwd never Expired, Locked, Smart Card required, Service account, Flag Cannot be delegated present (YES/NO), Creation date, Last login, Password last set, In Protected Users, Distinguished name |

- Dates are UTC text (`yyyy-MM-dd HH:mm:ssZ`); an empty date means never set. Last logon is `lastLogonTimestamp`, which can lag the real last logon by up to 14 days.
- *Certificate Operators* is not a built-in group; the row is filled if a group with that name exists and stays 0 otherwise.
- Enterprise, Enterprise Key and Schema Admins live in the forest root. In a child domain the counts are read from the root domain's SID.
- Cells are written as text or numbers only, never formulas, so a crafted account name can't run anything when the file is opened.
- The workbook is never overwritten and only written to the local `-OutputPath`.

**The workbook contains user names, DNs and logon dates: treat it as confidential.** `.gitignore` excludes `*.xlsx` and `AD_Audit_Export*`, so neither filled-in review workbooks nor exports end up in this repo. Don't attach them to issues or pull requests.

## PingCastle coverage

Checks added in 1.4.0 to close gaps found by comparing with a PingCastle health-check report:

| PingCastle rule | Scanner | Our rule |
|---|---|---|
| A-DCLdapSign | GpoSettings | LDAP signing not required on DCs |
| (LDAPS channel binding) | GpoSettings | LDAPS channel binding not enforced |
| S-OldNtlm | GpoSettings | NTLMv1 / LM accepted by DCs |
| S-KerberosArmoringDC, S-KerberosArmoring | GpoSettings | Kerberos armoring (FAST) not enabled |
| S-WSUS-HTTP | GpoSettings | WSUS over HTTP |
| S-DefenderASR | GpoSettings | Defender ASR rules |
| A-NoNetSessionHardening | GpoSettings | NetSessionEnum not restricted (NetCease) |
| S-TerminalServicesGPO | GpoSettings | No RDP session time limits |
| S-FirewallScript | GpoSettings | Script engines can reach the Internet |
| S-FolderOptions | GpoSettings | Scripts run on double-click |
| P-RecycleBin | DomainPolicy | AD Recycle Bin not enabled |
| A-BackupMetadata | DomainPolicy | No recent AD backup |
| A-DsHeuristicsLDAPSecurity (and anonymous LDAP) | DomainPolicy | CVE-2021-42291 mitigation / Anonymous LDAP operations |
| A-SmartCardPwdRotation | DomainPolicy | Smart card password rotation |
| A-NoServicePolicy | DomainPolicy | No service account password policy |
| A-PreWin2000AuthenticatedUsers | DomainPolicy | Pre-Windows 2000 group contains Authenticated Users |
| S-AesNotEnabled | Accounts | Service accounts without Kerberos AES |
| P-AdminPwdTooOld | Accounts | Admin passwords older than 3 years |
| S-Inactive, P-Inactive | Accounts | Many inactive user / admin accounts |
| P-DelegationKeyAdmin | Permissions | Key Admins rights on domain root |
| P-UnprotectedOU | Permissions | OUs not protected from deletion |
| A-DnsZoneAUCreateChild | Permissions | Authenticated Users can create DNS records |

Already covered before 1.4.0: S-PrimaryGroup, S-PwdNeverExpires, S-OS-* (OSInventory), P-Delegated, P-ProtectedUsers, P-ServiceDomainAdmin, A-Krbtgt, A-LAPS-Not-Installed, A-AuditDC, A-AdminSDHolder (orphaned adminCount).

Not covered: **P-ControlPathIndirectMany** (multi-hop control paths). The Permissions scanner checks one hop only; use BloodHound or AD_Miner for full attack paths. Severities and scoring are this tool's own, so the numbers won't match PingCastle's points.

## Scanners

| Scanner | Type | What it checks |
|---|---|---|
| DomainPolicy | LDAP | Min password length, history, max age, lockout threshold, MachineAccountQuota, krbtgt password age, Guest enabled, Anonymous/Everyone in Pre-Windows 2000 Compatible Access, functional level, each fine-grained password policy (reversible encryption, admin policy under 14 chars, policies that apply to nothing), admins with only the default policy, no 20+ character policy for service accounts, Authenticated Users in Pre-Windows 2000 Compatible Access, AD Recycle Bin disabled, last AD backup (dSASignature metadata), dSHeuristics (anonymous LDAP, CVE-2021-42291 checks), smart-card-only password rotation |
| Accounts | LDAP | Privileged accounts (direct, nested and via primaryGroupID), service accounts (SPN or name pattern) and gMSAs, password never expires, password not required, reversible encryption, DES-only, never logged on, stale, old passwords, Kerberoastable (SPN on user), AS-REP roastable, unconstrained/constrained delegation (users and non-DC computers), too many group memberships, sIDHistory, orphaned adminCount=1, admins not in Protected Users / not "sensitive", password-like text in description, cleartext passwords in `userPassword` / `unixUserPassword` / `msSFU30Password` / `os400Password`, unexpected primaryGroupID on users and computers, service accounts without Kerberos AES, admin passwords older than 3 years, share of inactive users (> 25%) and admins (> 30%) |
| Groups | LDAP | Every member of Administrators, Domain/Enterprise/Schema Admins, Account/Server/Print/Backup Operators, GPO Creator Owners, Key Admins, DnsAdmins, with Direct/Nested; computers, foreign principals, disabled accounts in those groups; operator groups that aren't empty; group nesting deeper than `-MaxNestingDepth`; circular nesting; hidden admin membership via primaryGroupID; more than `-MaxDomainAdmins` enabled users in Domain/Enterprise Admins or Administrators; empty groups and OUs |
| GroupMembership | LDAP | Inventory of **every group** in the domain with its members, written to `GroupMembership.csv`: group scope (Global / DomainLocal / Universal / Builtin) and type (Security / Distribution), description, managedBy, mail, whether it is a privileged group, direct member count; per member: name, type (user, group, computer, contact, gMSA, foreign principal resolved to DOMAIN\name), enabled, and how it is a member (Direct, PrimaryGroup e.g. Domain Users, or Nested with the group it comes Via when `-IncludeNestedMembers` is set). Empty groups get one row. Inventory only: not scored. With `-Baseline`, members added to or removed from any group are listed in Changes.csv |
| OSInventory | LDAP | Unsupported / ending-soon Windows versions (built-in lifecycle table, late 2026), stale computer accounts |
| LapsBitLocker | LDAP | Legacy and Windows LAPS coverage and expiry, BitLocker recovery key escrow (reads timestamps/object existence only, never passwords or keys) |
| DomainControllers | LDAP + DNS | Every DC with site, IPs, OS, RODC/Global Catalog, FSMO roles. Flags: only one writable DC, DC account not seen for 30+ days, FSMO role held by a deleted DC, leftover NTDS Settings with no DC |
| AuditPolicy | LDAP + SYSVOL | Audit policy GPOs give DCs (domain + Domain Controllers OU links, honouring disabled/enforced links, block inheritance and disabled computer settings). Reads `audit.csv` and `GptTmpl.inf`, flags missing subcategories (Security Group Management, User Account Management, Directory Service Changes, Kerberos, etc.) and Security log size |
| GpoSettings | LDAP + SYSVOL | Security settings in linked GPOs (`Registry.pol`, `GptTmpl.inf`, GPP Registry / Folder Options). DCs (winning value across the DC GPO chain): LDAP signing, LDAPS channel binding, LAN Manager auth level (NTLMv1), KDC Kerberos armoring. Domain-wide: Kerberos armoring on clients, WSUS over HTTP, Defender ASR rules not in Block/Warn, NetSessionEnum not restricted (NetCease), no RDP idle/disconnect limits, no outbound firewall block for script engines, script files that still run on double-click. Settings from Intune/SCCM/local policy are not visible |
| Permissions | LDAP + SYSVOL | Reads owner + DACL of key objects (one hop, no BloodHound). **DCSync** rights on the domain root; dangerous rights for non-Tier-0 principals (GenericAll, WriteDacl, WriteOwner, write all properties, all extended rights, add member, reset password, add key credential / shadow credentials, write SPN, RBCD, logon script, altSecurityIdentities, gPLink) on the domain root, AdminSDHolder, Domain Controllers OU, DC computers, krbtgt, privileged groups and their members; non-Tier-0 **owners** of those objects; who can **edit GPOs** (AD object and SYSVOL folder; High when the GPO applies to DCs or the domain); who can **read LAPS passwords** (where the delegation is set); who can **read gMSA passwords**; Key Admins / Enterprise Key Admins with write-all on the domain root (2016 adprep bug); OUs without **accidental deletion protection**; DNS zones where broad groups can **create records** (ADIDNS spoofing). Broad groups (Everyone, Authenticated Users, Domain Users...) are called out |
| Events | RPC to DCs | Security log for the last `-EventDays`: users created/enabled/disabled/deleted/renamed/locked, password resets, computer accounts created, members added/removed from groups (High for privileged groups), SID history, DSRM password set, 4738 changes that matter (delegation, pre-auth off, password not required, SID history, primary group), and 5136 changes to SPN, delegation/RBCD, shadow credentials (msDS-KeyCredentialLink), sIDHistory, ACLs on AdminSDHolder/domain root, gPLink, logon scripts. Also reports how far back each DC's Security log actually goes |
| Spooler | TCP 445 | Print Spooler pipe reachable (High on DCs) |
| Smb | TCP 445 | SMBv1 enabled, SMB signing required, highest SMB2/3 dialect (NEGOTIATE packets only, no auth) |
| LocalAdmin | TCP 445 | Members of BUILTIN\Administrators; flags Everyone/Domain Users/Authenticated Users, orphaned SIDs, individual users |
| Share | TCP 445 | Disk shares and whether the scanning account can list each share root (reads one directory entry at most) |

## Tuning

| Parameter | Default | Purpose |
|---|---|---|
| `-ActiveDays` | 90 | Stale threshold for users and computers; host scanners only target computers active within this window |
| `-PasswordAgeDays` | 365 | Old password threshold |
| `-MaxGroupMemberships` | 20 | Flag users in more groups than this |
| `-MaxNestingDepth` | 3 | Flag groups nested deeper than this |
| `-IncludeNestedMembers` | off | GroupMembership: also list members inherited through nested groups |
| `-ServiceAccountPattern` | `^(svc\|srv\|sa\|sql\|app\|service)[-_.]...` | Regex for service-account naming in your org |
| `-Throttle` | 16 | Hosts scanned in parallel |
| `-TimeoutSeconds` / `-NetworkTimeoutMs` | 120 / 3000 | Per-host and per-connection timeouts |
| `-SkipSmb1` | off | Skip the SMB1 probe (see notes) |
| `-ComputerName`, `-DomainControllersOnly` | | Limit host scanners (and which DCs Events reads) |
| `-EventDays` / `-EventMaxPerDC` | 7 / 5000 | Events time window and per-DC cap |
| `-Baseline` | | Earlier run folder or `results.json` to compare against |
| `-MaxDomainAdmins` | 5 | Flag Domain/Enterprise Admins or Administrators with more enabled users |
| `-SkipSysvol` | off | Permissions: don't read GPO folder ACLs in SYSVOL |
| `-InactiveDays` | 180 | Excel workbook: no logon for this many days counts as inactive |
| `-NoExcel` | off | Don't write `AD_Audit_Export.xlsx` |

## Which account to run as

- **AD-only scanners:** any domain user works. BitLocker recovery objects are usually visible only to Domain Admins; otherwise the result shows `NotVisible` rather than false findings.
- **LocalAdmin:** needs local admin on targets (Windows 10 1607+ / Server 2016+ restrict remote SAM to admins). Non-admin runs show "Access denied".
- **Events:** the account must be in **Event Log Readers** on DCs (or be a Domain Admin), and TCP 135 + dynamic RPC ports to DCs must be open. Events only show up if the audit subcategories are on, so check the AuditPolicy scanner. 5136 events also need SACLs on the objects.
- **Permissions:** any domain user can read the owner and DACL of these objects. Principals are not expanded, so check who is in a flagged group. Only Allow ACEs are evaluated; a Deny ACE could block a reported right in rare cases.
- **AuditPolicy / GpoSettings:** any domain user. SYSVOL is read over SMB with your current Windows logon, not `-Credential`.
- **DomainPolicy:** the last-backup check reads the constructed `msDS-ReplAttributeMetaData` attribute of the domain root, which any domain user can read. If fine-grained password policies show as "Not readable", the LDAP search of `CN=Password Settings Container` failed. Non-admins usually can't list it, and on some DCs the search fails even for admins although `Get-ADFineGrainedPasswordPolicy` works. The admin and service-account policy checks are then skipped, so check them by hand.
- **Share:** run as a *plain domain user*. Any share root that account can list is readable by every domain user. To use another identity for host scans: `runas /netonly /user:CORP\audituser powershell.exe`.

## Safety notes

- Host scanners only make reads: TCP connect, SMB NEGOTIATE, the spoolss pipe attributes, NetLocalGroupGetMembers, NetShareEnum and one directory listing per share. They do not use zerologon, null-session, coercion or exploit checks.
- If "Audit SMB1 access" is enabled on targets, the SMB1 probe logs event 3000. Use `-SkipSmb1` if that is a concern.
- EDR/IDS may alert on many SMB connections from one host. Tell your SOC first, or lower `-Throttle`.
- The Windows lifecycle dates are a static table. Check https://learn.microsoft.com/lifecycle before you act on them.
- Events only reads the Security log (`Get-WinEvent`); it never clears or changes it. AuditPolicy only reads GPO files. To change audit policy, use Group Policy, not this tool.
- AuditPolicy can't see GPOs linked to AD sites, local policy, or `auditpol` changes made by hand. To confirm on a DC: `auditpol /get /category:*`.
- GpoSettings only sees what linked GPOs set. Settings pushed by Intune, SCCM, local policy or scripts are invisible to it, so a finding there means "not set by GPO". Confirm on the host before you act (e.g. `reg query HKLM\System\CurrentControlSet\Services\NTDS\Parameters` on a DC).
- If DCs already forward Security logs to a SIEM (e.g. TechDetechtives via Winlogbeat), do real-time detection there. Use the Events scanner for periodic review and to check log coverage.
- Enterprise/Schema Admins live in the forest root domain. When you scan a child domain, run it again against the root (`-Server rootdc`) to cover them.

## Changelog

**1.5.0**
- New `AD-Groups-Members-list.csv`: every group with its members listed under it.

**1.4.0**
- New **GpoSettings** scanner (LDAP signing / channel binding, NTLMv1 and Kerberos armoring on DCs; WSUS over HTTP, Defender ASR, NetCease, RDP limits, script-engine firewall rules and script file associations domain-wide).
- New DomainPolicy, Accounts and Permissions checks. See [PingCastle coverage](#pingcastle-coverage).
- New **Backup & Recovery** risk category (eight categories in total).
- New **Excel review workbook** `AD_Audit_Export.xlsx` (inactive users/computers, password never expires, privileged groups), with `-InactiveDays` and `-NoExcel`.
- Fix: the audit-policy finding for *User Account Management* was scored as the *SID history* rule.
- Fix: LDAP bind options are set directly on the .NET object (`psbase`), so the PowerShell ADSI adapter no longer treats them as an LDAP attribute.

**1.3.0**
- New **GroupMembership** scanner: every AD group with its members.

## Authorized use

Run AD-Audit only against Active Directory environments you own or are explicitly authorized to audit. Reports contain sensitive data about your domain (admin accounts, permissions, weaknesses), so store and share them accordingly. The `.gitignore` keeps report output out of git.

## License

MIT - see [LICENSE](LICENSE). Some checks are inspired by [PingCastle](https://github.com/netwrix/pingcastle), [EthicalInsight](https://github.com/AlchemiistCreative/EthicalInsight) and [AD_Miner](https://github.com/AD-Security/AD_Miner); no code from those projects is included.

## Development

Edit the sources (`Invoke-ADAudit.ps1`, `lib/`, `Scanners/`), never `dist/`. Then:

```powershell
pwsh -File tests/Test-ReadOnly.ps1        # read-only guard
pwsh -File build/Build-Package.ps1        # regenerate dist/AD-Audit.ps1, the module and SHA256SUMS
pwsh -File build/Build-Package.ps1 -Check # fails if dist/ is out of date
```

### Publishing to the PowerShell Gallery (maintainers)

1. Merge to `main`. Version comes from `$meta.Version` in `Invoke-ADAudit.ps1`; bump it and rebuild for every release.
2. Create an API key at <https://www.powershellgallery.com/account/apikeys>: scope *Push new packages and package versions*, glob pattern `AD-Audit`, short expiry.
3. On a Windows machine with PowerShell 5.1+ (PSScriptAnalyzer recommended: `Install-Module PSScriptAnalyzer`):

```powershell
.\build\Publish-Gallery.ps1                                                   # dry run: all checks, no upload
.\build\Publish-Gallery.ps1 -Publish -ApiKey (Read-Host 'API key' -AsSecureString)
```

The script refuses to publish unless it is on a clean `main`, `dist/` is up to date, the read-only guard and PSScriptAnalyzer pass, and the version isn't already on the Gallery. Warnings excluded on purpose are listed in `PSScriptAnalyzerSettings.psd1`.
