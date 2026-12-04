####################################################################################
# HostBadger collector: read-only snapshot of one Windows host's security posture
####################################################################################
<#
.SYNOPSIS
    Takes a read-only snapshot of the local Windows host's security settings
    and writes it as JSON (and a zip), for HostBadger.ps1 to analyze anywhere.

.DESCRIPTION
    One self-contained file, with no module, no prompt and every parameter
    optional, so any tool that can run a .ps1 on your hosts can run it: an
    EDR's live response (a CrowdStrike Falcon cloud script, for example), an
    RMM, Configuration Manager or Intune scripts, a Group Policy startup
    script, PowerShell remoting (Invoke-Command -FilePath). Through
    CrowdStrike Real Time Response:

        runscript -CloudFile="Collect-HostSnapshot" -Timeout=600
        get C:\Windows\Temp\HostBadger\hostsnapshot_<host>_<time>.zip

    It only reads. That means registry values, CIM classes, the Defender,
    SMB, firewall, BitLocker, local account and scheduled task cmdlets, file
    ACLs, the Authenticode signer of the DLLs that LSASS, the print spooler
    and netsh load, the machine's root certificates and saved Wi-Fi profiles
    (never a key), setup answer files, Group Policy Preferences copies and
    PowerShell histories (only how many values or lines look like a secret,
    never the secret), "auditpol /backup" and "secedit /export" (the last two
    write a temporary file that is deleted right away). It changes no setting, starts
    no process and opens no network connection of its own. The one exception
    is the opt-in -CheckUpdates, where the Windows Update Agent contacts its
    update server. Test-HostBadgerSafety.ps1 checks this claim against the code.

    It runs as SYSTEM (live response, deployment tools, startup scripts) or
    as a local administrator. As a standard
    user it still runs, but some sections (Defender exclusions, BitLocker,
    the audit policy, the security policy, the security log) can't be read.
    Those failures are recorded in meta.collectionErrors, and the analyzer
    lists the checks that depend on them as "not evaluated", never as clean.

    Command lines of services, scheduled tasks and Run keys are kept, because
    the privilege escalation checks need them. Anything that looks like a
    password argument is masked first (-p, /password:, pwd=...).

.PARAMETER OutDir
    Where to write. Default C:\Windows\Temp\HostBadger when running elevated,
    otherwise %TEMP%\HostBadger.
.PARAMETER NoZip
    Keep only the JSON.
.PARAMETER SkipAcl
    Don't read file ACLs of service, task and Run key executables (faster on
    hosts with thousands of services; the "writable by users" checks are then
    not evaluated).
.PARAMETER CheckUpdates
    Ask the Windows Update Agent which updates are still missing. This is the
    only option that causes network traffic: the agent contacts the WSUS server
    set by policy (WUServer) or, without one, Microsoft Update (HTTPS to
    *.update.microsoft.com). Off by default; without it the pending updates are
    simply not part of the snapshot.
.PARAMETER NamedPipes
    Also read who may write to each named pipe, to find the ones everyone can
    write to. Each pipe is opened for reading for a moment (one of its
    instances is taken, then given back at once; busy ones are skipped), so it
    is off by default; without it that check is not evaluated.
.PARAMETER EncryptPassword
    Encrypt the snapshot with this password: AES-256 with an HMAC-SHA256, keys
    from PBKDF2. The output is hostsnapshot_<host>_<time>.hbx and nothing is
    written in clear (the zip is built in memory). HostBadger.ps1 asks for the
    password, or takes -SnapshotPassword. Mind that a password given on a
    command line ends up in the command log of the tool that ran it (EDR,
    RMM, deployment job); -EncryptCertificate avoids
    that.
.PARAMETER EncryptCertificate
    Encrypt the snapshot to a certificate instead (CMS, AES-256): the path of
    a .cer file (DER or PEM), or the thumbprint of a certificate in the
    LocalMachine or CurrentUser store. Only the public key is needed here; the
    analyzer opens the file with the private key (certificate store or -SnapshotPfx).
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [switch]$NoZip,
    [switch]$SkipAcl,
    [switch]$CheckUpdates,
    [string]$EncryptPassword = '',
    [string]$EncryptCertificate = '',
    [switch]$NamedPipes
)

$ErrorActionPreference = 'Stop'
$script:CollectorVersion = '3.6'
$script:SchemaVersion = 1
$script:Errors = New-Object System.Collections.Generic.List[object]
$script:Sections = New-Object System.Collections.Generic.List[string]
$script:SectionSeconds = [ordered]@{}

# Progress cursor. PowerShell cannot draw while it is busy, so the cursor moves each time the script
# reports a step (a section, a service, a registry batch). It is drawn only on an interactive console;
# redirected output (an EDR session, a log file) gets nothing.
$script:SpinFrames = @('|', '/', '-', '\')
$script:SpinIndex = 0
$script:SpinLast = 0
$script:SpinWidth = 0
$script:SpinEnabled = $null
function Step-Spinner {
    param([string]$Message)
    if ($null -eq $script:SpinEnabled) {
        $script:SpinEnabled = $false
        try { $script:SpinEnabled = [bool]([Environment]::UserInteractive -and -not [Console]::IsOutputRedirected -and -not $env:HOSTBADGER_NO_SPINNER) } catch { }
    }
    # The window (Start-HostBadgerGui.ps1, no console) shows the current step from this table.
    if ($global:HostBadgerStatus -is [hashtable]) { $global:HostBadgerStatus['Text'] = $Message }
    if (-not $script:SpinEnabled) { return }
    $now = [Environment]::TickCount
    if (($now - $script:SpinLast) -lt 90 -and $script:SpinWidth -gt 0) { return }
    $script:SpinLast = $now
    $text = "$Message $($script:SpinFrames[$script:SpinIndex % 4])"
    $script:SpinIndex++
    $pad = [Math]::Max(0, $script:SpinWidth - $text.Length)
    # Straight to the console, not through the host: a transcript of the guided menu would keep every frame.
    [Console]::Write("`r$text$(' ' * $pad)")
    $script:SpinWidth = $text.Length
}
function Stop-Spinner {
    if ($script:SpinEnabled -and $script:SpinWidth -gt 0) { [Console]::Write("`r$(' ' * $script:SpinWidth)`r") }
    $script:SpinWidth = 0
}

function Add-CollectionError {
    param([string]$Section, [string]$Message)
    $script:Errors.Add([ordered]@{ section = $Section; message = $Message })
    Stop-Spinner
    Write-Warning "[$Section] $Message"
}

function Invoke-Section {
    # Each section runs on its own, so one failure doesn't lose the whole snapshot.
    param([string]$Name, [scriptblock]$Body)
    $script:SpinSection = $Name
    Step-Spinner "Collecting $Name"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $r = & $Body
        $script:Sections.Add($Name)
        return $r
    }
    catch {
        Add-CollectionError -Section $Name -Message $_.Exception.Message
        return $null
    }
    finally { $script:SectionSeconds[$Name] = [Math]::Round($sw.Elapsed.TotalSeconds, 1) }
}

function ConvertTo-IsoUtc {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    try {
        $d = [datetime]$Value
        if ($d.Year -lt 1990) { return $null }
        return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    catch { return $null }
}

function Get-RegValue {
    # Returns $null when the key or the value isn't there.
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch { return $null }
}

function Get-RegValueRaw {
    # As Get-RegValue, but a REG_EXPAND_SZ comes back as it is stored, so '%USERPROFILE%\...' stays
    # what the policy says instead of being expanded into the account the collector happens to run as.
    param([string]$Path, [string]$Name)
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if (@($item.GetValueNames()) -notcontains $Name) { return $null }
        return $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
    }
    catch { return $null }
}

function Get-ProfileUser {
    # The user a loaded hive (HKU\<SID>) belongs to: the leaf of its profile folder.
    param([string]$Sid)
    $p = "$(Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath')"
    if ($p) { return (Split-Path -Path $p -Leaf) }
    return $Sid
}

function Get-RegSubkeyValues {
    # Every value of a key as name -> value (used for the Run keys).
    param([string]$Path)
    $out = @()
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($n in $item.GetValueNames()) {
            if ($n -eq '') { continue }
            $out += [ordered]@{ name = $n; value = "$($item.GetValue($n))" }
        }
    }
    catch { }
    return $out
}

function Protect-CommandLine {
    # Masks anything that looks like a password on a command line.
    param([string]$Text)
    if (-not $Text) { return $Text }
    $t = [regex]::Replace($Text, '(?i)((?:^|\s)[-/](?:p|pw|pwd|pass|passwd|password|secret|token|key|apikey|api-key)(?:\s+|[:=]))("[^"]*"|''[^'']*''|\S+)', '$1***')
    $t = [regex]::Replace($t, '(?i)\b(password|passwd|pwd|secret|token|apikey|api_key)=("[^"]*"|[^\s;&]+)', '$1=***')
    return $t
}

function ConvertFrom-SecEditInf {
    # Turns the INF that "secedit /export" writes into data. The file is Unicode and its keys are in
    # English whatever the language of Windows. We keep only the account policy settings and the
    # user rights, and a right that nobody holds becomes an empty list.
    param([string[]]$Lines)
    $wanted = @('MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize',
        'LockoutBadCount', 'ResetLockoutCount', 'LockoutDuration', 'ClearTextPassword', 'AllowAdministratorLockout')
    $access = [ordered]@{}
    $rights = [ordered]@{}
    $section = ''
    foreach ($raw in $Lines) {
        $line = "$raw".Trim().TrimStart([char]0xFEFF)
        if (-not $line -or $line.StartsWith(';')) { continue }
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
        if ($line -notmatch '^([^=]+?)\s*=\s*(.*)$') { continue }
        $key = $Matches[1].Trim(); $val = $Matches[2].Trim()
        if ($section -eq 'System Access' -and $wanted -contains $key) {
            $n = 0
            if ([int]::TryParse($val, [ref]$n)) { $access[$key] = $n }
        }
        elseif ($section -eq 'Privilege Rights' -and $key -match '^Se\w+$') {
            $list = @($val -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ })
            $rights[$key] = $list
        }
    }
    return [ordered]@{ systemAccess = $access; privilegeRights = $rights }
}

function Test-DefinitionUpdateTitle {
    # Defender definitions, the antimalware platform and the malware removal tool install every day
    # or every month, so they say nothing about whether Windows itself is patched.
    # Their titles are localized ("Aggiornamento dell'intelligence sulla sicurezza..."), but their
    # KB numbers are not: 2267602 for the Defender definitions, 4052623 for the platform and 890830
    # for the removal tool.
    param([string]$Title)
    return ("$Title" -match '(?<!\d)(2267602|4052623|890830)(?!\d)' -or "$Title" -match '(?i)security intelligence|definition update|antimalware platform|malicious software removal')
}

function Get-ExecutablePath {
    # Finds the program that a command line starts: the quoted path, or else everything up to ".exe"
    # (or the first space), with environment variables expanded.
    param([string]$CommandLine)
    if (-not $CommandLine) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return $c.Substring(1, $end - 1) }
        return $c.Trim('"')
    }
    $m = [regex]::Match($c, '(?i)^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr))(\s|$)')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+')[0]
}

# Principals that should never be able to write a program that SYSTEM or an administrator runs:
# Everyone, Users, Authenticated Users, Interactive, and the Domain Users and Domain Computers
# groups of any domain.
$script:LowPrivSids = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-4', 'S-1-5-2', 'S-1-5-7')
function Test-LowPrivSid {
    param([string]$Sid)
    if ($script:LowPrivSids -contains $Sid) { return $true }
    return ($Sid -match '^S-1-5-21-\d+-\d+-\d+-(513|515)$')
}

# The permission bits that let someone change or replace a file, or add one to a folder: WriteData
# (add a file), AppendData (add a subfolder), Delete, ChangePermissions, TakeOwnership, and
# GENERIC_WRITE and GENERIC_ALL as they appear in inherit-only entries. We list the bits one by one
# because Modify and FullControl, used as masks, include the read bits, and then ReadAndExecute
# would match.
$script:WriteMask = [int64](0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
$script:AclCache = @{}

function ConvertTo-ReadableFileRights {
    # FileSystemRights.ToString() falls back to a bare (sometimes negative) number when the mask uses
    # the raw GENERIC_READ/WRITE/EXECUTE/ALL bits instead of the specific rights .NET's enum names --
    # seen in practice on inherit-only template ACEs some installers write (confirmed on a real
    # Authenticated Users entry: -536805376, i.e. 0xE0010000 = GENERIC_READ|WRITE|EXECUTE + Delete).
    # Those bits are decomposed into readable names here; a mask that already has a name is unchanged.
    # [System.Security.AccessControl.FileSystemRights]$Value (PowerShell's type-cast operator) throws
    # on a value with undefined bits, even though it is a [Flags] enum; [Enum]::ToObject does not
    # validate and matches plain .NET Enum.ToString() behavior (a name when one matches, otherwise the
    # bare number), which is what we actually want here.
    param([int64]$Value)
    $fsr = [System.Security.AccessControl.FileSystemRights]
    $text = "$([Enum]::ToObject($fsr, $Value))"
    if ($text -match '^-?\d+$') {
        $names = @(); $generic = 0
        if (($Value -band 0x10000000) -ne 0) { $names += 'GenericAll'; $generic = $generic -bor 0x10000000 }
        else {
            if (($Value -band [int]0x80000000) -ne 0) { $names += 'GenericRead'; $generic = $generic -bor [int]0x80000000 }
            if (($Value -band 0x40000000) -ne 0) { $names += 'GenericWrite'; $generic = $generic -bor 0x40000000 }
            if (($Value -band 0x20000000) -ne 0) { $names += 'GenericExecute'; $generic = $generic -bor 0x20000000 }
        }
        $rest = $Value -band (-bnot $generic)
        if ($rest -ne 0) { $names += "$([Enum]::ToObject($fsr, $rest))" }
        if ($names.Count -gt 0) { return ($names -join ', ') }
    }
    return $text
}

function Get-LowPrivWriters {
    # Who, among the low-privileged principals, can write the file or its folder. It only reads ACLs
    # (Get-Acl).
    param([string]$Path)
    # Return nothing rather than $null: @($null) would count as one empty writer.
    if ($SkipAcl -or -not $Path) { return }
    Step-Spinner "Collecting $script:SpinSection (file permissions)"
    $key = $Path.ToLower()
    if ($script:AclCache.ContainsKey($key)) { return $script:AclCache[$key] }
    $result = @()
    foreach ($target in @(@{ Scope = 'file'; Path = $Path }, @{ Scope = 'folder'; Path = (Split-Path -Path $Path -Parent) })) {
        if (-not $target.Path -or -not (Test-Path -LiteralPath $target.Path)) { continue }
        try {
            $acl = Get-Acl -LiteralPath $target.Path
            foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($ace.AccessControlType -ne 'Allow') { continue }
                $sid = $ace.IdentityReference.Value
                if (-not (Test-LowPrivSid $sid)) { continue }
                if (([int64]$ace.FileSystemRights -band $script:WriteMask) -eq 0) { continue }
                # On a folder, an entry that applies to subfolders only doesn't let anyone drop or
                # replace the file itself.
                if ($target.Scope -eq 'folder' -and ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    -not ($ace.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)) { continue }
                $result += [ordered]@{ scope = $target.Scope; sid = $sid; rights = (ConvertTo-ReadableFileRights ([int64]$ace.FileSystemRights)) }
            }
        }
        catch { }
    }
    $script:AclCache[$key] = $result
    return $result
}

function Get-ServiceDescriptor {
    # The security descriptor of a service: the "Security" value in the "Security" subkey of its
    # registry key (readable by administrators and SYSTEM), else what "sc.exe sdshow" prints (the
    # service manager answers anyone allowed to read the permissions, so a run without administrator
    # rights still sees them). Read only. A service without that subkey has the default descriptor,
    # which lets only administrators change, start or stop it: returns 'default'. $null when neither
    # source could be read, which is not the same as "nobody".
    param([string]$Name)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name\Security"
    if (-not (Test-Path -LiteralPath $key)) { return 'default' }
    try {
        $bytes = (Get-ItemProperty -LiteralPath $key -Name 'Security' -ErrorAction Stop).Security
        if ($bytes) { return (New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$bytes), 0) }
    }
    catch { }
    # With ErrorActionPreference set to Stop, Windows PowerShell 5.1 turns stderr of a native command
    # into an exception, so we read the output with Continue.
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $sddl = @(& sc.exe sdshow "$Name" 2>$null | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^(O:|G:|D:|S:)' }) | Select-Object -First 1
        if ($sddl) { return (New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $sddl) }
    }
    catch { }
    finally { $ErrorActionPreference = $prevPref }
    return $null
}

# The service rights that matter here, by bit: changing the configuration (the program and the
# account it runs as), the permissions or the owner gives the service account to whoever has them;
# deleting removes the service; starting and stopping run planted code on demand. GENERIC_* as they
# map for services (GENERIC_WRITE includes CHANGE_CONFIG, GENERIC_EXECUTE start and stop).
$script:ServiceRightBits = [ordered]@{
    ChangeConfig = 0x2; Start = 0x10; Stop = 0x20; Delete = 0x10000; WriteDac = 0x40000; WriteOwner = 0x80000
    GenericAll = 0x10000000; GenericExecute = 0x20000000; GenericWrite = 0x40000000
}
function Get-ServicePermissions {
    # Who, besides SYSTEM, the administrators and service identities, holds one of the rights above on
    # a service, and which low-privileged principals may start it (startableBy, kept for the checks
    # that read it). readable = $false when the descriptor could not be read.
    param([string]$Name)
    $res = [ordered]@{ readable = $false; startableBy = @(); permissions = @() }
    $sd = Get-ServiceDescriptor $Name
    if ($null -eq $sd) { return $res }
    $res.readable = $true
    if ($sd -is [string]) { return $res }
    $trusted = { param($s) $s -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-6', 'S-1-5-32-544', 'S-1-5-32-547', 'S-1-5-32-549') -or $s -match '^S-1-(3|15)-' -or $s -match '^S-1-5-80-' -or $s -match '^S-1-5-21-\d+-\d+-\d+-(500|512|518|519)$' }
    $starters = @(); $perms = @()
    foreach ($ace in @($sd.DiscretionaryAcl)) {
        if ("$($ace.AceType)" -ne 'AccessAllowed') { continue }
        $sid = $ace.SecurityIdentifier.Value
        $mask = [int64]$ace.AccessMask
        if ((Test-LowPrivSid $sid) -and ($mask -band (0x10 -bor 0x10000000 -bor 0x20000000))) { $starters += $sid }
        if (& $trusted $sid) { continue }
        $names = @($script:ServiceRightBits.Keys | Where-Object { $mask -band $script:ServiceRightBits[$_] })
        if ($names.Count -gt 0) { $perms += [ordered]@{ sid = $sid; rights = ($names -join ', ') } }
    }
    $res.startableBy = @($starters | Select-Object -Unique)
    $res.permissions = $perms
    return $res
}

# Who controls a folder: its owner, and every non-administrator entry that lets someone change the
# permissions, take ownership or delete what is inside (not mere write access, which the checks above
# already report). Read only (Get-Acl), cached per folder.
$script:FolderControlCache = @{}
function Get-FolderControl {
    param([string]$Path)
    $key = $Path.ToLower()
    if ($script:FolderControlCache.ContainsKey($key)) { return $script:FolderControlCache[$key] }
    $res = @()
    try {
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        $trusted = { param($s) $s -eq 'S-1-5-18' -or $s -eq 'S-1-5-32-544' -or $s -eq 'S-1-3-0' -or $s -match '^S-1-5-80-' -or $s -match '^S-1-5-21-\d+-\d+-\d+-(500|512|518|519)$' }
        if ($owner -and -not (& $trusted $owner)) { $res += [ordered]@{ kind = 'owner'; sid = $owner; rights = 'Owner' } }
        foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $sid = $ace.IdentityReference.Value
            if (& $trusted $sid) { continue }
            # DELETE, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership
            if (([int64]$ace.FileSystemRights -band (0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000)) -eq 0) { continue }
            if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            $res += [ordered]@{ kind = 'acl'; sid = $sid; rights = "$($ace.FileSystemRights)" }
        }
    }
    catch { }
    $script:FolderControlCache[$key] = $res
    # A bare array return (no unary comma): PowerShell streams its elements out one by one, which is
    # what the caller's @(... | Where-Object { $_ }) expects; a leading comma would wrap the array.
    return $res
}

function Get-AncestorControl {
    # The folders above a service program, from its own folder up to (not including) the drive root.
    # Level 1 is the program's folder. Folders under the Windows directory are left out.
    param([string]$Exe)
    $out = @()
    if ($SkipAcl -or -not $Exe) { return $out }
    $dir = Split-Path -Path $Exe -Parent
    $level = 1
    while ($dir -and $dir.Length -gt 3 -and $level -le 8) {
        if ($dir -match '(?i)^[a-z]:\\windows(\\|$)') { break }
        if (Test-Path -LiteralPath $dir) {
            foreach ($c in @(Get-FolderControl $dir | Where-Object { $_ })) { $out += [ordered]@{ level = $level; kind = $c.kind; sid = $c.sid; rights = $c.rights } }
        }
        $parent = Split-Path -Path $dir -Parent
        if ($parent -eq $dir) { break }
        $dir = $parent; $level++
    }
    return $out
}

function Get-FolderCreators {
    # Who, outside SYSTEM, the administrators and service identities, may create a file (Kind 'file')
    # or a subfolder (Kind 'folder') in a folder, or take it over (ChangePermissions, TakeOwnership,
    # GENERIC_WRITE/ALL). Only entries that apply to the folder itself count: an inherit-only entry is
    # about what gets created later. Local accounts are kept (the analyzer drops the administrators);
    # the built-in administrator and the domain admin groups are not. Read only (Get-Acl).
    param([string]$Path, [string]$Kind = 'file')
    $create = if ($Kind -eq 'folder') { 0x4 } else { 0x2 }
    $mask = [int64]($create -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
    $res = @()
    try {
        $acl = Get-Acl -LiteralPath $Path
        foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $sid = $ace.IdentityReference.Value
            if (-not (Test-LowPrivSid $sid) -and $sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { continue }
            if ($sid -match '^S-1-5-21-\d+-\d+-\d+-(498|500|512|516|518|519|520|521)$') { continue }
            if (([int64]$ace.FileSystemRights -band $mask) -eq 0) { continue }
            $res += [ordered]@{ sid = $sid; rights = (ConvertTo-ReadableFileRights ([int64]$ace.FileSystemRights)) }
        }
    }
    catch { }
    return $res
}

$isAdmin = $false
$isSystem = $false
try {
    $idn = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isSystem = $idn.User.Value -eq 'S-1-5-18'
    $isAdmin = ([Security.Principal.WindowsPrincipal]$idn).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
catch { }
if (-not $OutDir) { $OutDir = if ($isAdmin -or $isSystem) { 'C:\Windows\Temp\HostBadger' } else { Join-Path $env:TEMP 'HostBadger' } }

Write-Host "HostBadger collector $script:CollectorVersion on $env:COMPUTERNAME (admin: $isAdmin, SYSTEM: $isSystem)"

# ------------------------------------------------------------------ host
$cs = $null; $os = $null
# Encrypted snapshot (.hbx): "HBX1", a mode byte, then
#   mode 1 (password):    kdf byte (1 PBKDF2-SHA256, 2 PBKDF2-SHA1), iterations (Int32 LE), salt (16),
#                         IV (16), AES-256-CBC ciphertext, HMAC-SHA256 of everything before it (32);
#                         the 64 PBKDF2 bytes are the AES key and the HMAC key;
#   mode 2 (certificate): a CMS EnvelopedData (AES-256) for the certificate's public key.
# The plaintext is the zip of the snapshot. Read back by Unprotect-SnapshotBytes in lib\Common.ps1.
function Protect-SnapshotBytes {
    param([byte[]]$Data, [string]$Password, $Certificate)
    $ms = New-Object System.IO.MemoryStream
    $ms.Write([Text.Encoding]::ASCII.GetBytes('HBX1'), 0, 4)
    if ($Certificate) {
        Add-Type -AssemblyName System.Security
        $ms.WriteByte(2)
        $content = New-Object System.Security.Cryptography.Pkcs.ContentInfo -ArgumentList (, $Data)
        $aes256 = New-Object System.Security.Cryptography.Pkcs.AlgorithmIdentifier -ArgumentList (New-Object System.Security.Cryptography.Oid '2.16.840.1.101.3.4.1.42')
        $cms = New-Object System.Security.Cryptography.Pkcs.EnvelopedCms -ArgumentList $content, $aes256
        $cms.Encrypt((New-Object System.Security.Cryptography.Pkcs.CmsRecipient -ArgumentList $Certificate))
        $der = $cms.Encode()
        $ms.Write($der, 0, $der.Length)
        return , $ms.ToArray()
    }
    $ms.WriteByte(1)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $salt = New-Object byte[] 16; $iv = New-Object byte[] 16
    $rng.GetBytes($salt); $rng.GetBytes($iv)
    $pw = [Text.Encoding]::UTF8.GetBytes($Password)
    # PBKDF2-SHA256 needs .NET Framework 4.7.2; older ones fall back to SHA-1 with more rounds.
    try { $iter = 600000; $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($pw, $salt, $iter, [System.Security.Cryptography.HashAlgorithmName]::SHA256); $kdfId = 1 }
    catch { $iter = 1300000; $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $pw, $salt, $iter; $kdfId = 2 }
    $keys = $kdf.GetBytes(64)
    $ms.WriteByte($kdfId)
    $ms.Write([BitConverter]::GetBytes([int]$iter), 0, 4)
    $ms.Write($salt, 0, 16); $ms.Write($iv, 0, 16)
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = $keys[0..31]; $aes.IV = $iv
    $ct = $aes.CreateEncryptor().TransformFinalBlock($Data, 0, $Data.Length)
    $ms.Write($ct, 0, $ct.Length)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, [byte[]]$keys[32..63])
    $tag = $hmac.ComputeHash($ms.ToArray())
    $ms.Write($tag, 0, 32)
    return , $ms.ToArray()
}

function Get-EncryptionCertificate {
    # A .cer file (DER or PEM), or a thumbprint in the LocalMachine / CurrentUser stores.
    param([string]$Value)
    if (Test-Path -LiteralPath $Value -PathType Leaf) { return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (Resolve-Path -LiteralPath $Value).Path }
    $thumb = ($Value -replace '\s', '').ToUpper()
    if ($thumb -match '^[0-9A-F]{40}$') {
        $c = @(Get-ChildItem -Path 'Cert:\LocalMachine', 'Cert:\CurrentUser' -Recurse | Where-Object { $_.Thumbprint -eq $thumb }) | Select-Object -First 1
        if ($c) { return $c }
    }
    throw "Encryption certificate not found: $Value (a .cer file or a thumbprint in the certificate store)"
}

# Encryption is checked before anything is collected: a missing certificate stops the run now, not
# after minutes of work.
if ($EncryptPassword -and $EncryptCertificate) { throw 'Use -EncryptPassword or -EncryptCertificate, not both.' }
$script:EncCert = if ($EncryptCertificate) { Get-EncryptionCertificate $EncryptCertificate } else { $null }

$hostInfo = Invoke-Section 'host' {
    $script:cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $script:os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $role = switch ([int]$script:cs.DomainRole) { { $_ -in 0, 1 } { 'workstation' } { $_ -in 2, 3 } { 'server' } default { 'dc' } }
    # Machine SID: the SID of a local account without its last part (the RID).
    $machineSid = $null
    try {
        $la = Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=True" | Select-Object -First 1
        if ($la) { $machineSid = $la.SID -replace '-\d+$', '' }
    }
    catch { }
    [ordered]@{
        name          = "$env:COMPUTERNAME"
        dnsDomain     = "$($script:cs.Domain)"
        partOfDomain  = [bool]$script:cs.PartOfDomain
        domainRole    = [int]$script:cs.DomainRole
        role          = $role
        machineSid    = $machineSid
        manufacturer  = "$($script:cs.Manufacturer)"
        model         = "$($script:cs.Model)"
        hypervisor    = [bool]$script:cs.HypervisorPresent
        os            = [ordered]@{
            caption        = "$($script:os.Caption)"
            version        = "$($script:os.Version)"
            build          = [int]$script:os.BuildNumber
            ubr            = Get-RegValue $cv 'UBR'
            displayVersion = "$(Get-RegValue $cv 'DisplayVersion')"
            editionId      = "$(Get-RegValue $cv 'EditionID')"
            productType    = [int]$script:os.ProductType
            architecture   = "$($script:os.OSArchitecture)"
            installDateUtc = ConvertTo-IsoUtc $script:os.InstallDate
            lastBootUtc    = ConvertTo-IsoUtc $script:os.LastBootUpTime
        }
    }
}

# ------------------------------------------------------------------ patches
$patches = Invoke-Section 'patches' {
    $hot = @()
    foreach ($q in @(Get-CimInstance -ClassName Win32_QuickFixEngineering)) {
        $hot += [ordered]@{ id = "$($q.HotFixID)"; description = "$($q.Description)"; installedOnUtc = ConvertTo-IsoUtc $q.InstalledOn }
    }
    # Windows Update history: the date of the last update that installed (definition updates don't count).
    $lastWu = $null
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $n = $searcher.GetTotalHistoryCount()
        if ($n -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, [Math]::Min($n, 200)))) {
                # Operation 1 = install, ResultCode 2 = succeeded.
                if ($h.Operation -eq 1 -and $h.ResultCode -eq 2 -and -not (Test-DefinitionUpdateTitle "$($h.Title)")) {
                    $d = ConvertTo-IsoUtc $h.Date
                    if ($d -and (-not $lastWu -or $d -gt $lastWu)) { $lastWu = $d }
                }
            }
        }
    }
    catch { }
    # A restart that installed updates are waiting for: Component Based Servicing and Windows Update
    # each leave a key until the restart.
    $rebootPending = [ordered]@{
        cbs           = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        windowsUpdate = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    }
    [ordered]@{ hotfixes = $hot; lastUpdateInstalledUtc = $lastWu; rebootPending = $rebootPending }
}

# ------------------------------------------------------------------ defender
$defender = Invoke-Section 'defender' {
    $st = Get-MpComputerStatus
    $d = [ordered]@{
        present                   = $true
        amRunningMode             = "$($st.AMRunningMode)"
        amServiceEnabled          = [bool]$st.AMServiceEnabled
        antivirusEnabled          = [bool]$st.AntivirusEnabled
        realTimeProtectionEnabled = [bool]$st.RealTimeProtectionEnabled
        behaviorMonitorEnabled    = [bool]$st.BehaviorMonitorEnabled
        ioavProtectionEnabled     = [bool]$st.IoavProtectionEnabled
        isTamperProtected         = $(if ($null -ne $st.IsTamperProtected) { [bool]$st.IsTamperProtected } else { $null })
        signatureUpdatedUtc       = ConvertTo-IsoUtc $st.AntivirusSignatureLastUpdated
        exclusionsReadable        = $false
        exclusionPaths            = @()
        exclusionExtensions       = @()
        exclusionProcesses        = @()
        asrExclusions             = @()
        asrRuleExclusions         = @()
        asrRules                  = @()
        puaProtection             = $null
        networkProtection         = $null
        controlledFolderAccess    = $null
        mapsReporting             = $null
        disableBlockAtFirstSeen   = $null
        disableScriptScanning     = $null
        disableArchiveScanning    = $null
        disableScanningNetworkFiles = $null
        # Default action per threat level (0 default, 1 clean, 2 quarantine, 3 remove, 6 allow, 8 user
        # defined, 9 no action, 10 block) and how many per-threat overrides allow or ignore a threat
        # (the threat ids are not kept).
        threatDefaultActions      = $null
        threatIdAllowCount        = $null
        # Behavioral network blocks (0 not configured, 1 block, 2 audit); $null on older platforms.
        bruteForceProtection      = $null
        remoteEncryptionProtection = $null
    }
    try {
        $p = Get-MpPreference
        # A standard user sees "N/A: Must be an administrator to view exclusions".
        $paths = @($p.ExclusionPath | Where-Object { $_ })
        if (@($paths | Where-Object { $_ -match '^N/A' }).Count -eq 0) {
            $d.exclusionsReadable = $true
            $d.exclusionPaths = $paths
            $d.exclusionExtensions = @($p.ExclusionExtension | Where-Object { $_ })
            $d.exclusionProcesses = @($p.ExclusionProcess | Where-Object { $_ })
            # Exclusions from the attack surface reduction rules only: for all of them, and per rule
            # (newer platforms: one entry per rule, its paths separated by |).
            $d.asrExclusions = @($p.AttackSurfaceReductionOnlyExclusions | Where-Object { $_ -and "$_" -notmatch "^N/A" })
            if ($p.PSObject.Properties["AttackSurfaceReductionRules_RuleSpecificExclusions"]) {
                $rid = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions_Id); $rex = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions)
                $d.asrRuleExclusions = @(for ($i = 0; $i -lt $rex.Count; $i++) { if ($rex[$i]) { [ordered]@{ rule = $(if ($i -lt $rid.Count) { "$($rid[$i])".ToLower() } else { "" }); paths = @("$($rex[$i])" -split "\|" | Where-Object { $_ }) } } })
            }
        }
        $ids = @($p.AttackSurfaceReductionRules_Ids)
        $acts = @($p.AttackSurfaceReductionRules_Actions)
        for ($i = 0; $i -lt $ids.Count; $i++) {
            if ($ids[$i]) { $d.asrRules += [ordered]@{ id = "$($ids[$i])".ToLower(); action = $(if ($i -lt $acts.Count) { [int]$acts[$i] } else { $null }) } }
        }
        $d.puaProtection = $p.PUAProtection
        $d.networkProtection = $p.EnableNetworkProtection
        $d.controlledFolderAccess = $p.EnableControlledFolderAccess
        $d.mapsReporting = $p.MAPSReporting
        $d.disableBlockAtFirstSeen = $(if ($null -ne $p.DisableBlockAtFirstSeen) { [bool]$p.DisableBlockAtFirstSeen } else { $null })
        $d.disableScriptScanning = $(if ($null -ne $p.DisableScriptScanning) { [bool]$p.DisableScriptScanning } else { $null })
        $d.disableArchiveScanning = $(if ($null -ne $p.DisableArchiveScanning) { [bool]$p.DisableArchiveScanning } else { $null })
        $d.disableScanningNetworkFiles = $(if ($null -ne $p.DisableScanningNetworkFiles) { [bool]$p.DisableScanningNetworkFiles } else { $null })
        $d.threatDefaultActions = [ordered]@{ severe = $p.SevereThreatDefaultAction; high = $p.HighThreatDefaultAction; moderate = $p.ModerateThreatDefaultAction; low = $p.LowThreatDefaultAction }
        $d.threatIdAllowCount = @($p.ThreatIDDefaultAction_Actions | Where-Object { $null -ne $_ -and @(6, 9) -contains [int]$_ }).Count
        if ($p.PSObject.Properties['BruteForceProtectionConfiguredState']) { $d.bruteForceProtection = $p.BruteForceProtectionConfiguredState }
        if ($p.PSObject.Properties['RemoteEncryptionProtectionConfiguredState']) { $d.remoteEncryptionProtection = $p.RemoteEncryptionProtectionConfiguredState }
    }
    catch { Add-CollectionError -Section 'defender.preferences' -Message $_.Exception.Message }
    if (-not $d.exclusionsReadable) { Add-CollectionError -Section 'defender.exclusions' -Message 'exclusions not readable (administrator or SYSTEM needed)' }
    $d
}

# ------------------------------------------------------------------ bitlocker / boot
$bitlocker = Invoke-Section 'bitlocker' {
    # Without administrator rights both reads below fail after about 5 seconds each, so do not try.
    if (-not $isAdmin -and -not $isSystem) { throw 'BitLocker status needs administrator or SYSTEM (not attempted)' }
    $vols = @()
    $featureInstalled = $true
    try {
        foreach ($v in @(Get-BitLockerVolume)) {
            $vols += [ordered]@{
                mountPoint       = "$($v.MountPoint)"
                volumeType       = "$($v.VolumeType)"
                protectionStatus = "$($v.ProtectionStatus)"
                volumeStatus     = "$($v.VolumeStatus)"
                encryptionMethod = "$($v.EncryptionMethod)"
                keyProtectors    = @($v.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" })
            }
        }
    }
    catch {
        # No BitLocker module (servers without the feature): the CIM class only exists when the
        # feature is installed.
        $msg = $_.Exception.Message
        try {
            foreach ($v in @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume)) {
                $vols += [ordered]@{
                    mountPoint       = "$($v.DriveLetter)"
                    volumeType       = $(if ($v.VolumeType -eq 0) { 'OperatingSystem' } elseif ($v.VolumeType -eq 1) { 'Data' } else { 'Removable' })
                    protectionStatus = $(if ($v.ProtectionStatus -eq 1) { 'On' } elseif ($v.ProtectionStatus -eq 0) { 'Off' } else { 'Unknown' })
                    volumeStatus     = ''
                    encryptionMethod = ''
                    keyProtectors    = @()
                }
            }
        }
        catch {
            if ($_.Exception.Message -match '(?i)invalid namespace|0x8004100e|namespace') { $featureInstalled = $false }
            else { throw "BitLocker status not readable: $msg" }
        }
    }
    [ordered]@{ featureInstalled = $featureInstalled; volumes = $vols }
}

$boot = Invoke-Section 'boot' {
    $sb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    $fw = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
    # The Windows Recovery Environment, read from its own configuration file (no reagentc call):
    # WinreBCD is the boot entry of the recovery image, all zeros when WinRE is turned off, and
    # ImageLocation says where winre.wim lives. The image's date tells whether it was ever serviced:
    # the WinRE BitLocker bypasses are fixed in the image, not in the installed OS.
    $winre = $null
    try {
        $ra = "$env:SystemRoot\System32\Recovery\ReAgent.xml"
        if (Test-Path -LiteralPath $ra -PathType Leaf) {
            $x = [xml](Get-Content -LiteralPath $ra -Raw -ErrorAction Stop)
            $cfg = $x.WindowsRE
            $bcd = "$($cfg.WinreBCD.id)"
            $loc = "$($cfg.ImageLocation.path)"
            $img = $null; $imgDate = $null
            if ($loc) {
                $cand = Join-Path "$env:SystemDrive" $loc.TrimStart('\')
                foreach ($f in 'Winre.wim', 'winre.wim') {
                    $p = Join-Path $cand $f
                    if (Test-Path -LiteralPath $p -PathType Leaf) { $img = $p; $imgDate = ConvertTo-IsoUtc (Get-Item -LiteralPath $p).LastWriteTimeUtc; break }
                }
            }
            $winre = [ordered]@{
                configured       = $true
                enabled          = [bool]($bcd -and $bcd -notmatch '^\{?0{8}-0{4}-0{4}-0{4}-0{12}\}?$')
                installState     = $(if ($cfg.InstallState) { [int]"$($cfg.InstallState.state)" } else { $null })
                staged           = $(if ($cfg.WinREStaged) { [int]"$($cfg.WinREStaged.state)" -eq 1 } else { $null })
                imagePath        = $img
                imageModifiedUtc = $imgDate
                imageReadable    = [bool]$img
            }
        }
        else { $winre = [ordered]@{ configured = $false; enabled = $null; installState = $null; staged = $null; imagePath = $null; imageModifiedUtc = $null; imageReadable = $false } }
    }
    catch { Add-CollectionError -Section 'boot.winRe' -Message $_.Exception.Message }
    # The Secure Boot certificates of 2011 expire in 2026 (the Windows Production PCA in October). The
    # servicing key says whether the 2023 certificates reached the firmware and the boot manager.
    $sbSv = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
    [ordered]@{
        secureBootEnabled = $(if ($null -eq $sb) { $null } else { [int]$sb -eq 1 })
        firmware          = $(if ($fw -eq 2) { 'UEFI' } elseif ($fw -eq 1) { 'BIOS' } else { $null })
        winRe             = $winre
        secureBootServicing = [ordered]@{
            uefiCa2023Status  = Get-RegValue $sbSv 'UEFICA2023Status'
            uefiCa2023Capable = Get-RegValue $sbSv 'WindowsUEFICA2023Capable'
            uefiCa2023Error   = Get-RegValue $sbSv 'UEFICA2023Error'
            availableUpdates  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot' 'AvailableUpdates'
        }
    }
}

# ------------------------------------------------------------------ credential protection
$credProt = Invoke-Section 'credentialProtection' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $dg = $null
    try { $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard } catch { }
    [ordered]@{
        runAsPPL                  = Get-RegValue $lsa 'RunAsPPL'
        lsaCfgFlags               = Get-RegValue $lsa 'LsaCfgFlags'
        credentialGuardRunning    = $(if ($dg) { @($dg.SecurityServicesRunning) -contains 1 } else { $null })
        hvciRunning               = $(if ($dg) { @($dg.SecurityServicesRunning) -contains 2 } else { $null })
        vbsStatus                 = $(if ($dg) { [int]$dg.VirtualizationBasedSecurityStatus } else { $null })
        # Win32_DeviceGuard: 1 virtualization, 2 Secure Boot, 3 DMA protection, 4 secure memory overwrite, 5 NX, 6 SMM mitigations, 7 MBEC.
        securityPropertiesAvailable = $(if ($dg) { @($dg.AvailableSecurityProperties | ForEach-Object { [int]$_ }) } else { $null })
        restrictRemoteSam         = Get-RegValue $lsa 'RestrictRemoteSAM'
        wdigestUseLogonCredential = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        cachedLogonsCount         = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
        lmCompatibilityLevel      = Get-RegValue $lsa 'LmCompatibilityLevel'
        noLmHash                  = Get-RegValue $lsa 'NoLMHash'
        restrictAnonymous         = Get-RegValue $lsa 'RestrictAnonymous'
        restrictAnonymousSam      = Get-RegValue $lsa 'RestrictAnonymousSAM'
    }
}

# ------------------------------------------------------------------ network
$network = Invoke-Section 'network' {
    $n = [ordered]@{
        smb1ServerEnabled         = $null
        smbServerSigningRequired  = $null
        smbClientSigningRequired  = $null
        smbServerEncryptData      = $null
        llmnrPolicyEnableMulticast = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
        # mDNS: the policy (CIS Server 18.6.4.1), else the DNS client's own setting.
        mdnsPolicyEnable          = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMDNS'
        mdnsServiceEnable         = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS'
        netbios                   = @()
        firewallProfiles          = @()
        listening                 = @()
        portProxy                 = @()
    }
    try {
        $srv = Get-SmbServerConfiguration
        $n.smb1ServerEnabled = [bool]$srv.EnableSMB1Protocol
        $n.smbServerSigningRequired = [bool]$srv.RequireSecuritySignature
        $n.smbServerEncryptData = [bool]$srv.EncryptData
    }
    catch {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $s1 = Get-RegValue $p 'SMB1'
        $n.smb1ServerEnabled = $(if ($null -eq $s1) { $null } else { [int]$s1 -ne 0 })
        $rs = Get-RegValue $p 'RequireSecuritySignature'
        $n.smbServerSigningRequired = $(if ($null -eq $rs) { $null } else { [int]$rs -eq 1 })
        $ed = Get-RegValue $p 'EncryptData'
        $n.smbServerEncryptData = $(if ($null -eq $ed) { $null } else { [int]$ed -eq 1 })
    }
    try { $n.smbClientSigningRequired = [bool](Get-SmbClientConfiguration).RequireSecuritySignature }
    catch {
        $rs = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature'
        $n.smbClientSigningRequired = $(if ($null -eq $rs) { $null } else { [int]$rs -eq 1 })
    }
    foreach ($nic in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')) {
        $n.netbios += [ordered]@{ adapter = "$($nic.Description)"; tcpipNetbiosOptions = $nic.TcpipNetbiosOptions }
    }
    try {
        foreach ($fp in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
            $n.firewallProfiles += [ordered]@{
                name                 = "$($fp.Name)"
                enabled              = "$($fp.Enabled)" -eq 'True'
                defaultInboundAction = "$($fp.DefaultInboundAction)"
                logBlocked           = "$($fp.LogBlocked)"
            }
        }
    }
    catch { Add-CollectionError -Section 'network.firewall' -Message $_.Exception.Message }
    try {
        $procs = @{}
        foreach ($pr in @(Get-Process)) { $procs[[int]$pr.Id] = "$($pr.ProcessName)" }
        foreach ($c in @(Get-NetTCPConnection -State Listen)) {
            $n.listening += [ordered]@{ protocol = 'tcp'; address = "$($c.LocalAddress)"; port = [int]$c.LocalPort; process = $procs[[int]$c.OwningProcess] }
        }
        foreach ($u in @(Get-NetUDPEndpoint)) {
            $n.listening += [ordered]@{ protocol = 'udp'; address = "$($u.LocalAddress)"; port = [int]$u.LocalPort; process = $procs[[int]$u.OwningProcess] }
        }
    }
    catch { Add-CollectionError -Section 'network.listening' -Message $_.Exception.Message }
    # Port forwarding set with "netsh interface portproxy" (the service keeps it under
    # Services\PortProxy\<family>\<protocol>, value name "listen address/port", value
    # "connect address/port"). A host that forwards a port is a pivot into the network.
    try {
        foreach ($fam in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
            foreach ($proto in 'tcp', 'udp') {
                foreach ($v in @(Get-RegSubkeyValues "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$fam\$proto")) {
                    $n.portProxy += [ordered]@{ family = $fam; protocol = $proto; listen = "$($v.name)"; connect = "$($v.value)" }
                }
            }
        }
    }
    catch { Add-CollectionError -Section 'network.portProxy' -Message $_.Exception.Message }
    $n
}

# ------------------------------------------------------------------ remote access
$remote = Invoke-Section 'remoteAccess' {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $deny = Get-RegValue $tsPol 'fDenyTSConnections'
    if ($null -eq $deny) { $deny = Get-RegValue $ts 'fDenyTSConnections' }
    $nla = Get-RegValue $tsPol 'UserAuthentication'
    if ($null -eq $nla) { $nla = Get-RegValue "$ts\WinStations\RDP-Tcp" 'UserAuthentication' }
    [ordered]@{
        rdpEnabled     = $(if ($null -eq $deny) { $null } else { [int]$deny -eq 0 })
        rdpNlaRequired = $(if ($null -eq $nla) { $null } else { [int]$nla -eq 1 })
    }
}

# ------------------------------------------------------------------ local accounts
$accounts = Invoke-Section 'localAccounts' {
    $users = @()
    $extra = @{}
    try { foreach ($lu in @(Get-LocalUser)) { $extra["$($lu.SID)"] = $lu } } catch { }
    foreach ($u in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')) {
        $lu = $extra["$($u.SID)"]
        $users += [ordered]@{
            name                 = "$($u.Name)"
            sid                  = "$($u.SID)"
            enabled              = -not [bool]$u.Disabled
            passwordRequired     = [bool]$u.PasswordRequired
            passwordExpires      = [bool]$u.PasswordExpires
            lastLogonUtc         = $(if ($lu) { ConvertTo-IsoUtc $lu.LastLogon } else { $null })
            passwordLastSetUtc   = $(if ($lu) { ConvertTo-IsoUtc $lu.PasswordLastSet } else { $null })
        }
    }
    # Administrators by SID through ADSI, because Get-LocalGroupMember fails on orphaned SIDs and on
    # some Entra members.
    $admins = @()
    $adminsReadable = $true
    try {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $grpName = $sidObj.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        $grp = [ADSI]"WinNT://./$grpName,group"
        foreach ($m in @($grp.psbase.Invoke('Members'))) {
            $path = "$($m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null))"
            $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            $sid = $null
            try { $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value } catch { }
            $cls = "$($m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null))"
            $admins += [ordered]@{ path = ($path -replace '^WinNT://', ''); sid = $sid; class = $cls }
        }
    }
    catch {
        $adminsReadable = $false
        Add-CollectionError -Section 'localAccounts.administrators' -Message $_.Exception.Message
    }
    [ordered]@{ users = $users; administrators = $admins; administratorsReadable = $adminsReadable }
}

# ------------------------------------------------------------------ LAPS / UAC
$laps = Invoke-Section 'laps' {
    # Windows LAPS reads its policy roots in this order and uses the first one that holds at least one
    # value; a setting missing there takes its default (Microsoft Learn, "Configure policy settings
    # for Windows LAPS").
    $root = $null; $rootName = $null
    foreach ($r in @(@('csp', 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'), @('gpo', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'), @('local', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'))) {
        $props = $null
        try { $props = Get-ItemProperty -LiteralPath $r[1] -ErrorAction Stop } catch { }
        if ($props -and @($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Count -gt 0) { $rootName = $r[0]; $root = $r[1]; break }
    }
    # Plain variables: $(if ...) with no output would be an empty array on 5.1, not $null.
    $backup = $null; $expProt = $null
    if ($root) { $backup = Get-RegValue $root 'BackupDirectory'; $expProt = Get-RegValue $root 'PasswordExpirationProtectionEnabled' }
    $legacyEnabled = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
    [ordered]@{
        windowsLapsPolicyRoot      = $rootName
        windowsLapsBackupDirectory = $backup
        windowsLapsPasswordExpirationProtection = $expProt
        legacyLapsEnabled          = $(if ($null -eq $legacyEnabled) { $null } else { [int]$legacyEnabled -eq 1 })
        legacyLapsCseInstalled     = (Test-Path -LiteralPath 'C:\Program Files\LAPS\CSE\AdmPwd.dll')
    }
}

$uac = Invoke-Section 'uac' {
    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    # Windows Installer installs a package with SYSTEM rights only when AlwaysInstallElevated is 1 in the
    # machine policy AND in the user's own policy: the machine value alone does nothing. The per-user value
    # is read from the loaded profiles (HKU), so the analyzer can tell a real privilege escalation from a
    # half-set policy; alwaysInstallElevatedUserHives says how many profiles were there to look at.
    $instPol = 'Software\Policies\Microsoft\Windows\Installer'
    $perUser = @(); $hives = 0
    foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $sid = "$($hive.PSChildName)"
        $hives = $hives + 1
        $v = Get-RegValue "Registry::HKEY_USERS\$sid\$instPol" 'AlwaysInstallElevated'
        if ($null -ne $v) { $perUser += [ordered]@{ user = (Get-ProfileUser $sid); value = $v } }
    }
    [ordered]@{
        enableLua                    = Get-RegValue $p 'EnableLUA'
        consentPromptBehaviorAdmin   = Get-RegValue $p 'ConsentPromptBehaviorAdmin'
        localAccountTokenFilterPolicy = Get-RegValue $p 'LocalAccountTokenFilterPolicy'
        filterAdministratorToken     = Get-RegValue $p 'FilterAdministratorToken'
        alwaysInstallElevated        = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
        alwaysInstallElevatedUsers   = $perUser
        alwaysInstallElevatedUserHives = $hives
    }
}

# ------------------------------------------------------------------ logging
$psLogging = Invoke-Section 'powershell' {
    $base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    [ordered]@{
        scriptBlockLogging = Get-RegValue "$base\ScriptBlockLogging" 'EnableScriptBlockLogging'
        moduleLogging      = Get-RegValue "$base\ModuleLogging" 'EnableModuleLogging'
        # Module logging writes nothing until a module name is listed under ModuleNames (the other
        # half of the same policy setting): the names only, they are patterns, not data about the host.
        moduleLoggingNames = @(Get-RegSubkeyValues "$base\ModuleLogging\ModuleNames" | ForEach-Object { $_.name })
        transcription      = Get-RegValue "$base\Transcription" 'EnableTranscripting'
        # The other half of the transcription setting. Unexpanded on purpose: without it every
        # PowerShell process writes its transcript into the Documents folder of whoever ran it.
        transcriptionDir   = Get-RegValueRaw "$base\Transcription" 'OutputDirectory'
        # The v2 engine registers itself here while the optional feature is on, but Windows builds
        # that dropped the feature (Windows 11 24H2 and later) can leave the registration behind:
        # the engine is its assembly (System.Management.Automation 1.0.0.0 in the .NET 2.0 GAC).
        v2EngineVersion    = "$(Get-RegValue 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion')"
        v2EngineFile       = Test-Path -LiteralPath "$env:SystemRoot\assembly\GAC_MSIL\System.Management.Automation\1.0.0.0__31bf3856ad364e35\System.Management.Automation.dll"
        # powershell.exe -Version 2 runs on the .NET 2.0 CLR (v2.0.50727, installed with the NetFx3
        # optional feature): without mscorwks.dll the engine cannot start at all ("The version
        # v2.0.50727 of the .NET Framework is not installed"), so the downgrade is not available
        # however the feature is registered.
        v2ClrFile          = Test-Path -LiteralPath "$env:SystemRoot\Microsoft.NET\Framework\v2.0.50727\mscorwks.dll"
    }
}

$audit = Invoke-Section 'audit' {
    $a = [ordered]@{
        processCreationIncludeCmdLine = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
        securityLogMaxSizeBytes       = $null
        subcategories                 = @()
    }
    try { $a.securityLogMaxSizeBytes = [int64](Get-WinEvent -ListLog 'Security').MaximumSizeInBytes }
    catch {
        $ms = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security' 'MaxSize'
        if ($null -ne $ms) { $a.securityLogMaxSizeBytes = [int64]$ms }
    }
    # "auditpol /backup" writes the effective policy as a CSV with a numeric Setting Value (0 none,
    # 1 success, 2 failure, 3 both). That is the same in every language, unlike the text that "/get"
    # prints. We read the file and delete it right away. The backup changes no setting.
    # With ErrorActionPreference set to Stop, Windows PowerShell 5.1 turns the first stderr line of
    # a native command into an exception, so we read the exit code instead.
    $tmpCsv = Join-Path $OutDir ("auditpol_{0}.csv" -f [guid]::NewGuid().ToString('N'))
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    # auditpol can leave an empty file behind when it fails, so the finally block always removes it.
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $raw = & auditpol.exe /backup "/file:$tmpCsv" 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevPref
        if ($code -ne 0 -or -not (Test-Path -LiteralPath $tmpCsv)) {
            $text = @($raw | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" } } |
                ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' })
            throw "auditpol failed ($code, administrator or SYSTEM needed): $(($text | Select-Object -First 2) -join ' ')"
        }
        $rows = @(Import-Csv -LiteralPath $tmpCsv)
    }
    finally { Remove-Item -LiteralPath $tmpCsv -Force -ErrorAction SilentlyContinue }
    foreach ($r in $rows) {
        $props = @($r.PSObject.Properties)
        # The columns are Machine Name, Policy Target, Subcategory, Subcategory GUID, Inclusion
        # Setting, Exclusion Setting and Setting Value. We take them by position because the header
        # can be localized too. Rows without a GUID are global options (CrashOnAuditFail and
        # similar).
        $guid = "$($props[3].Value)".Trim().Trim('{', '}').ToLower()
        if ($guid -notmatch '^[0-9a-f]{8}-') { continue }
        $a.subcategories += [ordered]@{
            name      = "$($props[2].Value)"
            guid      = $guid
            inclusion = "$($props[4].Value)"
            value     = $(if ($props.Count -ge 7 -and "$($props[6].Value)" -match '^\d+$') { [int]$props[6].Value } else { $null })
        }
    }
    $a
}

# ------------------------------------------------------------------ services, tasks, autoruns
$services = Invoke-Section 'services' {
    $out = @()
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
        $exe = Get-ExecutablePath "$($s.PathName)"
        $underSystem32 = $exe -and $exe -match '(?i)\\Windows\\(System32|SysWOW64)\\'
        $writers = $(if ($exe -and -not $underSystem32) { @(Get-LowPrivWriters $exe) } else { @() })
        # Captured into a variable first, not inlined into the hashtable literal: a function call
        # inside $(...) that can return $null, one object or many doesn't reliably collapse to the
        # right array shape when assigned directly as a hashtable value.
        $perm = Get-ServicePermissions "$($s.Name)"
        $lps = if ($perm.readable) { @($perm.startableBy) } else { $null }
        $out += [ordered]@{
            name        = "$($s.Name)"
            displayName = "$($s.DisplayName)"
            startMode   = "$($s.StartMode)"
            state       = "$($s.State)"
            account     = "$($s.StartName)"
            pathName    = Protect-CommandLine "$($s.PathName)"
            executable  = $exe
            writableBy  = $writers
            ancestorControl = $(if ($exe -and -not $underSystem32) { @(Get-AncestorControl $exe) } else { @() })
            # $null here means "could not determine" (no Security registry value readable), not "nobody".
            startableBy = $(if ($null -eq $lps) { $null } else { @($lps) })
            permissionsRead = $perm.readable
            permissions = @($perm.permissions)
        }
    }
    $out
}

# Kernel drivers: the file of each driver service and its SHA-256, matched by the analyzer against the
# LOLDrivers catalog of known vulnerable and malicious drivers. Hashing only reads the file.
function Get-DriverFilePath {
    param([string]$PathName)
    $p = "$PathName".Trim().Trim('"')
    if (-not $p) { return $null }
    $p = $p -replace '^\\\?\?\\', ''
    if ($p -match '(?i)^\\SystemRoot\\(.*)$') { $p = Join-Path $env:windir $Matches[1] }
    elseif ($p -match '(?i)^(System32|SysWOW64)\\') { $p = Join-Path $env:windir $p }
    return [Environment]::ExpandEnvironmentVariables($p)
}
$drivers = Invoke-Section 'drivers' {
    $list = @()
    foreach ($d in @(Get-CimInstance -ClassName Win32_SystemDriver)) {
        Step-Spinner 'Collecting: drivers'
        $file = Get-DriverFilePath "$($d.PathName)"
        $hash = $null
        if ($file -and (Test-Path -LiteralPath $file -PathType Leaf)) {
            try { $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { }
        }
        $list += [ordered]@{ name = "$($d.Name)"; state = "$($d.State)"; startMode = "$($d.StartMode)"; path = $file; sha256 = $hash }
    }
    [ordered]@{
        list = $list
        # Microsoft vulnerable driver blocklist (Windows Security > Device security > Core isolation).
        blocklistEnable = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
    }
}

$tasks = Invoke-Section 'scheduledTasks' {
    $out = @()
    foreach ($t in @(Get-ScheduledTask)) {
        Step-Spinner 'Collecting scheduled tasks'
        $acts = @()
        foreach ($a in @($t.Actions)) {
            if (-not $a.Execute) { continue }
            $exe = Get-ExecutablePath "$($a.Execute)"
            $acts += [ordered]@{
                execute    = Protect-CommandLine "$($a.Execute)"
                arguments  = Protect-CommandLine "$($a.Arguments)"
                executable = $exe
                writableBy = $(if ($exe -and $exe -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\') { @(Get-LowPrivWriters $exe) } else { @() })
            }
        }
        $out += [ordered]@{
            path     = "$($t.TaskPath)"
            name     = "$($t.TaskName)"
            state    = "$($t.State)"
            userId   = "$($t.Principal.UserId)"
            groupId  = "$($t.Principal.GroupId)"
            # Password: the account's password is stored on the host (LSA secrets) to run the task.
            logonType = "$($t.Principal.LogonType)"
            runLevel = "$($t.Principal.RunLevel)"
            author   = "$($t.Author)"
            actions  = $acts
        }
    }
    $out
}

$autoruns = Invoke-Section 'autoruns' {
    $out = @()
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')) {
        foreach ($v in @(Get-RegSubkeyValues $k)) {
            $exe = Get-ExecutablePath $v.value
            $out += [ordered]@{ location = ($k -replace '^HKLM:\\', 'HKLM\'); name = $v.name; command = Protect-CommandLine $v.value; executable = $exe; writableBy = @(Get-LowPrivWriters $exe) }
        }
    }
    $startup = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
    if (Test-Path -LiteralPath $startup) {
        foreach ($f in @(Get-ChildItem -LiteralPath $startup -File -Force | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $out += [ordered]@{ location = 'Common Startup folder'; name = $f.Name; command = $f.FullName; executable = $f.FullName; writableBy = @(Get-LowPrivWriters $f.FullName) }
        }
    }
    $out
}

# ------------------------------------------------------------------ writable search path and program folders
# The folders of the machine PATH (every process searches them, services running as SYSTEM included,
# for a program or a DLL it finds nowhere else) and the install folders of the programs (Windows looks
# for a program's DLLs in its own folder first): who, outside the administrators, may create files
# there. A PATH folder that does not exist is judged on its nearest existing parent, where a user could
# create it. Only program folders someone may write are kept. Read only.
$writablePaths = Invoke-Section 'writablePaths' {
    $pathOut = @(); $progOut = @()
    if (-not $SkipAcl) {
        $raw = "$((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name 'Path' -ErrorAction Stop).Path)"
        $seen = @{}
        foreach ($entry in @($raw -split ';')) {
            $dir = [Environment]::ExpandEnvironmentVariables($entry.Trim().Trim('"')).TrimEnd('\')
            if ($dir -notmatch '^[a-zA-Z]:\\.' -or $seen.ContainsKey($dir.ToLower())) { continue }
            $seen[$dir.ToLower()] = $true
            Step-Spinner 'Collecting writablePaths'
            $exists = Test-Path -LiteralPath $dir -PathType Container
            $writers = @(); $parent = ''
            if ($exists) { $writers = @(Get-FolderCreators $dir 'file') }
            else {
                $p = Split-Path -Path $dir -Parent
                while ($p -and -not (Test-Path -LiteralPath $p -PathType Container)) {
                    $up = Split-Path -Path $p -Parent
                    if (-not $up -or $up -eq $p) { $p = ''; break }
                    $p = $up
                }
                if ($p) { $parent = $p; $writers = @(Get-FolderCreators $p 'folder') }
            }
            $pathOut += [ordered]@{ dir = $dir; exists = $exists; parent = $parent; writableBy = $writers }
        }
        $seenDir = @{}
        foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
            foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                try { $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
                $n = "$($p.DisplayName)".Trim()
                if (-not $n -or $p.SystemComponent -eq 1) { continue }
                # The install folder, else the folder of the program named as its icon.
                $loc = "$($p.InstallLocation)".Trim().Trim('"')
                if (-not $loc -and "$($p.DisplayIcon)") {
                    $icon = Get-ExecutablePath ("$($p.DisplayIcon)" -replace ',\s*-?\d+$', '')
                    if ($icon -match '^[a-zA-Z]:\\.+\\') { $loc = Split-Path -Path $icon -Parent }
                }
                $loc = "$loc".TrimEnd('\')
                if ($loc -notmatch '^[a-zA-Z]:\\.' -or $loc -match '(?i)^[a-z]:\\(windows|users)(\\|$)') { continue }
                if ($seenDir.ContainsKey($loc.ToLower())) { continue }
                $seenDir[$loc.ToLower()] = $true
                Step-Spinner 'Collecting writablePaths'
                if (-not (Test-Path -LiteralPath $loc -PathType Container)) { continue }
                $w = @(Get-FolderCreators $loc 'file')
                if ($w.Count -gt 0) { $progOut += [ordered]@{ name = $n; dir = $loc; writableBy = $w } }
                if ($progOut.Count -ge 500) { break }
            }
        }
    }
    [ordered]@{ systemPath = $pathOut; programDirs = $progOut }
}

# ------------------------------------------------------------------ credentials left on disk
# Files where Windows setup, Group Policy Preferences or a PowerShell session can leave a password. Only
# where they are and how many values or lines look like a secret is kept: never the secret, never the
# line. The user profiles come from ProfileList (the folders of the accounts that ever logged on).
function Get-ProfileFolders {
    $out = @()
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $p = [Environment]::ExpandEnvironmentVariables("$(Get-RegValue $k.PSPath 'ProfileImagePath')")
        if ($p -and (Test-Path -LiteralPath $p -PathType Container)) { $out += $p }
    }
    return $out
}
# Secrets typed at a PowerShell prompt, by kind (the history keeps them in clear).
$script:HistorySecretPatterns = [ordered]@{
    'plain-text SecureString'     = '(?i)ConvertTo-SecureString\b.*-AsPlainText'
    'password argument'           = '(?i)(?:^|\s)-(?:password|passwd|pwd|pass)\s*[:\s]\s*[''"]?(?![$''"(\s])\S'
    'net use with a password'     = '(?i)\bnet(?:\.exe)?\s+use\b.*\s/u(?:ser)?:\S+\s+\S'
    'cmdkey with a password'      = '(?i)\bcmdkey(?:\.exe)?\b.*\s/pass:\S'
    'password in a connection string' = '(?i)\b(?:password|pwd)\s*=\s*(?![$''"(\s;])[^\s;]'
    'API key or token'            = '(?i)\b(?:api[_-]?key|access[_-]?token|secret|bearer)\b\s*[=:]?\s*[''"]?[A-Za-z0-9_\-\.]{20,}'
}
$credExposure = Invoke-Section 'credentialExposure' {
    # Windows setup answer files. Setup replaces what it used with *SENSITIVE*DATA*DELETED*; anything else
    # in a Password value is a password (in clear or Base64, which is the same).
    $unattend = @()
    $win = $env:SystemRoot
    foreach ($p in @("$win\Panther\Unattend.xml", "$win\Panther\Unattended.xml", "$win\Panther\Unattend\Unattend.xml", "$win\Panther\Unattend\Unattended.xml",
            "$win\Panther\autounattend.xml", "$win\System32\Sysprep\unattend.xml", "$win\System32\Sysprep\sysprep.xml", "$win\System32\Sysprep\Panther\unattend.xml",
            "$win\System32\sysprep.inf", "$env:SystemDrive\unattend.xml", "$env:SystemDrive\autounattend.xml", "$env:SystemDrive\sysprep.inf", "$env:SystemDrive\sysprep\sysprep.xml", "$env:SystemDrive\sysprep\sysprep.inf")) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        $count = 0; $domainJoin = $false
        try {
            $text = [System.IO.File]::ReadAllText($p)
            $vals = @([regex]::Matches($text, '(?is)<(?:Password|AdministratorPassword)>\s*<Value>([^<]*)</Value>') | ForEach-Object { $_.Groups[1].Value })
            $vals += @([regex]::Matches($text, '(?is)<Password>([^<]+)</Password>') | ForEach-Object { $_.Groups[1].Value })
            $vals += @([regex]::Matches($text, '(?im)^\s*(?:AdminPassword|DomainAdminPassword)\s*=\s*(.+)$') | ForEach-Object { $_.Groups[1].Value.Trim().Trim('"') })
            $count = @($vals | Where-Object { "$_".Trim() -and "$_" -notmatch '\*SENSITIVE\*DATA\*DELETED\*' -and "$_" -ne '*' }).Count
            $domainJoin = ($text -match '(?is)<UnattendedJoin\b.*<Password>(?!\s*\*SENSITIVE)[^<\s]' -or $text -match '(?im)^\s*DomainAdminPassword\s*=\s*\S')
        }
        catch { $count = -1 }
        $unattend += [ordered]@{ path = $p; passwords = $count; domainJoin = $domainJoin }
    }
    # Group Policy Preferences with a cpassword (MS14-025: the AES key is public, so it is a password in
    # clear): the copies Group Policy keeps on the host, and SYSVOL on a domain controller.
    $gppDirs = @("$env:ProgramData\Microsoft\Group Policy\History")
    foreach ($pf in @(Get-ProfileFolders)) { $gppDirs += (Join-Path $pf 'AppData\Local\Microsoft\Group Policy\History') }
    if (Test-Path -LiteralPath "$win\SYSVOL\domain\Policies") { $gppDirs += "$win\SYSVOL\domain\Policies" }
    $gpp = @(); $seen = 0
    foreach ($d in $gppDirs) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.xml' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Groups|Services|ScheduledTasks|DataSources|Drives|Printers)\.xml$' })) {
            Step-Spinner 'Collecting credentialExposure (Group Policy Preferences)'
            if (++$seen -gt 2000) { break }
            try {
                $n = @([regex]::Matches([System.IO.File]::ReadAllText($f.FullName), '(?i)\bcpassword="([^"]+)"') | Where-Object { $_.Groups[1].Value.Trim() }).Count
                if ($n -gt 0) { $gpp += [ordered]@{ path = $f.FullName; kind = $f.BaseName; cpasswords = $n } }
            }
            catch { }
        }
    }
    # PowerShell history (PSReadLine) of every profile: how many lines look like they hold a secret, by kind.
    $history = @()
    foreach ($pf in @(Get-ProfileFolders)) {
        $hf = Join-Path $pf 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (-not (Test-Path -LiteralPath $hf -PathType Leaf)) { continue }
        Step-Spinner 'Collecting credentialExposure (PowerShell history)'
        $kinds = [ordered]@{}; $lines = 0
        try {
            $len = (Get-Item -LiteralPath $hf -Force).Length
            # The last 5 MB at most: older lines are the least likely to still be valid.
            $all = [System.IO.File]::ReadAllLines($hf)
            if ($len -gt 5MB) { $all = @($all | Select-Object -Last 50000) }
            foreach ($line in $all) {
                $hit = $false
                foreach ($k in $script:HistorySecretPatterns.Keys) { if ($line -match $script:HistorySecretPatterns[$k]) { $kinds[$k] = 1 + [int]$kinds[$k]; $hit = $true } }
                if ($hit) { $lines++ }
            }
        }
        catch { $lines = -1 }
        if ($lines -ne 0) { $history += [ordered]@{ profile = (Split-Path -Leaf $pf); lines = $lines; kinds = @($kinds.Keys | ForEach-Object { "$_ ($($kinds[$_]))" }) } }
    }
    # Secrets that developer and cloud tools keep in the profile in clear: the file, and only a kind
    # name for it ("AWS access keys"). Nothing of the content is kept, and a file that holds none of
    # the patterns is not named.
    $devSecrets = @()
    foreach ($pf in @(Get-ProfileFolders)) {
        Step-Spinner 'Collecting credentialExposure (developer secrets)'
        $kinds = New-Object System.Collections.Generic.List[string]
        $probe = {
            param([string]$Rel, [string]$Pattern, [string]$Kind)
            $f = Join-Path $pf $Rel
            if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { return }
            try {
                if ((Get-Item -LiteralPath $f -Force).Length -gt 2MB) { return }
                if ([System.IO.File]::ReadAllText($f) -match $Pattern) { $kinds.Add($Kind) }
            }
            catch { }
        }
        & $probe '.aws\credentials' '(?im)^\s*aws_secret_access_key\s*=\s*\S' 'AWS access keys'
        & $probe '.azure\accessTokens.json' '(?i)"accessToken"\s*:\s*"[^"]{20,}' 'Azure CLI tokens'
        & $probe '.azure\service_principal_entries.json' '(?i)"(client_?secret|password)"\s*:\s*"[^"]+' 'Azure service principal secret'
        & $probe '.config\gcloud\application_default_credentials.json' '(?i)"(refresh_token|private_key)"\s*:\s*"[^"]{8,}' 'Google Cloud credentials'
        & $probe '.kube\config' '(?im)^\s*(client-key-data|token|password)\s*:\s*\S' 'Kubernetes credentials'
        & $probe '.docker\config.json' '(?i)"auth"\s*:\s*"[^"]{8,}' 'Docker registry credentials'
        & $probe '.git-credentials' '://[^/\s:@]+:[^/\s@]+@' 'Git credentials in clear'
        & $probe '.npmrc' '(?im)_authToken\s*=\s*\S|:_password\s*=\s*\S' 'npm token'
        & $probe '.pypirc' '(?im)^\s*password\s*[:=]\s*\S' 'PyPI password'
        & $probe '.config\gh\hosts.yml' '(?im)oauth_token\s*:\s*\S' 'GitHub CLI token'
        & $probe '.terraform.d\credentials.tfrc.json' '(?i)"token"\s*:\s*"[^"]{8,}' 'Terraform token'
        # SSH keys in the old PEM format say in the file whether a passphrase protects them.
        foreach ($kf in @(Get-ChildItem -LiteralPath (Join-Path $pf '.ssh') -Filter 'id_*' -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -ne '.pub' -and $_.Length -lt 20KB })) {
            try {
                $txt = [System.IO.File]::ReadAllText($kf.FullName)
                if ($txt -match '-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----' -and $txt -notmatch 'ENCRYPTED') { $kinds.Add('SSH private key without a passphrase') }
            }
            catch { }
        }
        if ($kinds.Count -gt 0) { $devSecrets += [ordered]@{ profile = (Split-Path -Leaf $pf); kinds = @($kinds.ToArray() | Select-Object -Unique) } }
    }
    [ordered]@{ unattendFiles = $unattend; gppFiles = $gpp; psHistory = $history; devSecrets = $devSecrets }
}

# ------------------------------------------------------------------ persistence points
# Places where code is planted to start with Windows, with a process or with every logon, read only.
# Stock Windows entries are kept too (the analyzer knows them); a DLL is described by its Authenticode
# signer, so a vendor's entry can be told from an unsigned one.
function Get-SignerInfo {
    param([string]$Path)
    $r = [ordered]@{ path = $Path; exists = $false; signer = $null; status = $null }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $r }
    $r.exists = $true
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $r.status = "$($sig.Status)"
        if ($sig.SignerCertificate) { $r.signer = ([regex]::Match($sig.SignerCertificate.Subject, 'CN=("[^"]+"|[^,]+)').Groups[1].Value.Trim('"')) }
    }
    catch { }
    return $r
}
function Resolve-SystemDll {
    # A bare DLL name (LSA packages, print monitors, netsh helpers) is loaded from System32.
    param([string]$Name)
    $n = [Environment]::ExpandEnvironmentVariables("$Name".Trim().Trim('"'))
    if (-not $n) { return $null }
    if ($n -notmatch '[\\/]') { if ($n -notmatch '\.dll$') { $n += '.dll' }; return (Join-Path "$env:SystemRoot\System32" $n) }
    return $n
}
function Test-DllExport {
    # Does the PE at $Path export a function named $Name? Read-only: the file bytes are parsed,
    # the DLL is never loaded. $true / $false when the export table was read, $null when the file
    # is missing or the header cannot be parsed. Used to tell a network provider that registers
    # NPLogonNotify (it is handed the password at every interactive logon, the NPPSpy technique)
    # from one that only maps network drives and never sees a logon credential.
    param([string]$Path, [string]$Name)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $b = [System.IO.File]::ReadAllBytes($Path)
        if ($b.Length -lt 64 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $null }      # MZ
        $pe = [BitConverter]::ToInt32($b, 0x3C)
        if ($pe -lt 0 -or ($pe + 24) -ge $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe + 1] -ne 0x45) { return $null }  # PE\0\0
        $opt = $pe + 24
        $magic = [BitConverter]::ToUInt16($b, $opt)
        $ddOff = if ($magic -eq 0x20B) { $opt + 0x70 } else { $opt + 0x60 }               # data directory: PE32+ vs PE32
        if (($ddOff + 8) -ge $b.Length) { return $null }
        $expRva = [BitConverter]::ToUInt32($b, $ddOff)
        if ($expRva -eq 0) { return $false }                                              # no export directory at all
        $numSec = [BitConverter]::ToUInt16($b, $pe + 6)
        $secOff = $opt + [BitConverter]::ToUInt16($b, $pe + 20)
        $toOff = {
            param($rva)
            for ($i = 0; $i -lt $numSec; $i++) {
                $s = $secOff + $i * 40
                if (($s + 24) -ge $b.Length) { break }
                $va = [BitConverter]::ToUInt32($b, $s + 12); $vsz = [BitConverter]::ToUInt32($b, $s + 8)
                $raw = [BitConverter]::ToUInt32($b, $s + 20)
                if ($rva -ge $va -and $rva -lt ($va + $vsz)) { return ($raw + ($rva - $va)) }
            }
            return -1
        }
        $expOff = & $toOff $expRva
        if ($expOff -lt 0 -or ($expOff + 36) -ge $b.Length) { return $null }
        $nNames = [BitConverter]::ToUInt32($b, $expOff + 24)
        $namesOff = & $toOff ([BitConverter]::ToUInt32($b, $expOff + 32))
        if ($namesOff -lt 0) { return $null }
        for ($i = 0; $i -lt $nNames; $i++) {
            $p = $namesOff + $i * 4
            if (($p + 4) -ge $b.Length) { break }
            $nOff = & $toOff ([BitConverter]::ToUInt32($b, $p))
            if ($nOff -lt 0) { continue }
            $end = $nOff
            while ($end -lt $b.Length -and $b[$end] -ne 0) { $end++ }
            if ([System.Text.Encoding]::ASCII.GetString($b, $nOff, $end - $nOff) -ceq $Name) { return $true }
        }
        return $false
    }
    catch { return $null }
}
$persistence = Invoke-Section 'persistence' {
    $p = [ordered]@{ wmiConsumers = @(); ifeoDebuggers = @(); silentProcessExit = @(); appInit = @(); winlogon = $null; lsa = $null; printMonitors = @(); netshHelpers = @() }
    # WMI event subscriptions: the consumers that run something (a command line or a script) and whether a
    # binding ties them to an event filter.
    try {
        $bound = @{}
        foreach ($b in @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop)) {
            $cn = if ("$($b.Consumer)" -match 'Name\s*=\s*"([^"]+)"') { $Matches[1] } else { "$($b.Consumer)" }
            $fq = ''
            if ("$($b.Filter)" -match 'Name\s*=\s*"([^"]+)"') {
                $fn = $Matches[1]
                try { $fq = "$((Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -Filter "Name='$($fn -replace "'", "''")'" -ErrorAction Stop).Query)" } catch { }
            }
            $bound[$cn] = $fq
        }
        foreach ($cls in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
            foreach ($c in @(Get-CimInstance -Namespace 'root/subscription' -ClassName $cls -ErrorAction SilentlyContinue)) {
                $p.wmiConsumers += [ordered]@{
                    name    = "$($c.Name)"
                    type    = $cls
                    command = Protect-CommandLine "$(if ($cls -eq 'CommandLineEventConsumer') { if ($c.CommandLineTemplate) { $c.CommandLineTemplate } else { $c.ExecutablePath } } else { $c.ScriptFileName })"
                    engine  = "$($c.ScriptingEngine)"
                    scriptLength = $(if ($cls -eq 'ActiveScriptEventConsumer') { "$($c.ScriptText)".Length } else { 0 })
                    bound   = $bound.ContainsKey("$($c.Name)")
                    filter  = $(if ($bound.ContainsKey("$($c.Name)")) { $bound["$($c.Name)"] } else { '' })
                }
            }
        }
    }
    catch { Add-CollectionError -Section 'persistence.wmi' -Message $_.Exception.Message }
    # Image File Execution Options: a Debugger starts instead of the program (sethc.exe -> cmd.exe);
    # SilentProcessExit starts a monitor when a program exits.
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion')) {
        foreach ($k in @(Get-ChildItem -LiteralPath "$root\Image File Execution Options" -ErrorAction SilentlyContinue)) {
            $dbg = "$(Get-RegValue $k.PSPath 'Debugger')"
            if ($dbg.Trim()) { $p.ifeoDebuggers += [ordered]@{ image = $k.PSChildName; debugger = Protect-CommandLine $dbg; wow64 = ($root -like '*WOW6432Node*') } }
        }
        foreach ($k in @(Get-ChildItem -LiteralPath "$root\SilentProcessExit" -ErrorAction SilentlyContinue)) {
            $mon = "$(Get-RegValue $k.PSPath 'MonitorProcess')"
            if ($mon.Trim()) { $p.silentProcessExit += [ordered]@{ image = $k.PSChildName; monitor = Protect-CommandLine $mon; wow64 = ($root -like '*WOW6432Node*') } }
        }
        $dlls = "$(Get-RegValue "$root\Windows" 'AppInit_DLLs')"
        $p.appInit += [ordered]@{ wow64 = ($root -like '*WOW6432Node*'); dlls = $dlls.Trim(); load = Get-RegValue "$root\Windows" 'LoadAppInit_DLLs' }
    }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $p.winlogon = [ordered]@{ shell = "$(Get-RegValue $wl 'Shell')"; userinit = "$(Get-RegValue $wl 'Userinit')" }
    # LSA packages: DLLs loaded into LSASS. A security or authentication package takes part in
    # authentication and sees the credentials used for it; a notification package is a password filter,
    # and LSASS hands it every new password in clear ONLY if it exports InitializeChangeNotify (without
    # that entry point LSASS drops it again, so changeNotify records which it is).
    $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $lsa = [ordered]@{}
    foreach ($kv in @(@('security', 'Security Packages'), @('authentication', 'Authentication Packages'), @('notification', 'Notification Packages'))) {
        $names = @(@(Get-RegValue $lsaKey $kv[1]) + @(Get-RegValue "$lsaKey\OSConfig" $kv[1]) | ForEach-Object { "$_".Trim().Trim('"') } | Where-Object { $_ } | Select-Object -Unique)
        $lsa[$kv[0]] = @(foreach ($n in $names) {
            $resolved = Resolve-SystemDll $n
            $si = Get-SignerInfo $resolved
            $e = [ordered]@{ name = $n; exists = $si.exists; signer = $si.signer; status = $si.status }
            if ($kv[0] -eq 'notification') { $e['changeNotify'] = (Test-DllExport $resolved 'InitializeChangeNotify') }
            $e
        })
    }
    $p.lsa = $lsa
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue)) {
        $drv = "$(Get-RegValue $k.PSPath 'Driver')"
        $si = Get-SignerInfo (Resolve-SystemDll $drv)
        $p.printMonitors += [ordered]@{ name = $k.PSChildName; driver = $drv; exists = $si.exists; signer = $si.signer; status = $si.status }
    }
    foreach ($v in @(Get-RegSubkeyValues 'HKLM:\SOFTWARE\Microsoft\NetSh')) {
        $si = Get-SignerInfo (Resolve-SystemDll $v.value)
        $p.netshHelpers += [ordered]@{ name = $v.name; dll = $v.value; exists = $si.exists; signer = $si.signer; status = $si.status }
    }
    $p
}

# ------------------------------------------------------------------ more load points
# The lesser-known places Windows starts code from, and the tricks that hide a scheduled task, a service
# or an account from the usual tools. Registry values, file signers and counts only: a PowerShell
# profile, a logon script or an authorized_keys file is counted, never copied. Read only.
function Get-KeyValue {
    # A value of a key already opened (Get-ChildItem / Get-Item), or $null.
    param($Key, [string]$Name)
    try { return $Key.GetValue($Name) } catch { return $null }
}
function Get-IniScripts {
    # The scripts a local Group Policy scripts.ini or psscripts.ini lists ([Startup] 0CmdLine=...).
    param([string]$Path, [string]$Scope, [bool]$PowerShell)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $section = ''; $cmd = [ordered]@{}; $par = @{}
    foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        $l = "$line".Trim()
        if ($l -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
        if ($l -match '^(\d+)CmdLine=(.*)$') { $cmd["$section|$($Matches[1])"] = $Matches[2] }
        elseif ($l -match '^(\d+)Parameters=(.*)$') { $par["$section|$($Matches[1])"] = $Matches[2] }
    }
    foreach ($k in $cmd.Keys) {
        if (-not "$($cmd[$k])".Trim()) { continue }
        [ordered]@{ scope = $Scope; event = $k.Split('|')[0]; powershell = $PowerShell; command = Protect-CommandLine "$($cmd[$k])"; parameters = Protect-CommandLine "$($par[$k])"; user = '' }
    }
}
$loadPoints = Invoke-Section 'loadPoints' {
    $lp = [ordered]@{
        networkProviders = @(); credentialProviders = @(); appCertDlls = @(); sessionManagerExecute = @(); timeProviders = @(); printProcessors = @()
        dotnetProfiler = $null; aeDebug = @(); serviceHooks = @(); hiddenServices = @(); hiddenTasks = @(); logonScripts = @(); psProfiles = @()
        officeTestMachine = @(); officeProfiles = @(); userHivesRead = 0; ssh = $null; bitsJobs = @(); bitsJobCount = $null; accessibility = @(); missingTargets = @()
        runDialog = @(); officeTrustedLocations = @()
        activeSetup = @(); cmdAutoRun = @(); screensavers = @(); userProfilerEnv = @(); psModulePath = @()
    }
    $ccs = 'HKLM:\SYSTEM\CurrentControlSet'
    # Network providers: a DLL in the provider order gets the user name and the password in clear at
    # each interactive logon ONLY if it registers NPLogonNotify (the NPPSpy technique). One that only
    # maps network drives (webclient, p9np, a file-system tool) exports no NPLogonNotify and never sees
    # a logon credential; logonNotify records which it is so the analyzer does not accuse the latter.
    foreach ($n in @("$(Get-RegValue "$ccs\Control\NetworkProvider\Order" 'ProviderOrder')".Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $dll = "$(Get-RegValue "$ccs\Services\$n\NetworkProvider" 'ProviderPath')"
        $resolved = Resolve-SystemDll $dll
        $si = Get-SignerInfo $resolved
        $lp.networkProviders += [ordered]@{ name = $n; dll = $dll; exists = $si.exists; signer = $si.signer; status = $si.status; logonNotify = (Test-DllExport $resolved 'NPLogonNotify') }
    }
    # Credential providers and their filters: the DLLs of the logon screen, which see what is typed there.
    $auth = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
    foreach ($kind in @(@('provider', 'Credential Providers'), @('filter', 'Credential Provider Filters'))) {
        foreach ($k in @(Get-ChildItem -LiteralPath "$auth\$($kind[1])" -ErrorAction SilentlyContinue)) {
            $dll = "$(Get-RegValue "HKLM:\SOFTWARE\Classes\CLSID\$($k.PSChildName)\InprocServer32" '(default)')"
            $si = Get-SignerInfo (Resolve-SystemDll $dll)
            $lp.credentialProviders += [ordered]@{ kind = $kind[0]; clsid = $k.PSChildName; name = "$(Get-KeyValue $k '')"; dll = $dll; exists = $si.exists; signer = $si.signer; status = $si.status }
        }
    }
    # AppCertDlls: loaded into every process that calls CreateProcess.
    foreach ($v in @(Get-RegSubkeyValues "$ccs\Control\Session Manager\AppCertDlls")) {
        $si = Get-SignerInfo (Resolve-SystemDll $v.value)
        $lp.appCertDlls += [ordered]@{ name = $v.name; dll = $v.value; exists = $si.exists; signer = $si.signer; status = $si.status }
    }
    # Programs the session manager starts before Windows is up (BootExecute is "autocheck autochk *").
    foreach ($vn in 'BootExecute', 'SetupExecute', 'Execute', 'PlatformExecute') {
        foreach ($c in @(Get-RegValue "$ccs\Control\Session Manager" $vn)) {
            if ("$c".Trim()) { $lp.sessionManagerExecute += [ordered]@{ value = $vn; command = Protect-CommandLine "$c".Trim() } }
        }
    }
    # Time providers: DLLs the Windows Time service loads as LocalService or SYSTEM.
    foreach ($k in @(Get-ChildItem -LiteralPath "$ccs\Services\W32Time\TimeProviders" -ErrorAction SilentlyContinue)) {
        $dll = "$(Get-KeyValue $k 'DllName')"
        $si = Get-SignerInfo (Resolve-SystemDll $dll)
        $lp.timeProviders += [ordered]@{ name = $k.PSChildName; dll = $dll; enabled = Get-KeyValue $k 'Enabled'; exists = $si.exists; signer = $si.signer; status = $si.status }
    }
    # Print processors: DLLs the spooler loads as SYSTEM, from spool\prtprocs\<environment>.
    $ppDirs = @{ 'Windows x64' = 'x64'; 'Windows NT x86' = 'W32X86'; 'Windows ARM64' = 'ARM64'; 'Windows IA64' = 'IA64' }
    foreach ($pe in @(Get-ChildItem -LiteralPath "$ccs\Control\Print\Environments" -ErrorAction SilentlyContinue)) {
        foreach ($k in @(Get-ChildItem -LiteralPath (Join-Path $pe.PSPath 'Print Processors') -ErrorAction SilentlyContinue)) {
            $drv = "$(Get-KeyValue $k 'Driver')"
            $path = Resolve-SystemDll $drv
            if ($drv -and $drv -notmatch '[\\/]' -and $ppDirs.ContainsKey($pe.PSChildName)) {
                $spool = Join-Path "$env:SystemRoot\System32\spool\prtprocs\$($ppDirs[$pe.PSChildName])" $drv
                if (Test-Path -LiteralPath $spool -PathType Leaf) { $path = $spool }
            }
            $si = Get-SignerInfo $path
            $lp.printProcessors += [ordered]@{ environment = $pe.PSChildName; name = $k.PSChildName; driver = $drv; exists = $si.exists; signer = $si.signer; status = $si.status }
        }
    }
    # A .NET profiler set for the whole machine: its DLL is loaded into every .NET process.
    $prof = [ordered]@{}
    foreach ($vn in 'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_64', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH') {
        $v = Get-RegValue "$ccs\Control\Session Manager\Environment" $vn
        if ($null -ne $v -and "$v".Trim()) { $prof[$vn] = "$v".Trim() }
    }
    if ($prof.Count -gt 0) {
        $dll = if ($prof['COR_PROFILER_PATH_64']) { $prof['COR_PROFILER_PATH_64'] } elseif ($prof['COR_PROFILER_PATH']) { $prof['COR_PROFILER_PATH'] } elseif ($prof['CORECLR_PROFILER_PATH']) { $prof['CORECLR_PROFILER_PATH'] }
        elseif ($prof['COR_PROFILER']) { "$(Get-RegValue "HKLM:\SOFTWARE\Classes\CLSID\$($prof['COR_PROFILER'])\InprocServer32" '(default)')" } else { '' }
        $si = Get-SignerInfo (Resolve-SystemDll $dll)
        $lp.dotnetProfiler = [ordered]@{ values = $prof; dll = $dll; exists = $si.exists; signer = $si.signer; status = $si.status }
    }
    # The debugger Windows starts when a program crashes (Auto = 1: without asking).
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug')) {
        $dbg = "$(Get-RegValue $root 'Debugger')".Trim()
        if (-not $dbg) { continue }
        $exe = Get-ExecutablePath $dbg
        $si = Get-SignerInfo $exe
        $lp.aeDebug += [ordered]@{ wow64 = ($root -like '*WOW6432Node*'); debugger = Protect-CommandLine $dbg; auto = Get-RegValue $root 'Auto'; exists = $si.exists; signer = $si.signer; status = $si.status }
    }
    # Services, from the registry: a ServiceDll outside System32, a recovery action that runs a
    # program, and services hidden from the service manager's list (a deny entry on reading them, or a
    # key the service manager does not know).
    $scmNames = @{}; foreach ($s in @($services | Where-Object { $_ })) { $scmNames["$($s.name)".ToLower()] = $true }
    $hideBits = [int64](0x1 -bor 0x4 -bor 0x8 -bor 0x20000 -bor 0x10000000) -bor [int64]2147483648
    foreach ($k in @(Get-ChildItem -LiteralPath "$ccs\Services" -ErrorAction SilentlyContinue)) {
        $type = Get-KeyValue $k 'Type'
        # Win32 services only (own or shared process); per-user service templates and their instances are not listed by name.
        if ($null -eq $type -or ([int]$type -band 0x30) -eq 0 -or ([int]$type -band 0xC0) -ne 0) { continue }
        $image = "$(Get-KeyValue $k 'ImagePath')"
        if (-not $image -or "$(Get-KeyValue $k 'DeleteFlag')" -eq '1') { continue }
        $name = $k.PSChildName
        $sdll = "$(Get-RegValue (Join-Path $k.PSPath 'Parameters') 'ServiceDll')"
        if (-not $sdll) { $sdll = "$(Get-KeyValue $k 'ServiceDll')" }
        $sdllPath = if ($sdll) { [Environment]::ExpandEnvironmentVariables($sdll.Trim().Trim('"')) } else { '' }
        $outside = [bool]($sdllPath -and $sdllPath -notmatch '(?i)^[a-z]:\\windows\\(system32|syswow64)\\')
        $fcmd = "$(Get-KeyValue $k 'FailureCommand')".Trim()
        $runs = $false
        $fa = Get-KeyValue $k 'FailureActions'
        if ($fcmd -and $fa -is [byte[]] -and $fa.Length -ge 20) {
            # SERVICE_FAILURE_ACTIONS: the number of actions at offset 12, then 8 bytes per action (type 3 = run a command).
            $na = [BitConverter]::ToInt32($fa, 12)
            for ($i = 0; $i -lt $na -and (24 + 8 * $i) -le $fa.Length; $i++) { if ([BitConverter]::ToInt32($fa, 20 + 8 * $i) -eq 3) { $runs = $true } }
        }
        if ($outside -or $runs) {
            $si = if ($outside) { Get-SignerInfo $sdllPath } else { $null }
            $lp.serviceHooks += [ordered]@{ name = $name; start = Get-KeyValue $k 'Start'; serviceDll = $(if ($outside) { $sdllPath } else { '' }); exists = $(if ($si) { $si.exists } else { $null }); signer = $(if ($si) { $si.signer } else { $null }); status = $(if ($si) { $si.status } else { $null }); failureCommand = $(if ($runs) { Protect-CommandLine $fcmd } else { '' }) }
        }
        $denied = @()
        try {
            $sk = Get-Item -LiteralPath (Join-Path $k.PSPath 'Security') -ErrorAction Stop
            $bytes = $sk.GetValue('Security')
            if ($bytes) {
                $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$bytes), 0
                foreach ($ace in @($sd.DiscretionaryAcl)) { if ("$($ace.AceType)" -eq 'AccessDenied' -and ([int64]$ace.AccessMask -band $hideBits)) { $denied += $ace.SecurityIdentifier.Value } }
            }
        }
        catch { }
        $notListed = $scmNames.Count -gt 0 -and -not $scmNames.ContainsKey($name.ToLower())
        if ($denied.Count -gt 0 -or $notListed) { $lp.hiddenServices += [ordered]@{ name = $name; imagePath = Protect-CommandLine $image; deniedTo = @($denied | Select-Object -Unique); notListed = $notListed } }
    }
    # Scheduled tasks hidden from schtasks and the Task Scheduler (Tarrask): a task key without its
    # security descriptor (SD), or with Index 0.
    $tree = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    if (Test-Path -LiteralPath $tree) {
        $treeErr = $null
        foreach ($k in @(Get-ChildItem -LiteralPath $tree -Recurse -ErrorAction SilentlyContinue -ErrorVariable treeErr)) {
            $vn = @($k.GetValueNames())
            if ($vn -notcontains 'Id') { continue }
            $noSd = $vn -notcontains 'SD'
            $idx0 = $vn -contains 'Index' -and "$(Get-KeyValue $k 'Index')" -eq '0'
            if ($noSd -or $idx0) {
                # A task whose XML is gone is a leftover of a removed task (Windows upgrades leave many, with Index 0): it does not run.
                $tp = ($k.Name -replace '^.*\\TaskCache\\Tree', '')
                $lp.hiddenTasks += [ordered]@{ path = $tp; noSecurityDescriptor = $noSd; indexZero = $idx0; xmlExists = (Test-Path -LiteralPath (Join-Path "$env:SystemRoot\System32\Tasks" $tp.TrimStart('\')) -PathType Leaf) }
            }
        }
        if ($treeErr) { Add-CollectionError -Section 'loadPoints.tasks' -Message "TaskCache not fully readable: $($treeErr[0].Exception.Message)" }
    }
    else { Add-CollectionError -Section 'loadPoints.tasks' -Message 'TaskCache\Tree not readable' }
    # Local Group Policy scripts (startup, shutdown, logon, logoff), and logon scripts set per user.
    $gp = "$env:SystemRoot\System32\GroupPolicy"
    foreach ($sc in @(@('Machine', 'scripts.ini', $false), @('Machine', 'psscripts.ini', $true), @('User', 'scripts.ini', $false), @('User', 'psscripts.ini', $true))) {
        $lp.logonScripts += @(Get-IniScripts (Join-Path $gp "$($sc[0])\Scripts\$($sc[1])") $sc[0] $sc[2] | Where-Object { $_ })
    }
    # Command Processor AutoRun: every cmd.exe runs it first, machine-wide here and per user below.
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor')) {
        $v = "$(Get-RegValue $root 'AutoRun')".Trim()
        if ($v) { $lp.cmdAutoRun += [ordered]@{ scope = 'machine'; user = ''; command = Protect-CommandLine $v } }
    }
    # Active Setup: the StubPath of a component runs once for every user at logon. Those under the
    # Windows folder are Windows' own and are kept without a signature lookup.
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue)) {
        $stub = "$(Get-KeyValue $k 'StubPath')".Trim()
        if (-not $stub) { continue }
        $exe = Get-ExecutablePath $stub
        $inWin = [bool]($exe -and $exe -match '(?i)^[a-z]:\\windows\\')
        $si = if ($exe -and -not $inWin) { Get-SignerInfo $exe } else { $null }
        $lp.activeSetup += [ordered]@{ component = $k.PSChildName; stubPath = Protect-CommandLine $stub; executable = $exe; inWindows = $inWin
            exists = $(if ($si) { $si.exists } else { $null }); signer = $(if ($si) { $si.signer } else { $null }); status = $(if ($si) { $si.status } else { $null }) }
    }
    # The machine PSModulePath: a folder in it that users can write to decides which module a
    # PowerShell session of an administrator loads.
    $envKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    foreach ($d in @("$(Get-RegValue $envKey 'PSModulePath')".Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $dir = [Environment]::ExpandEnvironmentVariables($d).TrimEnd('\')
        $ex = Test-Path -LiteralPath $dir -PathType Container
        $lp.psModulePath += [ordered]@{ dir = $dir; exists = $ex; writableBy = $(if ($ex) { @(Get-LowPrivWriters (Join-Path $dir 'x')) } else { @() }) }
    }
    # Office hooks: the "Office test" DLL key, machine-wide and per user.
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Office test\Special\Perf', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office test\Special\Perf')) {
        $v = "$(Get-RegValue $root '(default)')".Trim()
        if ($v) { $lp.officeTestMachine += [ordered]@{ wow64 = ($root -like '*WOW6432Node*'); dll = $v } }
    }
    foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $hu = "Registry::HKEY_USERS\$($hive.PSChildName)"
        $user = Get-ProfileUser $hive.PSChildName
        $lp.userHivesRead = $lp.userHivesRead + 1
        $ar = "$(Get-RegValue "$hu\Software\Microsoft\Command Processor" 'AutoRun')".Trim()
        if ($ar) { $lp.cmdAutoRun += [ordered]@{ scope = 'user'; user = $user; command = Protect-CommandLine $ar } }
        $scr = "$(Get-RegValue "$hu\Control Panel\Desktop" 'SCRNSAVE.EXE')".Trim()
        if ($scr) {
            $scrExe = Get-ExecutablePath $scr
            $scrSi = Get-SignerInfo $scrExe
            $lp.screensavers += [ordered]@{ user = $user; path = $scrExe; active = ("$(Get-RegValue "$hu\Control Panel\Desktop" 'ScreenSaveActive')" -eq '1'); exists = $scrSi.exists; signer = $scrSi.signer; status = $scrSi.status }
        }
        # A .NET profiler set in the user's own environment loads into every .NET program that user starts.
        $envU = "$hu\Environment"
        $profOn = ("$(Get-RegValue $envU 'COR_ENABLE_PROFILING')" -eq '1' -or "$(Get-RegValue $envU 'CORECLR_ENABLE_PROFILING')" -eq '1')
        if ($profOn) {
            $pp = "$(Get-RegValue $envU 'COR_PROFILER_PATH')"; if (-not $pp) { $pp = "$(Get-RegValue $envU 'CORECLR_PROFILER_PATH')" }
            if (-not $pp) {
                $clsid = "$(Get-RegValue $envU 'COR_PROFILER')"; if (-not $clsid) { $clsid = "$(Get-RegValue $envU 'CORECLR_PROFILER')" }
                if ($clsid) { $pp = "$(Get-RegValue "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" '(default)')" }
            }
            $profSi = Get-SignerInfo (Resolve-SystemDll $pp)
            $lp.userProfilerEnv += [ordered]@{ user = $user; dll = $pp; exists = $profSi.exists; signer = $profSi.signer; status = $profSi.status }
        }
        $ls = "$(Get-RegValue "$hu\Environment" 'UserInitMprLogonScript')".Trim()
        if ($ls) { $lp.logonScripts += [ordered]@{ scope = 'User'; event = 'UserInitMprLogonScript'; powershell = $false; command = Protect-CommandLine $ls; parameters = ''; user = $user } }
        $o = [ordered]@{ user = $user; officeTest = "$(Get-RegValue "$hu\Software\Microsoft\Office test\Special\Perf" '(default)')".Trim(); homePages = @(); xll = @(); accessVbom = @() }
        foreach ($ver in '16.0', '15.0', '14.0') {
            $ob = "$hu\Software\Microsoft\Office\$ver"
            foreach ($app in 'Word', 'Excel', 'PowerPoint') {
                $pol = Get-RegValue "$hu\Software\Policies\Microsoft\Office\$ver\$app\Security" 'AccessVBOM'
                $loc = Get-RegValue "$ob\$app\Security" 'AccessVBOM'
                if ("$pol" -eq '1' -or ($null -eq $pol -and "$loc" -eq '1')) { $o.accessVbom += "$app $ver$(if ("$pol" -eq '1') { ' (policy)' })" }
            }
            if (-not (Test-Path -LiteralPath $ob)) { continue }
            foreach ($k in @(Get-ChildItem -LiteralPath "$ob\Outlook\WebView" -ErrorAction SilentlyContinue)) {
                $u = "$(Get-KeyValue $k 'URL')".Trim()
                if ($u) { $o.homePages += [ordered]@{ folder = $k.PSChildName; url = $u } }
            }
            $tu = "$(Get-RegValue "$ob\Outlook\Today" 'URL')".Trim()
            if ($tu) { $o.homePages += [ordered]@{ folder = 'Outlook Today'; url = $tu } }
            foreach ($v in @(Get-RegSubkeyValues "$ob\Excel\Options")) {
                if ($v.name -match '^OPEN\d*$' -and $v.value -match '(?i)\.xll') { $o.xll += (($v.value -replace '^\s*/R\s+', '').Trim().Trim('"')) }
            }
        }
        if ($o.officeTest -or $o.homePages.Count -or $o.xll.Count -or $o.accessVbom.Count) { $lp.officeProfiles += $o }
        # What was typed in the Run dialog (RunMRU, the last 26) and in the Explorer address bar
        # (TypedPaths, the last 25). Both are kept by Explorer per user; a paste-and-run lure
        # (ClickFix, FileFix) leaves its command line there. The trailing \1 of a RunMRU value is
        # Explorer's own separator.
        foreach ($pair in @(@('RunMRU', 'Run dialog'), @('TypedPaths', 'Explorer address bar'))) {
            foreach ($v in @(Get-RegSubkeyValues "$hu\Software\Microsoft\Windows\CurrentVersion\Explorer\$($pair[0])")) {
                $cmd = ("$($v.value)" -replace '\\1$', '').Trim()
                if (-not $cmd) { continue }
                $lp.runDialog += [ordered]@{ user = $user; source = $pair[1]; entry = "$($v.name)"; command = Protect-CommandLine $cmd }
            }
        }
        # Office trusted locations: a document under one of these paths opens with macros enabled and
        # no warning. Both the user's own list and the one Group Policy writes under the user.
        foreach ($ver in '16.0', '15.0', '14.0') {
            foreach ($app in 'Word', 'Excel', 'PowerPoint', 'Access', 'Visio', 'Publisher') {
                foreach ($r in @(@("$hu\Software\Microsoft\Office\$ver\$app\Security\Trusted Locations", $false), @("$hu\Software\Policies\Microsoft\Office\$ver\$app\Security\Trusted Locations", $true))) {
                    foreach ($k in @(Get-ChildItem -LiteralPath $r[0] -ErrorAction SilentlyContinue)) {
                        $path = "$(Get-KeyValue $k 'Path')".Trim()
                        if (-not $path) { continue }
                        $lp.officeTrustedLocations += [ordered]@{
                            user = $user; app = $app; version = $ver; location = $k.PSChildName
                            path = [Environment]::ExpandEnvironmentVariables($path)
                            allowSubfolders = ("$(Get-KeyValue $k 'AllowSubfolders')" -eq '1')
                            policy = [bool]$r[1]
                        }
                    }
                }
            }
        }
    }
    # PowerShell profiles for every user: they run in every PowerShell session, administrators' and SYSTEM's included.
    $psDirs = @("$env:SystemRoot\System32\WindowsPowerShell\v1.0", "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0") + @(Get-ChildItem -LiteralPath "$env:ProgramFiles\PowerShell" -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($d in $psDirs) {
        foreach ($f in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1', 'Microsoft.VSCode_profile.ps1') {
            $p = Join-Path $d $f
            if (Test-Path -LiteralPath $p -PathType Leaf) { $lp.psProfiles += [ordered]@{ path = $p; length = (Get-Item -LiteralPath $p).Length; writableBy = @(Get-LowPrivWriters $p) } }
        }
    }
    # OpenSSH server: the keys that log on as an administrator, and per profile (counted, not kept).
    if (Test-Path -LiteralPath "$ccs\Services\sshd") {
        $count = { param($f) @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | Where-Object { "$_" -match '^\s*[^#\s]' -and "$_" -match '(ssh-|ecdsa-|sk-)' }).Count }
        $ssh = [ordered]@{ installed = $true; adminKeys = $null; userKeys = @() }
        $af = "$env:ProgramData\ssh\administrators_authorized_keys"
        if (Test-Path -LiteralPath $af -PathType Leaf) { $ssh.adminKeys = [ordered]@{ path = $af; keys = (& $count $af); writableBy = @(Get-LowPrivWriters $af) } }
        foreach ($pf in @(Get-ProfileFolders)) {
            $uf = Join-Path $pf '.ssh\authorized_keys'
            if (Test-Path -LiteralPath $uf -PathType Leaf) { $ssh.userKeys += [ordered]@{ user = (Split-Path -Path $pf -Leaf); keys = (& $count $uf) } }
        }
        $lp.ssh = $ssh
    }
    else { $lp.ssh = [ordered]@{ installed = $false; adminKeys = $null; userKeys = @() } }
    # BITS jobs of every user that run a program when they finish (needs administrator rights).
    try {
        $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
        $lp.bitsJobCount = $jobs.Count
        foreach ($j in $jobs) {
            $cmd = (@($j.NotifyCmdLine) | Where-Object { "$_".Trim() }) -join ' '
            if ($cmd) { $lp.bitsJobs += [ordered]@{ name = "$($j.DisplayName)"; owner = "$($j.OwnerAccount)"; state = "$($j.JobState)"; notifyCmdLine = Protect-CommandLine $cmd; createdUtc = ConvertTo-IsoUtc $j.CreationTime } }
        }
    }
    catch { Add-CollectionError -Section 'loadPoints.bits' -Message $_.Exception.Message }
    # The accessibility programs the logon screen starts: what each file really is (a copy of cmd.exe
    # keeps Microsoft's signature, so the version resource tells).
    foreach ($n in 'sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe') {
        $p = Join-Path "$env:SystemRoot\System32" $n
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        $vi = $null
        try { $vi = (Get-Item -LiteralPath $p).VersionInfo } catch { }
        $si = Get-SignerInfo $p
        $lp.accessibility += [ordered]@{ name = $n; originalName = "$(if ($vi) { $vi.OriginalFilename })"; internalName = "$(if ($vi) { $vi.InternalName })"; signer = $si.signer; status = $si.status }
    }
    # Programs a service, a task or a Run key starts that no longer exist, where a user may create them.
    if (-not $SkipAcl) {
        $targets = @()
        foreach ($s in @($services | Where-Object { $_ })) { $targets += , @('service', "$($s.name)", "$($s.executable)") }
        foreach ($t in @($tasks | Where-Object { $_ })) { foreach ($a in @($t.actions | Where-Object { $_ })) { $targets += , @('task', "$($t.path)$($t.name)", "$($a.executable)") } }
        foreach ($r in @($autoruns | Where-Object { $_ })) { $targets += , @('autorun', "$($r.location) $($r.name)", "$($r.executable)") }
        foreach ($tg in $targets) {
            $exe = $tg[2]
            if ($exe -notmatch '^[A-Za-z]:\\.+' -or (Test-Path -LiteralPath $exe)) { continue }
            $dir = Split-Path -Path $exe -Parent; $level = 0
            while ($dir -and -not (Test-Path -LiteralPath $dir)) { $dir = Split-Path -Path $dir -Parent; $level++ }
            if (-not $dir) { continue }
            $creators = @(Get-FolderCreators $dir $(if ($level -eq 0) { 'file' } else { 'folder' }) | Where-Object { $_ })
            if ($creators.Count -gt 0) { $lp.missingTargets += [ordered]@{ source = $tg[0]; name = $tg[1]; executable = $exe; existingFolder = $dir; missingLevels = $level; creators = $creators } }
        }
    }
    $lp
}

# ------------------------------------------------------------------ defense evasion
# What blinds the host's own logging and protections or steers its traffic, as an intruder leaves it:
# event logging switched off underneath, kernel code integrity relaxed at boot, update and security
# addresses rewritten in the hosts file, a machine-wide proxy, publishers trusted to install without
# asking. Read only; the hosts file is read, not changed.
$tamper = Invoke-Section 'tamper' {
    $ccs = 'HKLM:\SYSTEM\CurrentControlSet'
    $al = @()
    foreach ($n in 'EventLog-Security', 'EventLog-System', 'EventLog-Application', 'DefenderApiLogger', 'DefenderAuditLogger') {
        $k = "$ccs\Control\WMI\Autologger\$n"
        if (Test-Path -LiteralPath $k) { $al += [ordered]@{ name = $n; start = Get-RegValue $k 'Start' } }
    }
    $hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
    $entries = @(); $total = 0
    $hostsRead = Test-Path -LiteralPath $hostsFile -PathType Leaf
    if ($hostsRead) {
        foreach ($line in @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue)) {
            $l = ("$line" -replace '#.*$', '').Trim()
            $parts = @($l -split '\s+' | Where-Object { $_ })
            if ($parts.Count -lt 2) { continue }
            foreach ($hn in $parts[1..($parts.Count - 1)]) {
                $total++
                if ($entries.Count -lt 500) { $entries += [ordered]@{ address = $parts[0]; name = $hn.ToLower() } }
            }
        }
    }
    # WinHTTP proxy (netsh winhttp show proxy): flags 1 direct, 3 a proxy; the proxy and the bypass list.
    $proxy = $null
    $wb = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' 'WinHttpSettings'
    if ($wb -is [byte[]] -and $wb.Length -ge 16) {
        try {
            $plen = [BitConverter]::ToInt32($wb, 12)
            $px = if ($plen -gt 0 -and 16 + $plen -le $wb.Length) { [Text.Encoding]::ASCII.GetString($wb, 16, $plen) } else { '' }
            $off = 16 + [Math]::Max(0, $plen)
            $blen = if ($off + 4 -le $wb.Length) { [BitConverter]::ToInt32($wb, $off) } else { 0 }
            $by = if ($blen -gt 0 -and $off + 4 + $blen -le $wb.Length) { [Text.Encoding]::ASCII.GetString($wb, $off + 4, $blen) } else { '' }
            $proxy = [ordered]@{ flags = [BitConverter]::ToInt32($wb, 8); proxy = $px; bypass = $by }
        }
        catch { }
    }
    # Publishers trusted to install software and drivers without asking (Trusted Publishers store).
    $pubs = @()
    foreach ($st in @(@('machine', 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher\Certificates'), @('gpo', 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\TrustedPublisher\Certificates'), @('enterprise', 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\TrustedPublisher\Certificates'))) {
        foreach ($k in @(Get-ChildItem -LiteralPath $st[1] -ErrorAction SilentlyContinue)) {
            $tp = $k.PSChildName.ToUpper()
            if ($tp -notmatch '^[0-9A-F]{40}$') { continue }
            $c = $null
            try { $c = Get-Item -LiteralPath "Cert:\LocalMachine\TrustedPublisher\$tp" -ErrorAction Stop } catch { }
            $pubs += [ordered]@{ thumbprint = $tp; store = $st[0]; subject = $(if ($c) { "$($c.Subject)" } else { '' }); notAfterUtc = $(if ($c) { ConvertTo-IsoUtc $c.NotAfter } else { $null }) }
        }
    }
    [ordered]@{
        # A MiniNt key makes the event log service believe it runs in Windows PE, and it stops writing.
        miniNt                   = Test-Path -LiteralPath "$ccs\Control\MiniNt"
        eventLogStart            = Get-RegValue "$ccs\Services\EventLog" 'Start'
        autologgers              = $al
        securityAuditingProvider = Get-RegValue "$ccs\Control\WMI\Autologger\EventLog-Security\{54849625-5478-4994-a5ba-3e3b0328c30d}" 'Enabled'
        systemStartOptions       = "$(Get-RegValue "$ccs\Control" 'SystemStartOptions')".Trim()
        hosts                    = [ordered]@{ read = $hostsRead; total = $total; entries = $entries }
        winHttpProxy             = $proxy
        trustedPublishers        = $pubs
    }
}

# ------------------------------------------------------------------ privileged local groups
# The built-in groups that are administrators in all but name (Backup Operators read every file and
# the SAM, Hyper-V Administrators own the virtual machines...), by SID through ADSI as for the
# Administrators group. And RID hijacking: a local account whose SAM record (the F value, not the
# password hashes, which are in V and are never read) carries another account's RID, usually 500.
# The SAM is readable by SYSTEM only.
function Get-GroupMembersBySid {
    param([string]$Sid)
    $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    $grp = [ADSI]"WinNT://./$name,group"
    foreach ($m in @($grp.psbase.Invoke('Members'))) {
        $path = "$($m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null))"
        $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
        $msid = $null
        try { $msid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value } catch { }
        $cls = "$($m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null))"
        [ordered]@{ path = ($path -replace '^WinNT://', ''); sid = $msid; class = $cls }
    }
}
$localGroups = Invoke-Section 'localGroups' {
    $groups = @()
    foreach ($g in @(@('S-1-5-32-551', 'Backup Operators'), @('S-1-5-32-550', 'Print Operators'), @('S-1-5-32-549', 'Server Operators'), @('S-1-5-32-548', 'Account Operators'), @('S-1-5-32-578', 'Hyper-V Administrators'), @('S-1-5-32-580', 'Remote Management Users'), @('S-1-5-32-555', 'Remote Desktop Users'), @('S-1-5-32-562', 'Distributed COM Users'))) {
        try { $groups += [ordered]@{ sid = $g[0]; name = $g[1]; members = @(Get-GroupMembersBySid $g[0] | Where-Object { $_ }) } }
        catch {
            # A group this edition of Windows does not have (Hyper-V Administrators on Home) is not an error.
            $inner = $_.Exception; while ($inner.InnerException) { $inner = $inner.InnerException }
            if ($inner -isnot [System.Security.Principal.IdentityNotMappedException]) { Add-CollectionError -Section 'localGroups.members' -Message "$($g[1]): $($inner.Message)" }
        }
    }
    $rids = @(); $samRead = $false
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SAM\SAM\Domains\Account\Users' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^[0-9A-Fa-f]{8}$' })) {
            $f = $k.GetValue('F')
            if ($f -is [byte[]] -and $f.Length -ge 0x34) { $rids += [ordered]@{ keyRid = [Convert]::ToInt32($k.PSChildName, 16); fRid = [BitConverter]::ToInt32($f, 0x30) } }
        }
        $samRead = $true
    }
    catch {
        $why = if ($isSystem) { "SAM not readable ($($_.Exception.Message))" } else { 'the SAM is readable by SYSTEM only (administrators are denied too, as expected)' }
        Add-CollectionError -Section 'localGroups.sam' -Message "${why}: RID hijacking not checked; collect as SYSTEM (RMM, EDR, scheduled task) to include it"
    }
    [ordered]@{ groups = $groups; samRead = $samRead; rids = $rids }
}

# ------------------------------------------------------------------ shared folders
# The disk shares (not the administrative ones), who may write through the share (its permissions, in
# the registry; none set means Everyone may read) and who may create files in the folder (NTFS).
$shares = Invoke-Section 'shares' {
    foreach ($sh in @(Get-CimInstance -ClassName Win32_Share -Filter 'Type=0')) {
        $name = "$($sh.Name)"; $path = "$($sh.Path)"
        $access = @(); $default = $true
        try {
            $bytes = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares\Security' -Name $name -ErrorAction Stop).$name
            if ($bytes) {
                $default = $false
                $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$bytes), 0
                foreach ($ace in @($sd.DiscretionaryAcl)) { if ("$($ace.AceType)" -eq 'AccessAllowed') { $access += [ordered]@{ sid = $ace.SecurityIdentifier.Value; mask = [int64]$ace.AccessMask } } }
            }
        }
        catch { }
        $ntfs = @()
        if ($path -and -not $SkipAcl -and (Test-Path -LiteralPath $path -PathType Container)) { $ntfs = @(Get-FolderCreators $path 'file' | Where-Object { $_ }) }
        [ordered]@{ name = $name; path = $path; defaultPermissions = $default; access = $access; ntfsWriters = $ntfs }
    }
}

# ------------------------------------------------------------------ DNS resolvers
# The DNS servers each network adapter uses, and whether Windows talks to them over HTTPS (DoH): the
# policy, automatic upgrade for the servers Windows knows, and the servers set per adapter. The DoH
# template itself (it can carry a personal profile id) is not kept, only that one is set. Read only.
$dns = Invoke-Section 'dns' {
    $dc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache'
    $known = @(Get-ChildItem -LiteralPath "$dc\Parameters\DohWellKnownServers" -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName.ToLower() })
    $adapters = @()
    foreach ($nic in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')) {
        $guid = "$($nic.SettingID)"
        $servers = @(@($nic.DNSServerSearchOrder) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
        $v6 = "$(Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" 'NameServer')"
        $servers += @($v6 -split '[,\s]+' | Where-Object { $_ })
        $doh = @()
        foreach ($fam in 'Doh', 'Doh6') {
            foreach ($k in @(Get-ChildItem -LiteralPath "$dc\InterfaceSpecificParameters\$guid\DohInterfaceSettings\$fam" -ErrorAction SilentlyContinue)) {
                $doh += [ordered]@{ server = $k.PSChildName.ToLower(); flags = Get-KeyValue $k 'DohFlags'; template = [bool]"$(Get-KeyValue $k 'DohTemplate')".Trim() }
            }
        }
        if ($servers.Count -gt 0) { $adapters += [ordered]@{ name = "$($nic.Description)"; dhcp = [bool]$nic.DHCPEnabled; servers = @($servers | Select-Object -Unique); doh = $doh } }
    }
    [ordered]@{
        dohPolicy  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'DoHPolicy'
        autoDoh    = Get-RegValue "$dc\Parameters" 'EnableAutoDoh'
        wellKnown  = $known
        adapters   = $adapters
    }
}

# ------------------------------------------------------------------ attack surface
# Smaller doors: printers behind a running spooler, Linux and virtual machines the host EDR does not
# see into, Office add-ins, saved credentials (files counted, never opened), the System Restore policy,
# the TPM behind Windows Hello, inbound firewall rules for programs in user folders and, only with
# -NamedPipes, the named pipes that everyone may write to. Read only.
$surface = Invoke-Section 'surface' {
    # Local printers, the virtual ones Windows installs left out (only counts are kept).
    $virtualDrivers = 'Microsoft Print To PDF|Microsoft XPS Document Writer|Send to Microsoft OneNote|Microsoft Shared Fax Driver|Microsoft enhanced Point and Print'
    $real = 0; $sharedPrinters = 0
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue)) {
        $drv = "$(Get-KeyValue $k 'Printer Driver')"; $port = "$(Get-KeyValue $k 'Port')"
        if ($drv -match "(?i)^($virtualDrivers)" -or $port -match '(?i)^(PORTPROMPT:|nul:|XPSPort:|SHRFAX:)') { continue }
        $real++
        if (([int]"0$(Get-KeyValue $k 'Attributes')") -band 0x8) { $sharedPrinters++ }
    }
    # Optional features (InstallState 1 enabled, 2 disabled; a feature this Windows lacks is absent).
    $feat = [ordered]@{}
    try {
        foreach ($of in @(Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V-All' OR Name='Containers-DisposableClientVM' OR Name='Microsoft-Windows-Subsystem-Linux' OR Name='VirtualMachinePlatform'")) { $feat["$($of.Name)"] = [int]$of.InstallState }
    }
    catch { Add-CollectionError -Section 'surface.features' -Message $_.Exception.Message }
    # WSL distributions registered per user (loaded hives only), Office add-ins per user and machine.
    $wsl = @(); $addins = @(); $hives = 0
    $apps = @('Word', 'Excel', 'PowerPoint', 'Outlook', 'Access', 'MS Project', 'Visio', 'OneNote')
    $roots = @(@('machine', 'HKLM:\SOFTWARE\Microsoft\Office', 'HKLM:\SOFTWARE\Classes', ''), @('machine', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office', 'HKLM:\SOFTWARE\Classes\WOW6432Node', ''))
    foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $hives++
        $hu = "Registry::HKEY_USERS\$($hive.PSChildName)"
        $user = Get-ProfileUser $hive.PSChildName
        foreach ($d in @(Get-ChildItem -LiteralPath "$hu\Software\Microsoft\Windows\CurrentVersion\Lxss" -ErrorAction SilentlyContinue)) {
            $dn = "$(Get-KeyValue $d 'DistributionName')"
            if ($dn) { $wsl += [ordered]@{ user = $user; name = $dn; version = Get-KeyValue $d 'Version' } }
        }
        $roots += , @($user, "$hu\Software\Microsoft\Office", "Registry::HKEY_USERS\$($hive.PSChildName)_Classes", "$hu\Software\Classes")
    }
    foreach ($r in $roots) {
        foreach ($app in $apps) {
            foreach ($k in @(Get-ChildItem -LiteralPath "$($r[1])\$app\Addins" -ErrorAction SilentlyContinue)) {
                $lb = Get-KeyValue $k 'LoadBehavior'
                # LoadBehavior 0 (or none) is an add-in turned off.
                if (-not ([int]"0$lb")) { continue }
                $manifest = "$(Get-KeyValue $k 'Manifest')".Trim()
                $a = [ordered]@{ app = $app; progId = $k.PSChildName; scope = $r[0]; loadBehavior = [int]$lb; kind = $(if ($manifest) { 'vsto' } else { 'com' }); manifest = ($manifest -replace '\|vstolocal$', ''); dll = $null }
                if (-not $manifest) {
                    # ProgID -> CLSID -> InprocServer32; a .NET add-in names mscoree.dll and its own CodeBase.
                    $clsid = ''
                    foreach ($cr in @($r[2], $r[3], 'HKLM:\SOFTWARE\Classes') | Where-Object { $_ }) { if (-not $clsid) { $clsid = "$(Get-RegValue "$cr\$($k.PSChildName)\CLSID" '(default)')".Trim() } }
                    if ($clsid) {
                        foreach ($cr in @($r[2], $r[3], 'HKLM:\SOFTWARE\Classes', 'HKLM:\SOFTWARE\Classes\WOW6432Node') | Where-Object { $_ }) {
                            $ip = "$cr\CLSID\$clsid\InprocServer32"
                            $dll = "$(Get-RegValue $ip '(default)')".Trim().Trim('"')
                            if (-not $dll) { continue }
                            if ($dll -match '(?i)mscoree\.dll$') { $cb = "$(Get-RegValue $ip 'CodeBase')".Trim(); if ($cb) { $dll = $cb -replace '^(?i)file:///', '' -replace '/', '\' } }
                            $a.dll = Get-SignerInfo ([Environment]::ExpandEnvironmentVariables($dll))
                            break
                        }
                    }
                }
                $addins += $a
            }
        }
    }
    # Windows credentials saved in Credential Manager: the files per profile, counted, never opened.
    $credFiles = @()
    foreach ($pf in @(Get-ProfileFolders)) {
        $n = 0
        foreach ($sub in 'AppData\Local\Microsoft\Credentials', 'AppData\Roaming\Microsoft\Credentials') { $n += @(Get-ChildItem -LiteralPath (Join-Path $pf $sub) -Force -File -ErrorAction SilentlyContinue).Count }
        if ($n -gt 0) { $credFiles += [ordered]@{ user = (Split-Path -Path $pf -Leaf); count = $n } }
    }
    # TPM (Windows Hello keeps its keys there when it has one) and who has a Hello PIN.
    $tpm = $null
    try {
        $t = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop
        $tpm = [ordered]@{ present = [bool]$t; enabled = $(if ($t) { [bool]$t.IsEnabled_InitialValue } else { $false }); activated = $(if ($t) { [bool]$t.IsActivated_InitialValue } else { $false }) }
    }
    catch {
        if ($_.Exception.Message -match '(?i)invalid namespace|0x8004100e') { $tpm = [ordered]@{ present = $false; enabled = $false; activated = $false } }
        else { Add-CollectionError -Section 'surface.tpm' -Message "TPM not readable: $($_.Exception.Message)" }
    }
    $pinUsers = @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\NgcPin\Credentials' -ErrorAction SilentlyContinue).Count
    # Inbound allow rules for a program in a folder its user can write (local and Group Policy store).
    $userPath = '(?i)(\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\\Users\\Public\\|\\Windows\\Temp\\|%(USERPROFILE|LOCALAPPDATA|APPDATA|TEMP|TMP)%)'
    $fwUser = @()
    foreach ($store in @(@('local', 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'), @('gpo', 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'))) {
        foreach ($rv in @(Get-RegSubkeyValues $store[1])) {
            $v = "$($rv.value)"
            if ($v -notmatch '\|Action=Allow\|' -or $v -notmatch '\|Active=TRUE\|' -or $v -notmatch '\|Dir=In\|' -or $v -notmatch '\|App=([^|]+)') { continue }
            $app = $Matches[1]
            if ($app -notmatch $userPath -or $fwUser.Count -ge 200) { continue }
            $prof = @([regex]::Matches($v, '\|Profile=([^|]+)') | ForEach-Object { $_.Groups[1].Value })
            $fwUser += [ordered]@{ program = $app; store = $store[0]; profiles = $prof; anyRemote = ($v -notmatch '\|RA[46]='); protocol = $(if ($v -match '\|Protocol=(\d+)') { [int]$Matches[1] } else { $null }) }
        }
    }
    # Named pipes that Everyone, anonymous, authenticated or local users may write to. Opening a pipe
    # takes one of its instances for a moment, so this runs only when asked (-NamedPipes): each is
    # opened for reading, its permissions read, and closed at once; busy ones are skipped.
    $pipes = $null
    if ($NamedPipes) {
        $pipes = [ordered]@{ total = 0; read = 0; writable = @() }
        # The server process of each writable pipe: GetNamedPipeServerProcessId (kernel32) on the client
        # handle only says which process the pipe belongs to - it reads nothing through the pipe and
        # changes nothing. This is the one reviewed P/Invoke of the collector (Test-HostBadgerSafety.ps1).
        $pipeIdReady = $false
        try {
            if (-not ('HostBadger.Pipe' -as [type])) {
                Add-Type -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetNamedPipeServerProcessId(System.IntPtr Pipe, out uint ServerProcessId);
'@ -Name 'Pipe' -Namespace 'HostBadger' -ErrorAction Stop
            }
            $pipeIdReady = $true
        }
        catch { Add-CollectionError -Section 'surface.namedPipes' -Message "pipe server process lookup unavailable: $($_.Exception.Message)" }
        # One query, then a name/path lookup by PID (writable pipes often share a server process).
        $procById = @{}
        foreach ($pr in @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) { $procById[[int]$pr.ProcessId] = $pr }
        $bs = [string][char]92
        $names = @([System.IO.Directory]::GetFiles("$bs$bs.${bs}pipe$bs") | ForEach-Object { $_.Substring(9) })
        $pipes.total = $names.Count
        foreach ($pn in $names) {
            $ps = $null
            try {
                $ps = New-Object System.IO.Pipes.NamedPipeClientStream -ArgumentList '.', $pn, ([System.IO.Pipes.PipeDirection]::In), ([System.IO.Pipes.PipeOptions]::None), ([System.Security.Principal.TokenImpersonationLevel]::Identification)
                $ps.Connect(50)
                $sec = if ($ps.PSObject.Methods['GetAccessControl']) { $ps.GetAccessControl() } else { [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($ps) }
                $pipes.read++
                $who = @(foreach ($ace in $sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                        if ("$($ace.AccessControlType)" -eq 'Allow' -and ([int]$ace.PipeAccessRights -band 0x2) -and @('S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545') -contains $ace.IdentityReference.Value) { $ace.IdentityReference.Value }
                    })
                if ($who.Count -and $pipes.writable.Count -lt 300) {
                    $entry = [ordered]@{ name = $pn; sids = @($who | Select-Object -Unique) }
                    if ($pipeIdReady) {
                        $spid = [uint32]0
                        if ([HostBadger.Pipe]::GetNamedPipeServerProcessId($ps.SafePipeHandle.DangerousGetHandle(), [ref]$spid) -and $spid -gt 0) {
                            $entry.serverPid = [int]$spid
                            $pr = $procById[[int]$spid]
                            if ($pr) { $entry.serverProcess = "$($pr.Name)"; $entry.serverPath = "$($pr.ExecutablePath)" }
                        }
                    }
                    $pipes.writable += $entry
                }
            }
            catch { }
            finally { if ($ps) { $ps.Dispose() } }
        }
    }
    [ordered]@{
        printers          = [ordered]@{ local = $real; shared = $sharedPrinters }
        features          = $feat
        wslDistributions  = $wsl
        userHivesRead     = $hives
        officeAddins      = $addins
        credentialFiles   = $credFiles
        systemRestore     = [ordered]@{ disableSR = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' 'DisableSR'; disableConfig = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' 'DisableConfig' }
        tpm               = $tpm
        helloPinUsers     = $pinUsers
        helloForBusiness  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork' 'Enabled'
        firewallUserApps  = $fwUser
        namedPipes        = $pipes
    }
}

# ------------------------------------------------------------------ trusted root certificates
# The root certificates of the machine store that someone added (the Root store, Group Policy and
# Enterprise), not the ones Windows downloads from Microsoft's trusted root program (AuthRoot). Each is
# looked up in Microsoft's list of trusted roots that Windows keeps (AuthRoot\AutoUpdate\EncodedCtl),
# so a public CA added by an installer is told from a private one. Read only.
$certificates = Invoke-Section 'certificates' {
    $ctlHex = $null
    try {
        $ctl = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate' -Name 'EncodedCtl' -ErrorAction Stop).EncodedCtl
        if ($ctl) { $ctlHex = [BitConverter]::ToString([byte[]]$ctl).Replace('-', '') }
    }
    catch { }
    $authRoot = @{}
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates' -ErrorAction SilentlyContinue)) { $authRoot[$k.PSChildName.ToUpper()] = $true }
    $roots = @()
    foreach ($st in @(@('machine', 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates'), @('gpo', 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates'), @('enterprise', 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates'))) {
        foreach ($k in @(Get-ChildItem -LiteralPath $st[1] -ErrorAction SilentlyContinue)) {
            $tp = $k.PSChildName.ToUpper()
            if ($tp -notmatch '^[0-9A-F]{40}$' -or $authRoot.ContainsKey($tp)) { continue }
            $c = $null
            try { $c = Get-Item -LiteralPath "Cert:\LocalMachine\Root\$tp" -ErrorAction Stop } catch { }
            # A hex match at an odd offset would straddle two bytes: only byte-aligned hits count.
            $inMs = $null
            if ($ctlHex) { $inMs = $false; $i = $ctlHex.IndexOf($tp); while ($i -ge 0) { if ($i % 2 -eq 0) { $inMs = $true; break }; $i = $ctlHex.IndexOf($tp, $i + 1) } }
            $roots += [ordered]@{
                thumbprint = $tp; store = $st[0]
                subject    = $(if ($c) { "$($c.Subject)" } else { '' })
                notAfterUtc = $(if ($c) { ConvertTo-IsoUtc $c.NotAfter } else { $null })
                selfSigned = $(if ($c) { "$($c.Subject)" -eq "$($c.Issuer)" } else { $null })
                hasPrivateKey = $(if ($c) { [bool]$c.HasPrivateKey } else { $null })
                inMicrosoftProgram = $inMs
            }
        }
    }
    [ordered]@{ microsoftListAvailable = [bool]$ctlHex; roots = $roots }
}

# ------------------------------------------------------------------ saved Wi-Fi networks
# The machine's wireless profiles (WLAN AutoConfig keeps them as XML, readable by administrators and
# SYSTEM): network name, authentication, encryption and whether Windows joins it on its own. The key is
# never read.
$wifi = Invoke-Section 'wifi' {
    $root = "$env:ProgramData\Microsoft\Wlansvc\Profiles\Interfaces"
    $out = @()
    if (Test-Path -LiteralPath $root) {
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.xml' -ErrorAction Stop)) {
            try {
                $x = [xml][System.IO.File]::ReadAllText($f.FullName)
                $wp = $x.WLANProfile
                $sec = $wp.MSM.security.authEncryption
                $out += [ordered]@{
                    name = "$($wp.name)"; authentication = "$($sec.authentication)"; encryption = "$($sec.encryption)"
                    connectionMode = "$($wp.connectionMode)"; nonBroadcast = ("$($wp.SSIDConfig.nonBroadcast)" -eq 'true')
                }
            }
            catch { }
        }
    }
    $out
}

# ------------------------------------------------------------------ local security policy
# "secedit /export" only writes the policy to a temporary file, and its log to another one; we
# delete both right away. It never changes the policy: we don't use /configure or /import, and the
# safety review refuses them.
$secPolicy = Invoke-Section 'securityPolicy' {
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $id = [guid]::NewGuid().ToString('N')
    $tmpInf = Join-Path $OutDir "secpol_$id.inf"
    $tmpLog = Join-Path $OutDir "secpol_$id.log"
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $raw = & secedit.exe /export /cfg $tmpInf /areas SECURITYPOLICY USER_RIGHTS /log $tmpLog 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevPref
        if ($code -ne 0 -or -not (Test-Path -LiteralPath $tmpInf)) {
            $text = @($raw | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" } } |
                ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' })
            throw "secedit failed ($code, administrator or SYSTEM needed): $(($text | Select-Object -First 2) -join ' ')"
        }
        $lines = [System.IO.File]::ReadAllLines($tmpInf, [System.Text.Encoding]::Unicode)
    }
    finally {
        Remove-Item -LiteralPath $tmpInf -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $tmpLog -Force -ErrorAction SilentlyContinue
    }
    ConvertFrom-SecEditInf $lines
}

# ------------------------------------------------------------------ baseline settings
# Registry values that the CIS-based checks compare (read only). A value that isn't there stays
# $null, and the checks only judge a value that is set, unless the Windows default is itself the
# problem.
$hardening = Invoke-Section 'hardening' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $lanSrv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $nl = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $wrmC = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'
    $wrmS = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
    $tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $expPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $sysPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $insecureGuest = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth'
    if ($null -eq $insecureGuest) { $insecureGuest = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' }
    # Log sizes: the policy (KB) wins over the log's own setting.
    $logs = @()
    foreach ($ln in @('Application', 'System')) {
        $bytes = $null
        $pol = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$ln" 'MaxSize'
        if ($null -ne $pol) { $bytes = [int64]$pol * 1KB }
        else {
            try { $bytes = [int64](Get-WinEvent -ListLog $ln).MaximumSizeInBytes }
            catch {
                $ms = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$ln" 'MaxSize'
                if ($null -ne $ms) { $bytes = [int64]$ms }
            }
        }
        $logs += [ordered]@{ name = $ln; maxSizeBytes = $bytes }
    }
    # SCHANNEL: only values somebody set. Enabled is stored as a DWORD (0xFFFFFFFF reads as -1).
    $sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $schProtocols = @()
    foreach ($pn in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')) {
        foreach ($side in @('Server', 'Client')) {
            $schProtocols += [ordered]@{ name = $pn; side = $side; enabled = Get-RegValue "$sch\Protocols\$pn\$side" 'Enabled'; disabledByDefault = Get-RegValue "$sch\Protocols\$pn\$side" 'DisabledByDefault' }
        }
    }
    $schCiphers = @()
    foreach ($cn in @('NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168')) {
        $schCiphers += [ordered]@{ name = $cn; enabled = Get-RegValue "$sch\Ciphers\$cn" 'Enabled' }
    }
    # The TLS cipher suite order set by policy (SSL Configuration Settings), $null when not set.
    $suitePolicy = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' 'Functions'
    # System-wide exploit protection (Get-ProcessMitigation -System): 0 not set (the Windows default,
    # on), 1 on, 2 off.
    $exploit = $null
    try {
        $pm = Get-ProcessMitigation -System
        $exploit = [ordered]@{
            dep              = [int]$pm.Dep.Enable
            bottomUpAslr     = [int]$pm.Aslr.BottomUp
            highEntropyAslr  = [int]$pm.Aslr.HighEntropy
            forceRelocate    = [int]$pm.Aslr.ForceRelocateImages
            cfg              = [int]$pm.Cfg.Enable
            terminateOnHeapError = [int]$pm.Heap.TerminateOnError
        }
    }
    catch { Add-CollectionError -Section 'hardening.exploitProtection' -Message $_.Exception.Message }
    $dgPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
    $wtds = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WTDS\Components'
    $power = 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\abfc2519-3608-4c2a-94ea-171b0ed546ab'
    # BitLocker policy (CIS 18.10.9.x): every value the benchmark names, $null when not set.
    # RDVDenyWriteAccess is the one Group Policy writes under SYSTEM, not under SOFTWARE.
    $fve = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
    $blPolicy = [ordered]@{}
    foreach ($vn in @('FDVDiscoveryVolumeType', 'FDVRecovery', 'FDVManageDRA', 'FDVRecoveryPassword', 'FDVRecoveryKey', 'FDVHideRecoveryPage',
            'FDVActiveDirectoryBackup', 'FDVActiveDirectoryInfoToStore', 'FDVRequireActiveDirectoryBackup', 'FDVHardwareEncryption', 'FDVPassphrase',
            'FDVAllowUserCert', 'FDVEnforceUserCert', 'UseEnhancedPin', 'OSAllowSecureBootForIntegrity', 'OSRecovery', 'OSManageDRA', 'OSRecoveryPassword',
            'OSRecoveryKey', 'OSHideRecoveryPage', 'OSActiveDirectoryBackup', 'OSActiveDirectoryInfoToStore', 'OSRequireActiveDirectoryBackup',
            'OSHardwareEncryption', 'OSPassphrase', 'UseAdvancedStartup', 'EnableBDEWithNoTPM', 'UseTPM', 'UseTPMPIN', 'UseTPMKey', 'UseTPMKeyPIN',
            'RDVDiscoveryVolumeType', 'RDVRecovery', 'RDVManageDRA', 'RDVRecoveryPassword', 'RDVRecoveryKey', 'RDVHideRecoveryPage', 'RDVActiveDirectoryBackup',
            'RDVActiveDirectoryInfoToStore', 'RDVRequireActiveDirectoryBackup', 'RDVHardwareEncryption', 'RDVPassphrase', 'RDVAllowUserCert',
            'RDVEnforceUserCert', 'RDVDenyCrossOrg', 'DisableExternalDMAUnderLock')) { $blPolicy[$vn] = Get-RegValue $fve $vn }
    $blPolicy['RDVDenyWriteAccess'] = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FVE' 'RDVDenyWriteAccess'
    $ntdsP = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $pnpP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
    # Script file types: what a double click runs (machine-wide association: the ProgId of the
    # extension and its open command). A per-user choice is not seen from SYSTEM.
    $assoc = @()
    foreach ($ext in @('.js', '.jse', '.vbs', '.vbe', '.wsf', '.wsh', '.hta', '.scr', '.bat', '.cmd', '.ps1', '.reg')) {
        $progId = "$(Get-RegValue "HKLM:\SOFTWARE\Classes\$ext" '(default)')"
        $cmd = if ($progId) { "$(Get-RegValue "HKLM:\SOFTWARE\Classes\$progId\shell\open\command" '(default)')" } else { '' }
        $assoc += [ordered]@{ ext = $ext; progId = $progId; openCommand = $cmd }
    }
    # Outbound firewall rules that block a LOLBin: enabled block rules for outbound traffic whose program
    # is one of these tools, in the local store and the Group Policy store. Only the tool and the store
    # are kept (rule names can carry internal names). Rules from Intune (MDM store) are not read.
    $lolbins = @('certutil.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'regsvr32.exe', 'wmic.exe', 'bitsadmin.exe')
    $lolBlock = @()
    foreach ($store in @(@('local', 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'), @('gpo', 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'))) {
        foreach ($r in @(Get-RegSubkeyValues $store[1])) {
            $v = "$($r.value)"
            if ($v -notmatch '\|Action=Block\|' -or $v -notmatch '\|Active=TRUE\|' -or $v -notmatch '\|Dir=Out\|') { continue }
            $app = if ($v -match '\|App=([^|]+)') { [System.IO.Path]::GetFileName($Matches[1]).ToLower() } else { '' }
            if ($lolbins -contains $app) { $lolBlock += [ordered]@{ program = $app; store = $store[0] } }
        }
    }
    $rsd = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices'
    # Application control. App Control for Business (WDAC): the user-mode and kernel-mode code
    # integrity enforcement reported by Win32_DeviceGuard (0 off, 1 audit, 2 enforced), and Smart App
    # Control (VerifiedAndReputablePolicyState: 0 off, 1 on, 2 evaluation). AppLocker: per rule
    # collection, EnforcementMode (0 audit only, 1 enforced, absent = not configured, which enforces
    # the rules if there are any) and the number of rules. AppLocker enforces nothing while the
    # Application Identity service (AppIDSvc) is stopped: the checks read it from the service list.
    $dgAc = $null
    try { $dgAc = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard } catch { }
    $srp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
    $appLocker = [ordered]@{}
    foreach ($coll in @('Exe', 'Dll', 'Script', 'Msi', 'Appx')) {
        $rules = @(Get-ChildItem -LiteralPath "$srp\$coll" -ErrorAction SilentlyContinue).Count
        $appLocker[$coll.ToLower()] = [ordered]@{ mode = Get-RegValue "$srp\$coll" 'EnforcementMode'; rules = $rules }
    }
    # Optional Windows features the Essential Eight wants off (InstallState 1 enabled, 2 disabled,
    # 3 absent; a feature this Windows does not have is not listed).
    $features = [ordered]@{ netFx3 = $null; internetExplorer = $null }
    try {
        foreach ($of in @(Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='NetFx3' OR Name='Internet-Explorer-Optional-amd64'")) {
            if ("$($of.Name)" -eq 'NetFx3') { $features.netFx3 = [int]$of.InstallState } else { $features.internetExplorer = [int]$of.InstallState }
        }
    }
    catch { $features = $null }
    # Office macro and OLE settings set by policy, per loaded user profile (HKU, what a SYSTEM run sees).
    # Only the values and how many profiles were read are kept, not the user SIDs.
    $offPol = 'Software\Policies\Microsoft\Office\16.0'
    $offNames = [ordered]@{
        blockInternetWord = @('word\security', 'blockcontentexecutionfrominternet'); blockInternetExcel = @('excel\security', 'blockcontentexecutionfrominternet'); blockInternetPowerPoint = @('powerpoint\security', 'blockcontentexecutionfrominternet')
        vbaWarningsWord = @('word\security', 'vbawarnings'); vbaWarningsExcel = @('excel\security', 'vbawarnings'); vbaWarningsPowerPoint = @('powerpoint\security', 'vbawarnings')
        packagerPromptWord = @('word\security', 'packagerprompt'); packagerPromptExcel = @('excel\security', 'packagerprompt'); packagerPromptPowerPoint = @('powerpoint\security', 'packagerprompt')
        macroRuntimeScanScope = @('common\security', 'macroruntimescanscope')
    }
    $offProfiles = @()
    foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $vals = [ordered]@{}
        foreach ($k in $offNames.Keys) { $vals[$k] = Get-RegValue ("Registry::HKEY_USERS\$($hive.PSChildName)\$offPol\" + $offNames[$k][0]) $offNames[$k][1] }
        $offProfiles += $vals
    }
    # Credential delegation (CredSSP) by policy: each list of servers that get the user's credentials
    # (default = the logged-on user's, without asking; "*" = any server), and the Encryption Oracle
    # Remediation of CVE-2018-0886 (CIS 18.9.4.1: 0, force updated clients).
    $cdp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
    $credssp = [ordered]@{ encryptionOracle = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters' 'AllowEncryptionOracle' }
    foreach ($pn in 'AllowDefaultCredentials', 'AllowDefCredentialsWhenNTLMOnly', 'AllowSavedCredentials', 'AllowSavedCredentialsWhenNTLMOnly', 'AllowFreshCredentials', 'AllowFreshCredentialsWhenNTLMOnly') {
        $credssp[$pn] = [ordered]@{ on = Get-RegValue $cdp $pn; servers = @(Get-RegSubkeyValues "$cdp\$pn" | ForEach-Object { "$($_.value)".Trim() } | Where-Object { $_ }) }
    }
    $recallState = $null
    try { foreach ($of in @(Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='Recall'")) { $recallState = [int]$of.InstallState } } catch { }
    $tsPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    # Chromium browser policies that decide whether the cookie and password store can be read by
    # another program running as the same user: app-bound encryption ties the key to the browser,
    # remote debugging hands the open session to anything that can reach the port.
    $browserSec = @()
    foreach ($b in @(@('Chrome', 'HKLM:\SOFTWARE\Policies\Google\Chrome'), @('Edge', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'), @('Brave', 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave'))) {
        $abe = Get-RegValue $b[1] 'ApplicationBoundEncryptionEnabled'
        $rdb = Get-RegValue $b[1] 'RemoteDebuggingAllowed'
        if ($null -eq $abe -and $null -eq $rdb) { continue }
        $browserSec += [ordered]@{ browser = $b[0]; appBoundEncryption = $abe; remoteDebuggingAllowed = $rdb }
    }
    # Where this host takes its updates from. An http:// WSUS server is an unauthenticated channel:
    # whoever answers for that name decides what the update agent installs.
    $wuPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $wuServer = "$(Get-RegValue $wuPolicy 'WUServer')".Trim()
    $wsus = [ordered]@{
        useWuServer       = Get-RegValue "$wuPolicy\AU" 'UseWUServer'
        server            = $wuServer
        serverScheme      = $(if ($wuServer -match '^(?i)(https?)://') { $Matches[1].ToLower() } else { '' })
        statusServer      = "$(Get-RegValue $wuPolicy 'WUStatusServer')".Trim()
        proxyBehavior     = Get-RegValue $wuPolicy 'SetProxyBehaviorForUpdateDetection'
        trustedPublisher  = Get-RegValue "$wuPolicy\AU" 'AcceptTrustedPublisherCerts'
    }
    # Application Control (WDAC) policies in force. The .cip files are binary; what is kept is the
    # file names the policy mentions (its rules name executables), so the analyzer can see whether a
    # policy was written to keep a security agent from running.
    $ciPolicies = @()
    try {
        $cid = "$env:SystemRoot\System32\CodeIntegrity"
        foreach ($f in @(Get-ChildItem -LiteralPath "$cid\CiPolicies\Active" -Filter '*.cip' -File -ErrorAction SilentlyContinue) + @(Get-Item -LiteralPath "$cid\SiPolicy.p7b" -ErrorAction SilentlyContinue)) {
            $names = @()
            try {
                # A policy is tens of kilobytes; anything far larger is not read at all (the entry
                # still says it is there, with its size and date).
                if ($f.Length -gt 20MB) { throw "policy file too large to read ($([int]($f.Length / 1MB)) MB)" }
                $bytes = [IO.File]::ReadAllBytes($f.FullName)
                $text = [Text.Encoding]::Unicode.GetString($bytes)
                foreach ($m in [regex]::Matches($text, '(?i)[\w .+\-()]{1,64}\.(exe|dll|sys|ocx|msi)')) {
                    $nm = $m.Value.Trim().ToLower()
                    if ($names -notcontains $nm) { $names += $nm }
                    if ($names.Count -ge 500) { break }
                }
            }
            catch { Add-CollectionError -Section 'hardening.ciPolicies' -Message "$($f.Name): $($_.Exception.Message)" }
            $ciPolicies += [ordered]@{ file = "$($f.Name)"; length = [int64]$f.Length; modifiedUtc = (ConvertTo-IsoUtc $f.LastWriteTimeUtc); fileNames = $names }
        }
    }
    catch { Add-CollectionError -Section 'hardening.ciPolicies' -Message $_.Exception.Message }
    [ordered]@{
        credsspDelegation        = $credssp
        # WinRM client hosts trusted without Kerberos ("*" sends NTLM credentials to any host).
        winrmClient              = [ordered]@{
            trustedHosts           = "$(Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client' 'trusted_hosts')".Trim()
            policyTrustedHosts     = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'TrustedHosts'
            policyTrustedHostsList = "$(Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'TrustedHostsList')".Trim()
        }
        # Watching or controlling another user's session: Remote Desktop shadowing (1 full control
        # with consent, 2 without, 3 view with consent, 4 without) and Remote Assistance offered
        # without being asked (CIS 18.9.35.1) or asked for (CIS 18.9.35.2).
        remoteSessionControl     = [ordered]@{
            shadowPolicy      = Get-RegValue $tsPolicy 'Shadow'
            shadowLocal       = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'Shadow'
            offerPolicy       = Get-RegValue $tsPolicy 'fAllowUnsolicited'
            offerFullControl  = Get-RegValue $tsPolicy 'fAllowUnsolicitedFullControl'
            solicitedPolicy   = Get-RegValue $tsPolicy 'fAllowToGetHelp'
            solicitedLocal    = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
        }
        # Domain controller: when the Directory Services Restore Mode administrator may log on (2 = always, over the network too).
        dsrmAdminLogonBehavior   = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'DsrmAdminLogonBehavior'
        # Windows sudo: 1 new window, 2 input disabled, 3 inline.
        sudo                     = [ordered]@{ enabled = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' 'Enabled'; policy = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Sudo' 'Enabled' }
        # Developer mode: apps installed from any source, unsigned packages included.
        developerMode            = [ordered]@{
            allowDevelopment       = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' 'AllowDevelopmentWithoutDevLicense'
            policyAllowDevelopment = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx' 'AllowDevelopmentWithoutDevLicense'
        }
        # Windows Recall (Copilot+ PCs): the optional feature (1 enabled) and the policies that keep it off.
        recall                   = [ordered]@{
            feature               = $recallState
            disableAiDataAnalysis = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis'
            allowRecallEnablement = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'AllowRecallEnablement'
        }
        schannel                 = [ordered]@{ protocols = $schProtocols; ciphers = $schCiphers; cipherSuitePolicy = $(if ($null -eq $suitePolicy) { $null } else { "$suitePolicy" }) }
        exploitProtection        = $exploit
        # Virtualization-based security policy (CIS 18.9.5.x): UEFI memory attributes table for HVCI,
        # System Guard Secure Launch, kernel-mode hardware-enforced stack protection.
        deviceGuardPolicy        = [ordered]@{
            hvciMatRequired     = Get-RegValue $dgPol 'HVCIMATRequired'
            systemGuardLaunch   = Get-RegValue $dgPol 'ConfigureSystemGuardLaunch'
            kernelShadowStacks  = Get-RegValue $dgPol 'ConfigureKernelShadowStacksLaunch'
        }
        # Enhanced Phishing Protection in SmartScreen (CIS 18.10.75.1.x).
        phishingProtection       = [ordered]@{
            captureThreatWindow = Get-RegValue $wtds 'CaptureThreatWindow'
            notifyMalicious     = Get-RegValue $wtds 'NotifyMalicious'
            notifyPasswordReuse = Get-RegValue $wtds 'NotifyPasswordReuse'
            notifyUnsafeApp     = Get-RegValue $wtds 'NotifyUnsafeApp'
            serviceEnabled      = Get-RegValue $wtds 'ServiceEnabled'
        }
        # Restrict NTLM auditing (CIS 2.3.11.11, 2.3.11.12).
        ntlmAudit                = [ordered]@{
            auditReceiving      = Get-RegValue "$lsa\MSV1_0" 'AuditReceivingNTLMTraffic'
            restrictSending     = Get-RegValue "$lsa\MSV1_0" 'RestrictSendingNTLMTraffic'
        }
        # AMSI loads only Authenticode-signed providers when bit 0x2 is set.
        amsiFeatureBits          = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\AMSI' 'FeatureBits'
        # Administrator protection (2) instead of the classic Admin Approval Mode (1 or not set).
        uacAdminApprovalType     = Get-RegValue $sysPol 'TypeOfAdminApprovalMode'
        # What keeps the BitLocker key reachable while the machine is unattended: standby (S1-S3) on
        # battery and plugged in (CIS 18.9.33.6.3/4), and the machine lockout threshold (CIS 2.3.7.3).
        bitlockerExposure        = [ordered]@{
            standbyOnBattery     = Get-RegValue $power 'DCSettingIndex'
            standbyPluggedIn     = Get-RegValue $power 'ACSettingIndex'
            machineLockoutThreshold = Get-RegValue $sysPol 'MaxDevicePasswordFailedAttempts'
        }
        osExtras                 = [ordered]@{
            svchostMitigation    = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SCMConfig' 'EnableSvchostMitigationPolicy'
            lmhosts              = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'EnableLMHOSTS'
            smartNameResolutionOff = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'DisableSmartNameResolution'
            lockedUserInfo       = Get-RegValue $sysPol 'DontDisplayLockedUserId'
            kerberosArmor        = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'EnableCbacAndArmor'
        }
        ldapServer               = [ordered]@{ integrity = Get-RegValue $ntdsP 'LDAPServerIntegrity'; channelBinding = Get-RegValue $ntdsP 'LdapEnforceChannelBinding' }
        pointAndPrint           = [ordered]@{
            restrictDriverInstallToAdmins = Get-RegValue $pnpP 'RestrictDriverInstallationToAdministrators'
            noWarningNoElevationOnInstall = Get-RegValue $pnpP 'NoWarningNoElevationOnInstall'
            noWarningNoElevationOnUpdate  = Get-RegValue $pnpP 'NoWarningNoElevationOnUpdate'
        }
        smbInsecureGuestAuth     = $insecureGuest
        ldapClientIntegrity      = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity'
        ntlmMinClientSec         = Get-RegValue "$lsa\MSV1_0" 'NTLMMinClientSec'
        ntlmMinServerSec         = Get-RegValue "$lsa\MSV1_0" 'NTLMMinServerSec'
        allowNullSessionFallback = Get-RegValue "$lsa\MSV1_0" 'AllowNullSessionFallback'
        allowOnlineId            = Get-RegValue "$lsa\pku2u" 'AllowOnlineID'
        everyoneIncludesAnonymous = Get-RegValue $lsa 'EveryoneIncludesAnonymous'
        limitBlankPasswordUse    = Get-RegValue $lsa 'LimitBlankPasswordUse'
        forceGuest               = Get-RegValue $lsa 'ForceGuest'
        enablePlainTextPassword  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'EnablePlainTextPassword'
        # Names of pipes and shares are not stored, only how many.
        nullSessionPipesCount    = @((Get-RegValue $lanSrv 'NullSessionPipes') | Where-Object { $_ }).Count
        # On a domain controller CIS expects LSARPC, NETLOGON and SAMR there: count the others.
        nullSessionPipesNonDcCount = @((Get-RegValue $lanSrv 'NullSessionPipes') | Where-Object { $_ -and @('LSARPC', 'NETLOGON', 'SAMR') -notcontains "$_".Trim().ToUpper() }).Count
        nullSessionSharesCount   = @((Get-RegValue $lanSrv 'NullSessionShares') | Where-Object { $_ }).Count
        restrictNullSessAccess   = Get-RegValue $lanSrv 'RestrictNullSessAccess'
        netlogon                 = [ordered]@{
            requireSignOrSeal    = Get-RegValue $nl 'RequireSignOrSeal'
            sealSecureChannel    = Get-RegValue $nl 'SealSecureChannel'
            signSecureChannel    = Get-RegValue $nl 'SignSecureChannel'
            requireStrongKey     = Get-RegValue $nl 'RequireStrongKey'
            disablePasswordChange = Get-RegValue $nl 'DisablePasswordChange'
            maximumPasswordAge   = Get-RegValue $nl 'MaximumPasswordAge'
            # Domain controllers. The Zerologon exception list is an SDDL with account SIDs: only
            # whether it is there is kept.
            refusePasswordChange = Get-RegValue $nl 'RefusePasswordChange'
            vulnerableChannelAllowListPresent = ($null -ne (Get-RegValue $nl 'VulnerableChannelAllowList'))
        }
        serverLogon              = [ordered]@{
            submitControl         = Get-RegValue $lsa 'SubmitControl'
            shutdownWithoutLogon  = Get-RegValue $sysPol 'ShutdownWithoutLogon'
            forceUnlockLogon      = Get-RegValue $wl 'ForceUnlockLogon'
        }
        winrm                    = [ordered]@{
            clientAllowBasic              = Get-RegValue $wrmC 'AllowBasic'
            clientAllowUnencryptedTraffic = Get-RegValue $wrmC 'AllowUnencryptedTraffic'
            clientAllowDigest             = Get-RegValue $wrmC 'AllowDigest'
            serviceAllowBasic             = Get-RegValue $wrmS 'AllowBasic'
            serviceAllowUnencryptedTraffic = Get-RegValue $wrmS 'AllowUnencryptedTraffic'
            serviceDisableRunAs          = Get-RegValue $wrmS 'DisableRunAs'
            serviceAllowAutoConfig       = Get-RegValue $wrmS 'AllowAutoConfig'
        }
        bitlockerPolicy          = $blPolicy
        # Stricter Authenticode check (MS13-098, CVE-2013-3900), opt-in: native and 32-bit views.
        certPaddingCheck         = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
        certPaddingCheckWow      = Get-RegValue 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
        is64BitOs                = [Environment]::Is64BitOperatingSystem
        firewallPolicy           = [ordered]@{
            domainDisableNotifications  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' 'DisableNotifications'
            privateDisableNotifications = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile' 'DisableNotifications'
            publicDisableNotifications  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' 'DisableNotifications'
        }
        rdpPolicy                = [ordered]@{
            securityLayer        = Get-RegValue $tsPol 'SecurityLayer'
            minEncryptionLevel    = Get-RegValue $tsPol 'MinEncryptionLevel'
            promptForPassword     = Get-RegValue $tsPol 'fPromptForPassword'
            encryptRpcTraffic     = Get-RegValue $tsPol 'fEncryptRPCTraffic'
            disableDriveRedirection = Get-RegValue $tsPol 'fDisableCdm'
        }
        # CIS Windows Server settings that Windows 11 does not have.
        serverSmb                = [ordered]@{
            minSmb2Dialect        = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer' 'MinSmb2Dialect'
            clientRequireEncryption = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'RequireEncryption'
        }
        defenderPolicy           = [ordered]@{
            hideExclusionsFromLocalUsers = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'HideExclusionsFromLocalUsers'
            quickScanIncludeExclusions   = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' 'QuickScanIncludeExclusions'
        }
        terminalServicesPolicy   = [ordered]@{
            perSessionTempDir     = Get-RegValue $tsPol 'PerSessionTempDir'
            singleSessionPerUser  = Get-RegValue $tsPol 'fSingleSessionPerUser'
        }
        serverPolicy             = [ordered]@{
            disableMotwInsecureCopy   = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'DisableMotWOnInsecurePathCopy'
            ipv6DefaultDnsDisabled    = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'DisableIPv6DefaultDnsServers'
            ieFeedBasicAuthInClear    = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds' 'AllowBasicAuthInClear'
            ldapClientConfidentiality = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Ldap' 'LDAPClientConfidentiality'
            samNgcRocaValidation      = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM' 'SamNGCKeyROCAValidation'
            auditNtlmInDomain         = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'AuditNTLMInDomain'
            appInstaller              = [ordered]@{
                localArchiveMalwareScanOverride = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableLocalArchiveMalwareScanOverride'
                bypassCertPinningForStore       = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableBypassCertificatePinningForMicrosoftStore'
                commandLineInterfaces           = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableWindowsPackageManagerCommandLineInterfaces'
            }
        }
        explorer                 = [ordered]@{
            noDriveTypeAutoRun    = Get-RegValue $expPol 'NoDriveTypeAutoRun'
            noAutorun             = Get-RegValue $expPol 'NoAutorun'
            noAutoplayForNonVolume = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume'
        }
        winlogon                 = [ordered]@{
            autoAdminLogon        = "$(Get-RegValue $wl 'AutoAdminLogon')"
            # Only whether a password is stored there, never the password.
            defaultPasswordPresent = ($null -ne (Get-RegValue $wl 'DefaultPassword'))
        }
        interactiveLogon         = [ordered]@{
            inactivityTimeoutSecs = Get-RegValue $sysPol 'InactivityTimeoutSecs'
            legalNoticeTextSet    = -not [string]::IsNullOrWhiteSpace("$(Get-RegValue $sysPol 'LegalNoticeText')")
            legalNoticeCaptionSet = -not [string]::IsNullOrWhiteSpace("$(Get-RegValue $sysPol 'LegalNoticeCaption')")
            dontDisplayLastUserName = Get-RegValue $sysPol 'DontDisplayLastUserName'
            disableCad            = Get-RegValue $sysPol 'DisableCAD'
        }
        uacExtra                 = [ordered]@{
            enableInstallerDetection = Get-RegValue $sysPol 'EnableInstallerDetection'
            enableSecureUiaPaths  = Get-RegValue $sysPol 'EnableSecureUIAPaths'
            promptOnSecureDesktop = Get-RegValue $sysPol 'PromptOnSecureDesktop'
            enableVirtualization  = Get-RegValue $sysPol 'EnableVirtualization'
        }
        wpadDisabled             = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\WinHttp\Parameters' 'DisableWpad'
        # Diagnostic data level set by policy (0 security, 1 required, 2 enhanced, 3 optional); $null = not set.
        allowTelemetry           = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry'
        noAutoUpdate             = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
        enableSmartScreen        = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
        eventLogs                = $logs
        mrxsmb10Start            = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
        disableExceptionChainValidation = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation'
        safeDllSearchMode        = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode'
        # CIS 2.3.4.1 (only administrators install printer drivers) and 2.3.10.4 (no stored network credentials).
        addPrinterDrivers        = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers'
        disableDomainCreds       = Get-RegValue $lsa 'DisableDomainCreds'
        ipStack                  = [ordered]@{
            disableIpSourceRoutingV4 = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting'
            disableIpSourceRoutingV6 = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting'
            enableIcmpRedirect       = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect'
        }
        fileAssociations         = $assoc
        scriptHostEnabled        = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
        lolbinOutboundBlocks     = $lolBlock
        # Removable storage policy: every class (Deny_All) and Removable Disks.
        removableStorage         = [ordered]@{
            denyAll          = Get-RegValue $rsd 'Deny_All'
            disksDenyRead    = Get-RegValue "$rsd\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" 'Deny_Read'
            disksDenyWrite   = Get-RegValue "$rsd\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" 'Deny_Write'
            disksDenyExecute = Get-RegValue "$rsd\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" 'Deny_Execute'
        }
        appControl               = [ordered]@{
            umci             = $(if ($dgAc) { [int]$dgAc.UsermodeCodeIntegrityPolicyEnforcementStatus } else { $null })
            kmci             = $(if ($dgAc) { [int]$dgAc.CodeIntegrityPolicyEnforcementStatus } else { $null })
            smartAppControl  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
            appLocker        = $appLocker
            # Unsupported by Microsoft but honored by PowerShell: 4 forces Constrained Language Mode.
            psLockdownPolicy = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' '__PSLockdownPolicy'
        }
        optionalFeatures         = $features
        # Internet Explorer 11 turned off as a standalone browser by policy (1 = always).
        ieDisabledByPolicy       = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Main' 'NotifyDisableIEOptions'
        # Remote Credential Guard: the host accepts it (AllowProtectedCreds, CIS 18.9.4.2) and the
        # Remote Desktop client is told to use it (RestrictedRemoteAdministrationType 2 require Remote
        # Credential Guard, 3 restrict credential delegation, 1 require Restricted Admin).
        credentialsDelegation    = [ordered]@{
            allowProtectedCreds  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds'
            restrictedRemoteAdministration = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'RestrictedRemoteAdministration'
            restrictedRemoteAdministrationType = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'RestrictedRemoteAdministrationType'
        }
        officeInstalled          = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot'))
        officeUserPolicy         = $offProfiles
        # Kerberos encryption types allowed (CIS 2.3.11.4): a bit mask, 0x4 = RC4, 0x1/0x2 = DES.
        kerberosEncryptionTypes  = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes'
        # Windows Event Forwarding: whether a subscription manager is set by policy (the address is not kept).
        wefSubscriptionManager   = (@(Get-RegSubkeyValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' | Where-Object { "$($_.value)".Trim() }).Count -gt 0)
        browserSecurity          = $browserSec
        windowsUpdateSource      = $wsus
        ciPolicies               = $ciPolicies
    }
}
# ------------------------------------------------------------------ recent events
# Traces an intrusion leaves in the event logs, as counts and dates only (no message, no user, no
# command line): a log that was cleared, what Defender detected or was told to stop, and services
# installed from places a service does not belong. Reading the Security log needs an administrator.
$eventInd = Invoke-Section 'eventIndicators' {
    $now = [datetime]::UtcNow
    $get = {
        param([string]$Log, [int[]]$Ids, [int]$Days, [string]$Provider, [string]$Sub)
        $f = @{ LogName = $Log; Id = $Ids; StartTime = $now.AddDays(-$Days).ToLocalTime() }
        if ($Provider) { $f.ProviderName = $Provider }
        try { return [pscustomobject]@{ ok = $true; events = @(Get-WinEvent -FilterHashtable $f -MaxEvents 1000 -ErrorAction Stop) } }
        catch {
            if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound' -or $_.Exception.Message -match 'No events were found') { return [pscustomobject]@{ ok = $true; events = @() } }
            Add-CollectionError -Section "eventIndicators.$Sub" -Message $_.Exception.Message
            return [pscustomobject]@{ ok = $false; events = @() }
        }
    }
    $last = { param($ev) $d = @($ev | ForEach-Object { $_.TimeCreated } | Sort-Object -Descending | Select-Object -First 1); if ($d.Count -gt 0) { ConvertTo-IsoUtc $d[0].ToUniversalTime() } else { $null } }
    # A standard user is refused the Security log: say so instead of reporting no event.
    $isAdm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdm) { $sec = & $get 'Security' @(1102) 90 '' 'security' }
    else { Add-CollectionError -Section 'eventIndicators.security' -Message 'administrator or SYSTEM needed to read the Security log'; $sec = [pscustomobject]@{ ok = $false; events = @() } }
    $sys = & $get 'System' @(104) 90 'Microsoft-Windows-Eventlog' 'system'
    $def = & $get 'Microsoft-Windows-Windows Defender/Operational' @(1116, 1118, 1119, 5001, 5010, 5012) 30 '' 'defender'
    $svc = & $get 'System' @(7045) 30 'Service Control Manager' 'services'
    $detected = @($def.events | Where-Object { $_.Id -eq 1116 })
    $failed = @($def.events | Where-Object { $_.Id -in 1118, 1119 })
    $off = @($def.events | Where-Object { $_.Id -in 5001, 5010, 5012 })
    # A service whose program sits where a service does not belong. The program and the account are
    # looked at here and not kept: only the service name and the reasons are.
    $suspicious = @()
    foreach ($e in @($svc.events | Sort-Object TimeCreated -Descending)) {
        if ($suspicious.Count -ge 25) { break }
        try {
            $pr = @($e.Properties)
            $name = "$($pr[0].Value)"; $image = "$($pr[1].Value)"
            $why = @()
            if ($image -match '(?i)\Users\[^\]+\(AppData|Downloads|Desktop|Documents)\|\Users\Public\|\Windows\Temp\|\ProgramData\|\Temp\') { $why += 'its program is in a folder users can write to' }
            if ($image -match '(?i)^\\[^\]+\[^\]+\$?\|\\127\.0\.0\.1\|\\localhost\') { $why += 'its program is on a network share (remote service creation)' }
            if ($image -match '(?i)%comspec%|\bcmd(\.exe)?["'']?\s+/[ck]\b|\b(powershell|pwsh|mshta|rundll32|wscript|cscript)(\.exe)?\b') { $why += 'its program is a command interpreter or script host' }
            if ($name -match '(?i)^(PSEXESVC|PAExec.*|RemComSvc|csexec|winexesvc|BTOBTO)$') { $why += 'its name is a remote execution tool''s' }
            if ($why.Count -gt 0) { $suspicious += [ordered]@{ name = $name; atUtc = (ConvertTo-IsoUtc $e.TimeCreated.ToUniversalTime()); reasons = @($why) } }
        }
        catch { }
    }
    [ordered]@{
        securityLogCleared = [ordered]@{ readable = $sec.ok; windowDays = 90; count = @($sec.events).Count; lastUtc = (& $last $sec.events) }
        systemLogCleared   = [ordered]@{ readable = $sys.ok; windowDays = 90; count = @($sys.events).Count; lastUtc = (& $last $sys.events) }
        defender           = [ordered]@{ readable = $def.ok; windowDays = 30; detections = $detected.Count; actionFailed = $failed.Count; protectionOff = $off.Count
            lastDetectionUtc = (& $last $detected); lastProtectionOffUtc = (& $last $off) }
        serviceInstalls    = [ordered]@{ readable = $svc.ok; windowDays = 30; total = @($svc.events).Count; suspicious = $suspicious }
    }
}

# ------------------------------------------------------------------ certification authority
# The settings of a Certificate Services CA that make ADCS escalation paths possible (ESC6, ESC11,
# ESC16, and the web enrollment pages of ESC8). Registry values only; the CA's name is not kept.
$adcs = Invoke-Section 'adcs' {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    $cas = @()
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $pol = "$($k.PSPath)\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
        $cas += [ordered]@{
            interfaceFlags       = Get-RegValue $k.PSPath 'InterfaceFlags'
            editFlags            = Get-RegValue $pol 'EditFlags'
            disableExtensionList = @(Get-RegValue $pol 'DisableExtensionList' | ForEach-Object { "$_" } | Where-Object { $_ })
        }
    }
    [ordered]@{
        installed     = ($cas.Count -gt 0)
        webEnrollment = [bool](Test-Path -Path "$env:SystemRoot\System32\CertSrv\*\certfnsh.asp")
        cas           = $cas
    }
}

# ------------------------------------------------------------------ installed software
# What the Programs and Features list shows (the Uninstall keys, 64 and 32 bit), read only. Updates and
# system components are left out. Per-user installs are not listed.
$software = Invoke-Section 'software' {
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            Step-Spinner 'Collecting installed software'
            try { $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
            $n = "$($p.DisplayName)".Trim()
            if (-not $n -or $p.SystemComponent -eq 1 -or $p.ParentKeyName -or $n -match '^(Security Update|Update|Hotfix) for ' -or $n -match '\(KB\d{6,}\)') { continue }
            $id = ("$n|$($p.DisplayVersion)|$($p.Publisher)").ToLower()
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $out.Add([ordered]@{ name = $n; version = "$($p.DisplayVersion)".Trim(); publisher = "$($p.Publisher)".Trim() })
            if ($out.Count -ge 5000) { break }
        }
    }
    $out.ToArray()
}

# ------------------------------------------------------------------ SQL Server instances
# The Programs and Features name of SQL Server gives no service pack or update: each Database Engine
# instance gives its build, from the version of sqlservr.exe (the engine on disk) and from the registry
# (Setup PatchLevel, whose second number is the service pack and which can lag after an update). Read only.
$sqlServer = Invoke-Section 'sqlServer' {
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server')) {
        foreach ($v in @(Get-RegSubkeyValues "$root\Instance Names\SQL")) {
            $id = "$($v.value)"
            if (-not $id -or $seen.ContainsKey("$root|$id")) { continue }
            $seen["$root|$id"] = $true
            $setup = "$root\$id\Setup"
            $file = ''
            $bin = "$(Get-RegValue $setup 'SQLBinRoot')"
            if ($bin) {
                try { $file = "$((Get-Item -LiteralPath (Join-Path $bin 'sqlservr.exe') -ErrorAction Stop).VersionInfo.ProductVersion)".Trim() } catch { }
            }
            $out.Add([ordered]@{ name = $v.name; id = $id; wow64 = ($root -like '*WOW6432Node*'); edition = "$(Get-RegValue $setup 'Edition')"
                    fileVersion = $file; patchLevel = "$(Get-RegValue $setup 'PatchLevel')"; version = "$(Get-RegValue $setup 'Version')"; sp = (Get-RegValue $setup 'SP') })
        }
    }
    $out.ToArray()
}

# ------------------------------------------------------------------ Store apps
# The Store (AppX) packages: provisioned for new users (Applications) and installed for each user
# profile, from the AppxAllUserStore registry key, read only. Only the package name and how many
# profiles have it are kept, not the user SIDs. A record outlives the removal of its app, so one
# whose files are gone is left out: the app is not there. The record's Path (the package manifest)
# when it has one; a record without one (the version in it can be older than the installed app, so
# its folder name proves nothing) only when the app is in the Deprovisioned list (Name_PublisherId).
$appx = Invoke-Section 'appx' {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore'
    $deprov = @{}
    foreach ($k in @(Get-ChildItem -LiteralPath "$root\Deprovisioned" -ErrorAction SilentlyContinue)) { $deprov[$k.PSChildName] = $true }
    $gone = {
        param($Key)
        $p = "$((Get-ItemProperty -LiteralPath $Key.PSPath -ErrorAction SilentlyContinue).Path)"
        if ($p) { return (-not (Test-Path -LiteralPath $p)) }
        $parts = $Key.PSChildName.Split('_')
        return ($parts.Count -ge 2 -and $deprov.ContainsKey("$($parts[0])_$($parts[-1])"))
    }
    $prov = @{}
    foreach ($k in @(Get-ChildItem -LiteralPath "$root\Applications" -ErrorAction SilentlyContinue)) { if (-not (& $gone $k)) { $prov[$k.PSChildName.Split('_')[0]] = $true } }
    $users = @{}
    foreach ($u in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $seen = @{}
        foreach ($k in @(Get-ChildItem -LiteralPath $u.PSPath -ErrorAction SilentlyContinue)) {
            $n = $k.PSChildName.Split('_')[0]
            if ($seen.ContainsKey($n) -or (& $gone $k)) { continue }
            $seen[$n] = $true
            $users[$n] = 1 + $(if ($users.ContainsKey($n)) { $users[$n] } else { 0 })
        }
    }
    $names = @(@($prov.Keys) + @($users.Keys) | Sort-Object -Unique)
    foreach ($n in $names) { [ordered]@{ name = $n; provisioned = $prov.ContainsKey($n); users = $(if ($users.ContainsKey($n)) { $users[$n] } else { 0 }) } }
}

# ------------------------------------------------------------------ browser extensions
# The extensions of every user profile of Chrome, Edge, Brave, Vivaldi, Chromium and Firefox, read from
# their files only (the browser is never started or asked): where each one came from, whether it is on,
# its name and the permissions its manifest asks for. No browsing data, no extension storage.
function ConvertFrom-JsonFile {
    # Preferences files can be several MB and hold keys that differ only by case: PowerShell 7 reads
    # them as hashtables, Windows PowerShell 5.1 through JavaScriptSerializer (no 2 MB limit).
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path)
    if ($PSVersionTable.PSVersion.Major -ge 7) { return (ConvertFrom-Json -InputObject $text -AsHashtable -Depth 100) }
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue; $ser.RecursionLimit = 256
    return $ser.DeserializeObject($text)
}
function Get-JsonKey {
    # A key of a parsed JSON object (hashtable or dictionary), $null when it is missing.
    param($Obj, [string]$Key)
    if ($null -eq $Obj -or -not ($Obj -is [System.Collections.IDictionary])) { return $null }
    # The indexer, not .Contains(): a 5.1 Dictionary hides it, and a missing key gives $null.
    return $Obj[$Key]
}
function Get-ManifestName {
    # The name in a manifest, with a "__MSG_x__" placeholder read from the default locale.
    param($Manifest, [string]$Dir)
    $name = "$(Get-JsonKey $Manifest 'name')"
    if ($name -match '^__MSG_(\w+)__$') {
        $key = $Matches[1]
        $loc = "$(Get-JsonKey $Manifest 'default_locale')"
        foreach ($l in @($loc, 'en', 'en_US') | Where-Object { $_ }) {
            $mf = Join-Path $Dir "_locales\$l\messages.json"
            if (-not (Test-Path -LiteralPath $mf -PathType Leaf)) { continue }
            try {
                $msgs = ConvertFrom-JsonFile $mf
                foreach ($k in @($msgs.Keys)) { if ("$k" -ieq $key) { $m = "$(Get-JsonKey $msgs[$k] 'message')"; if ($m) { return $m } } }
            }
            catch { }
        }
    }
    return $name
}
# Store hosts, compared with the host of an extension's update or source address (never contacted).
$script:ExtensionStoreHosts = @('clients2.google.com', 'edge.microsoft.com', 'addons.mozilla.org')
function Get-UrlHost {
    param([string]$Url)
    try { return ([uri]$Url).Host.ToLower() } catch { return '' }
}
$script:ChromiumBrowsers = [ordered]@{
    'Chrome'   = 'AppData\Local\Google\Chrome\User Data'
    'Edge'     = 'AppData\Local\Microsoft\Edge\User Data'
    'Brave'    = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'
    'Vivaldi'  = 'AppData\Local\Vivaldi\User Data'
    'Chromium' = 'AppData\Local\Chromium\User Data'
}
$browserExtensions = Invoke-Section 'browserExtensions' {
    $out = @()
    foreach ($pf in @(Get-ProfileFolders)) {
        $user = Split-Path -Leaf $pf
        foreach ($b in $script:ChromiumBrowsers.Keys) {
            $ud = Join-Path $pf $script:ChromiumBrowsers[$b]
            if (-not (Test-Path -LiteralPath $ud -PathType Container)) { continue }
            foreach ($prof in @(Get-ChildItem -LiteralPath $ud -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -match '^Profile \d+$' })) {
                Step-Spinner 'Collecting browserExtensions'
                # Secure Preferences holds the extension settings on current versions, Preferences on older ones.
                $settings = $null
                foreach ($pn in 'Secure Preferences', 'Preferences') {
                    $pp = Join-Path $prof.FullName $pn
                    if (-not (Test-Path -LiteralPath $pp -PathType Leaf)) { continue }
                    try { $s = Get-JsonKey (Get-JsonKey (ConvertFrom-JsonFile $pp) 'extensions') 'settings' } catch { $s = $null }
                    if ($s -and @($s.Keys).Count) { $settings = $s; break }
                }
                if (-not $settings) { continue }
                $exts = @()
                foreach ($id in @($settings.Keys | Select-Object -First 300)) {
                    $e = $settings[$id]
                    $loc = [int](Get-JsonKey $e 'location')
                    # 5 and 10: parts of the browser itself; 0: not a real install.
                    if ($loc -in 0, 5, 10) { continue }
                    $dis = Get-JsonKey $e 'disable_reasons'
                    $state = Get-JsonKey $e 'state'
                    $enabled = -not (@($dis | Where-Object { $_ -and "$_" -ne '0' }).Count) -and ($null -eq $state -or [int]$state -ne 0)
                    $rel = "$(Get-JsonKey $e 'path')"
                    $dir = if ($rel -match '^[a-zA-Z]:\\|^\\\\') { $rel } elseif ($rel) { Join-Path $prof.FullName "Extensions\$rel" } else { '' }
                    $man = Get-JsonKey $e 'manifest'
                    if ($dir -and (Test-Path -LiteralPath (Join-Path $dir 'manifest.json') -PathType Leaf)) { try { $man = ConvertFrom-JsonFile (Join-Path $dir 'manifest.json') } catch { } }
                    $upd = "$(Get-JsonKey $man 'update_url')"
                    $storeUrl = $script:ExtensionStoreHosts -contains (Get-UrlHost $upd)
                    $source = switch ($loc) {
                        1 { if ((Get-JsonKey $e 'from_webstore') -eq $true -or $storeUrl) { 'store' } else { 'file' } }
                        # Installed by another program: from the store (a vendor's preinstall) or from a file.
                        { $_ -in 2, 3, 6 } { if ((Get-JsonKey $e 'from_webstore') -eq $true -or $storeUrl) { 'external-store' } else { 'external' } }
                        { $_ -in 4, 8 } { 'unpacked' }
                        { $_ -in 7, 9 } { 'policy' }
                        default { "location $loc" }
                    }
                    $perms = @(@(Get-JsonKey $man 'permissions') + @(Get-JsonKey $man 'host_permissions') | Where-Object { $_ -is [string] } | Select-Object -Unique)
                    $scripts = @(foreach ($cs in @(Get-JsonKey $man 'content_scripts')) { @(Get-JsonKey $cs 'matches') }) | Where-Object { $_ -is [string] } | Select-Object -Unique
                    $exts += [ordered]@{
                        id = "$id"; name = $(if ($man) { Get-ManifestName $man $dir } else { '' }); version = "$(Get-JsonKey $man 'version')"
                        enabled = [bool]$enabled; source = $source; permissions = @($perms); contentScripts = @($scripts)
                    }
                }
                if ($exts.Count) { $out += [ordered]@{ user = $user; browser = $b; profile = $prof.Name; extensions = $exts } }
            }
        }
        # Firefox: extensions.json of each profile lists every add-on with its origin and permissions.
        $ffRoot = Join-Path $pf 'AppData\Roaming\Mozilla\Firefox\Profiles'
        foreach ($prof in @(Get-ChildItem -LiteralPath $ffRoot -Directory -Force -ErrorAction SilentlyContinue)) {
            $ej = Join-Path $prof.FullName 'extensions.json'
            if (-not (Test-Path -LiteralPath $ej -PathType Leaf)) { continue }
            Step-Spinner 'Collecting browserExtensions'
            try { $doc = ConvertFrom-JsonFile $ej } catch { continue }
            $exts = @()
            foreach ($a in @(Get-JsonKey $doc 'addons' | Select-Object -First 300)) {
                if ("$(Get-JsonKey $a 'type')" -ne 'extension') { continue }
                $loc = "$(Get-JsonKey $a 'location')"
                # Built into Firefox or its system add-ons.
                if ($loc -match '^app-(builtin|system-defaults|system-addons)$') { continue }
                $signed = Get-JsonKey $a 'signedState'
                $how = "$(Get-JsonKey (Get-JsonKey $a 'installTelemetryInfo') 'source')"
                $source = if ($how -eq 'enterprise-policy') { 'policy' }
                    elseif ((Get-JsonKey $a 'foreignInstall') -eq $true -or $loc -match '^(winreg-|app-global|app-system-share|app-system-user)') { 'external' }
                    elseif ($null -ne $signed -and [int]$signed -le 0) { 'unsigned' }
                    elseif ((Get-UrlHost "$(Get-JsonKey $a 'sourceURI')") -eq 'addons.mozilla.org' -or $how -eq 'amo') { 'store' }
                    else { 'file' }
                $up = Get-JsonKey $a 'userPermissions'
                $exts += [ordered]@{
                    id = "$(Get-JsonKey $a 'id')"; name = "$(Get-JsonKey (Get-JsonKey $a 'defaultLocale') 'name')"; version = "$(Get-JsonKey $a 'version')"
                    enabled = ((Get-JsonKey $a 'active') -eq $true); source = $source
                    permissions = @(@(Get-JsonKey $up 'permissions') + @(Get-JsonKey $up 'origins') | Where-Object { $_ -is [string] } | Select-Object -Unique); contentScripts = @()
                }
            }
            if ($exts.Count) { $out += [ordered]@{ user = $user; browser = 'Firefox'; profile = $prof.Name; extensions = $exts } }
        }
    }
    [ordered]@{ profiles = $out }
}

# ------------------------------------------------------------------ pending Windows updates (only with -CheckUpdates)
# Asks the Windows Update Agent on this machine what is missing. This is the one place where the
# collector causes network traffic: the agent contacts the WSUS server set by policy (WUServer) or, if
# there is none, Microsoft Update (HTTPS to *.update.microsoft.com). The collector sends nothing itself.
$updatesPending = $null
if ($CheckUpdates) {
    $updatesPending = Invoke-Section 'updatesPending' {
        Step-Spinner 'Searching Windows Update (network)'
        $wuPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $useWsus = ((Get-RegValue "$wuPol\AU" 'UseWUServer') -eq 1) -and [bool](Get-RegValue $wuPol 'WUServer')
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $pending = @()
        foreach ($u in @($res.Updates)) {
            Step-Spinner 'Reading the pending updates'
            $cats = @(); foreach ($c in @($u.Categories)) { $cats += "$($c.Name)" }
            $kbs = @(); foreach ($kb in @($u.KBArticleIDs)) { $kbs += "KB$kb" }
            $t = "$($u.Title)"; if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }
            $pending += [ordered]@{ kb = ($kbs -join ','); title = $t; severity = "$($u.MsrcSeverity)"; categories = ($cats -join ', '); downloaded = [bool]$u.IsDownloaded; rebootRequired = [bool]$u.RebootRequired }
            if ($pending.Count -ge 200) { break }
        }
        [ordered]@{ searched = $true; source = $(if ($useWsus) { 'WSUS' } else { 'Microsoft Update' }); pending = $pending }
    }
}

# ------------------------------------------------------------------ DISA STIG registry values
# The values that the registry rules of the DISA STIGs (Windows 11, Defender, Firewall, Edge, Chrome,
# Firefox, Office 365) look at, read only. Only values that exist are written; a value that is not
# there is a value that is not configured. M = machine (HKLM), U = per user (the HKU hives that are
# loaded, which is what a SYSTEM run can see). The list is generated from the STIG data.
# BEGIN STIG-REGISTRY (generated by tools\Convert-PowerStigData.ps1; do not edit)
$stigRegistryList = @(
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bEnhancedSecurityStandalone'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bEnhancedSecurityInBrowser'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|iFileAttachmentPerms'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cDefaultLaunchURLPerms\|iUnknownURLPerms'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cDefaultLaunchURLPerms\|iURLPerms'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bEnableFlash'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cCloud|bAdobeSendPluginToggle'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bDisableTrustedFolders'
    'U|Software\Adobe\Adobe Acrobat\DC\Security\cDigSig\cEUTLDownload|bLoadSettingsFromURL'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bProtectedMode'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|iProtectedView'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bDisablePDFHandlerSwitching'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cCloud|bDisableADCFileStore'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cServices|bTogglePrefsSync'
    'M|Software\Adobe\Adobe Acrobat\DC\Installer|DisableMaintenance'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cServices|bToggleWebConnectors'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cWebmailProfiles|bDisableWebmail'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cWelcomeScreen|bShowWelcomeScreen'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown\cSharePoint|bDisableSharePointFeatures'
    'U|Software\Adobe\Adobe Acrobat\DC\Security\cDigSig\cAdobeDownload|bLoadSettingsFromURL'
    'M|Software\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown|bDisableTrustedSites'
    'U|Software\Adobe\Adobe Acrobat\DC\AVGeneral|bFIPSMode'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bEnhancedSecurityStandalone'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bEnhancedSecurityInBrowser'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bProtectedMode'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|iProtectedView'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cDefaultLaunchURLPerms|iURLPerms'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cDefaultLaunchURLPerms|iUnknownURLPerms'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|iFileAttachmentPerms'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bEnableFlash'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bDisablePDFHandlerSwitching'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cCloud|bAdobeSendPluginToggle'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cServices|bToggleAdobeDocumentServices'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cServices|bTogglePrefsSync'
    'M|Software\Adobe\Acrobat Reader\DC\Installer|DisableMaintenance'
    'M|SOFTWARE\Wow6432Node\Adobe\Acrobat Reader\DC\Installer|DisableMaintenance'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cServices|bToggleWebConnectors'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bAcroSuppressUpsell'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cServices|bToggleAdobeSign'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cWebmailProfiles|bDisableWebmail'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cSharePoint|bDisableSharePointFeatures'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cWelcomeScreen|bShowWelcomeScreen'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown\cServices|bUpdater'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bDisableTrustedFolders'
    'M|Software\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown|bDisableTrustedSites'
    'U|Software\Adobe\Acrobat Reader\DC\Security\cDigSig\cEUTLDownload|bLoadSettingsFromURL'
    'U|Software\Adobe\Acrobat Reader\DC\Security\cDigSig\cAdobeDownload|bLoadSettingsFromURL'
    'U|Software\Adobe\Acrobat Reader\DC\AVGeneral|bFIPSMode'
    'M|Software\Policies\Google\Chrome|RemoteAccessHostFirewallTraversal'
    'M|Software\Policies\Google\Chrome|DefaultGeolocationSetting'
    'M|Software\Policies\Google\Chrome|DefaultPopupsSetting'
    'M|Software\Policies\Google\Chrome|DefaultSearchProviderEnabled'
    'M|Software\Policies\Google\Chrome|PasswordManagerEnabled'
    'M|Software\Policies\Google\Chrome|BackgroundModeEnabled'
    'M|Software\Policies\Google\Chrome|SyncDisabled'
    'M|Software\Policies\Google\Chrome\URLBlocklist|1'
    'M|Software\Policies\Google\Chrome|CloudPrintProxyEnabled'
    'M|Software\Policies\Google\Chrome|NetworkPredictionOptions'
    'M|Software\Policies\Google\Chrome|MetricsReportingEnabled'
    'M|Software\Policies\Google\Chrome|SearchSuggestEnabled'
    'M|Software\Policies\Google\Chrome|ImportSavedPasswords'
    'M|Software\Policies\Google\Chrome|IncognitoModeAvailability'
    'M|Software\Policies\Google\Chrome|EnableOnlineRevocationChecks'
    'M|Software\Policies\Google\Chrome|SafeBrowsingProtectionLevel'
    'M|Software\Policies\Google\Chrome|SavingBrowserHistoryDisabled'
    'M|Software\Policies\Google\Chrome|AllowDeletingBrowserHistory'
    'M|Software\Policies\Google\Chrome|PromptForDownloadLocation'
    'M|Software\Policies\Google\Chrome|DownloadRestrictions'
    'M|Software\Policies\Google\Chrome|SafeBrowsingExtendedReportingEnabled'
    'M|Software\Policies\Google\Chrome|DefaultWebUsbGuardSetting'
    'M|Software\Policies\Google\Chrome|EnableMediaRouter'
    'M|Software\Policies\Google\Chrome|AutoplayAllowed'
    'M|Software\Policies\Google\Chrome|UrlKeyedAnonymizedDataCollectionEnabled'
    'M|Software\Policies\Google\Chrome|WebRtcEventLogCollectionAllowed'
    'M|Software\Policies\Google\Chrome|DeveloperToolsAvailability'
    'M|Software\Policies\Google\Chrome|BrowserGuestModeEnabled'
    'M|Software\Policies\Google\Chrome|AutofillCreditCardEnabled'
    'M|Software\Policies\Google\Chrome|AutofillAddressEnabled'
    'M|Software\Policies\Google\Chrome|ImportAutofillFormData'
    'M|Software\Policies\Google\Chrome|DefaultWebBluetoothGuardSetting'
    'M|Software\Policies\Google\Chrome|QuicAllowed'
    'M|Software\Policies\Google\Chrome|CookiesSessionOnlyForUrls'
    'M|Software\Policies\Google\Chrome\"|CreateThemesSettings'
    'M|Software\Policies\Google\Chrome\"|DevToolsGenAiSettings'
    'M|Software\Policies\Google\Chrome\"|GenAILocalFoundationalModelSettings'
    'M|Software\Policies\Google\Chrome\"|HelpMeWriteSettings'
    'M|Software\Policies\Google\Chrome\"|HistorySearchSettings'
    'M|Software\Policies\Google\Chrome\"|TabCompareSettings'
    'M|Software\Policies\Microsoft\Windows Defender|PUAProtection'
    'M|Software\Policies\Microsoft\Windows Defender|DisableRoutinelyTakingAction'
    'M|Software\Policies\Microsoft\Windows Defender|DisableAntiSpyware'
    'M|Software\Policies\Microsoft\Windows Defender\Exclusions|Exclusions_Paths'
    'M|Software\Policies\Microsoft\Windows Defender\Exclusions|Exclusions_Processes'
    'M|Software\Policies\Microsoft\Windows Defender\Exclusions|DisableAutoExclusions'
    'M|Software\Policies\Microsoft\Windows Defender\Spynet|LocalSettingOverrideSpynetReporting'
    'M|Software\Policies\Microsoft\Windows Defender\Spynet|DisableBlockAtFirstSeen'
    'M|Software\Policies\Microsoft\Windows Defender\Spynet|SpynetReporting'
    'M|Software\Policies\Microsoft\Windows Defender\Spynet|SubmitSamplesConsent'
    'M|Software\Policies\Microsoft\Windows Defender\NIS|DisableProtocolRecognition'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|LocalSettingOverrideDisableOnAccessProtection'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|LocalSettingOverrideRealtimeScanDirection'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|LocalSettingOverrideDisableIOAVProtection'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|LocalSettingOverrideDisableBehaviorMonitoring'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|LocalSettingOverrideDisableRealtimeMonitoring'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|RealtimeScanDirection'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableOnAccessProtection'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableIOAVProtection'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableRealtimeMonitoring'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableBehaviorMonitoring'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableScanOnRealtimeEnable'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|DisableArchiveScanning'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|DisableRemovableDriveScanning'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|ScheduleDay'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|DisableEmailScanning'
    'M|Software\Policies\Microsoft\Windows Defender\Signature Updates|ASSignatureDue'
    'M|Software\Policies\Microsoft\Windows Defender\Signature Updates|AVSignatureDue'
    'M|Software\Policies\Microsoft\Windows Defender\Signature Updates|ScheduleDay'
    'M|Software\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction|5'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|D4F940AB-401B-4EFC-AADC-AD5F3C50688A'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|3B576869-A4EC-4529-8536-B80A7769E899'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|D3E037E1-3EB8-44C8-A917-57927947596D'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|5BEB7EFE-FD9A-4556-801D-275E5FFC04CC'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection|EnableNetworkProtection'
    'M|Software\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction|4'
    'M|Software\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction|2'
    'M|Software\Policies\Microsoft\Windows Defender\Threats\ThreatSeverityDefaultAction|1'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|c1db55ab-c21a-4637-bb3f-a12568109d35'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|d1e49aac-8f56-4280-b9ba-993a6d77406c'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|e6db77e5-3df2-4cf1-b95a-636979351e5b'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|01443614-cd74-433a-b99e-2ecdc07bfc25'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|26190899-1602-49e8-8b27-eb1d0a1ce869'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules|56a863a9-875e-4185-98a7-b882c64b5ce5'
    'M|Software\Policies\Microsoft\Windows Defender|DisableLocalAdminMerge'
    'M|Software\Policies\Microsoft\Windows Defender|HideExclusionsFromLocalAdmins'
    'M|Software\Policies\Microsoft\Windows Defender|RandomizeScheduleTaskTimes'
    'M|SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Family options|UILockdown'
    'M|Software\Policies\Microsoft\Windows Defender\MpEngine|EnableFileHashComputation'
    'M|Software\Policies\Microsoft\Windows Defender\MpEngine|MpBafsExtendedTimeout'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableScriptScanning'
    'M|Software\Policies\Microsoft\Windows Defender\Real-Time Protection|OobeEnableRtpAndSigUpdate'
    'M|Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection|AllowNetworkProtectionOnWinServer'
    'M|Software\Policies\Microsoft\Windows Defender\Features|PassiveRemediation'
    'M|Software\Policies\Microsoft\Windows Defender\Reporting|EnableDynamicSignatureDroppedEventReporting'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|QuickScanIncludeExclusions'
    'M|Software\Policies\Microsoft\Windows Defender\NIS|EnableConvertWarnToBlock'
    'M|Software\Policies\Microsoft\Windows Defender\NIS|AllowSwitchToAsyncInspection'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|DisablePackedExeScanning'
    'M|Software\Policies\Microsoft\Windows Defender\Scan|DisableHeuristics'
    'M|Software\Policies\Microsoft\Windows Defender\MpEngine|MpCloudBlockLevel'
    'M|SOFTWARE\Policies\Microsoft\Edge|PreventSmartScreenPromptOverride'
    'M|SOFTWARE\Policies\Microsoft\Edge|PreventSmartScreenPromptOverrideForFiles'
    'M|SOFTWARE\Policies\Microsoft\Edge|InPrivateModeAvailability'
    'M|SOFTWARE\Policies\Microsoft\Edge|BackgroundModeEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|DefaultPopupsSetting'
    'M|SOFTWARE\Policies\Microsoft\Edge|SyncDisabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|NetworkPredictionOptions'
    'M|SOFTWARE\Policies\Microsoft\Edge|SearchSuggestEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportAutofillFormData'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportBrowserSettings'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportCookies'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportExtensions'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportHistory'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportHomepage'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportOpenTabs'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportPaymentInfo'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportSavedPasswords'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportSearchEngine'
    'M|SOFTWARE\Policies\Microsoft\Edge|ImportShortcuts'
    'M|SOFTWARE\Policies\Microsoft\Edge|AutoplayAllowed'
    'M|SOFTWARE\Policies\Microsoft\Edge|DefaultWebUsbGuardSetting'
    'M|SOFTWARE\Policies\Microsoft\Edge|EnableMediaRouter'
    'M|SOFTWARE\Policies\Microsoft\Edge|DefaultWebBluetoothGuardSetting'
    'M|SOFTWARE\Policies\Microsoft\Edge|AutofillCreditCardEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|AutofillAddressEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|EnableOnlineRevocationChecks'
    'M|SOFTWARE\Policies\Microsoft\Edge|PersonalizationReportingEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|DefaultGeolocationSetting'
    'M|SOFTWARE\Policies\Microsoft\Edge|AllowDeletingBrowserHistory'
    'M|SOFTWARE\Policies\Microsoft\Edge|DeveloperToolsAvailability'
    'M|SOFTWARE\Policies\Microsoft\Edge|DownloadRestrictions'
    'M|SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist|1'
    'M|SOFTWARE\Policies\Microsoft\Edge|PasswordManagerEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|SitePerProcess'
    'M|SOFTWARE\Policies\Microsoft\Edge|AuthSchemes'
    'M|SOFTWARE\Policies\Microsoft\Edge|SmartScreenEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|SmartScreenPuaEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|PromptForDownloadLocation'
    'M|SOFTWARE\Policies\Microsoft\Edge|TrackingPrevention'
    'M|SOFTWARE\Policies\Microsoft\Edge|PaymentMethodQueryEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|AlternateErrorPagesEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|UserFeedbackAllowed'
    'M|SOFTWARE\Policies\Microsoft\Edge|EdgeCollectionsEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|ConfigureShare'
    'M|SOFTWARE\Policies\Microsoft\Edge|BrowserGuestModeEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|RelaunchNotification'
    'M|SOFTWARE\Policies\Microsoft\Edge|BuiltInDnsClientEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|QuicAllowed'
    'M|SOFTWARE\Policies\Microsoft\Edge|VisualSearchEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|HubsSidebarEnabled'
    'M|SOFTWARE\Policies\Microsoft\Edge|DefaultCookieSetting'
    'M|SOFTWARE\Policies\Microsoft\Edge|ConfigureFriendlyURLFormat'
    'M|SOFTWARE\Policies\Microsoft\Edge|ComposeInlineEnabled'
    'M|SOFTWARE\Policies\Mozilla\Firefox|SSLVersionMin'
    'M|SOFTWARE\Policies\Mozilla\Firefox|ExtensionUpdate'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableFormHistory'
    'M|SOFTWARE\Policies\Mozilla\Firefox|PasswordManagerEnabled'
    'M|SOFTWARE\Policies\Mozilla\Firefox\PopupBlocking|Default'
    'M|SOFTWARE\Policies\Mozilla\Firefox\PopupBlocking|Locked'
    'M|SOFTWARE\Policies\Mozilla\Firefox\InstallAddonsPermission|Default'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableTelemetry'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableDeveloperTools'
    'M|SOFTWARE\Policies\Mozilla\Firefox\Certificates|ImportEnterpriseRoots'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableForgetButton'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisablePrivateBrowsing'
    'M|SOFTWARE\Policies\Mozilla\Firefox|SearchSuggestEnabled'
    'M|SOFTWARE\Policies\Mozilla\Firefox\Permissions\Autoplay|Default'
    'M|SOFTWARE\Policies\Mozilla\Firefox|NetworkPrediction'
    'M|SOFTWARE\Policies\Mozilla\Firefox\EnableTrackingProtection|Fingerprinting'
    'M|SOFTWARE\Policies\Mozilla\Firefox\EnableTrackingProtection|Cryptomining'
    'M|SOFTWARE\Policies\Mozilla\Firefox\DisabledCiphers|TLS_RSA_WITH_3DES_EDE_CBC_SHA'
    'M|SOFTWARE\Policies\Mozilla\Firefox\UserMessaging|ExtensionRecommendations'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|Highlights'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|Locked'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|Pocket'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|Search'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|Snippets'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|SponsoredPocket'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|SponsoredTopSites'
    'M|SOFTWARE\Policies\Mozilla\Firefox\FirefoxHome|TopSites'
    'M|SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS|Enabled'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableFirefoxAccounts'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableFeedbackCommands'
    'M|SOFTWARE\Policies\Mozilla\Firefox\EncryptedMediaExtensions|Enabled'
    'M|SOFTWARE\Policies\Mozilla\Firefox\EncryptedMediaExtensions|Locked'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|Cache'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|Cookies'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|Downloads'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|FormData'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|History'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|Locked'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|OfflineApps'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|Sessions'
    'M|SOFTWARE\Policies\Mozilla\Firefox\SanitizeOnShutdown|SiteSettings'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisablePocket'
    'M|SOFTWARE\Policies\Mozilla\Firefox|DisableFirefoxStudies'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile|EnableFirewall'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile|EnableFirewall'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile|EnableFirewall'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile|EnableFirewall'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile|EnableFirewall'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile|EnableFirewall'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile|DefaultInboundAction'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile|DefaultInboundAction'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile|DefaultOutboundAction'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile|DefaultOutboundAction'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging|LogFileSize'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging|LogFileSize'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging|LogDroppedPackets'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging|LogDroppedPackets'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging|LogSuccessfulConnections'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging|LogSuccessfulConnections'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile|DefaultInboundAction'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile|DefaultInboundAction'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile|DefaultOutboundAction'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile|DefaultOutboundAction'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging|LogFileSize'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging|LogFileSize'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging|LogDroppedPackets'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging|LogDroppedPackets'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging|LogSuccessfulConnections'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging|LogSuccessfulConnections'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile|DefaultInboundAction'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile|DefaultInboundAction'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile|DefaultOutboundAction'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile|DefaultOutboundAction'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile|AllowLocalPolicyMerge'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile|AllowLocalIPsecPolicyMerge'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging|LogFileSize'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging|LogFileSize'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging|LogDroppedPackets'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging|LogDroppedPackets'
    'M|SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging|LogSuccessfulConnections'
    'M|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging|LogSuccessfulConnections'
    'U|Software\Policies\Microsoft\Office\16.0\access\security|blockcontentexecutionfrominternet'
    'U|Software\Policies\Microsoft\Office\16.0\access\security|NoTBPromptUnsignedAddin'
    'U|Software\Policies\Microsoft\Office\16.0\Access\Security|vbawarnings'
    'U|software\policies\microsoft\office\16.0\common\security|macroruntimescanscope'
    'U|Software\Policies\Microsoft\Office\16.0\common\security|DRMEncryptProperty'
    'U|software\policies\microsoft\office\16.0\common\portal|linkpublishingdisabled'
    'U|software\policies\microsoft\office\16.0\common\toolbars|noextensibilitycustomizationfromdocument'
    'U|Software\Policies\Microsoft\Office\16.0\Common\Security|UFIControls'
    'U|Software\Policies\Microsoft\Office\Common\Security|AutomationSecurity'
    'U|software\policies\microsoft\office\16.0\common\trustcenter|trustbar'
    'U|Software\Policies\Microsoft\Office\16.0\Common\Security|defaultencryption12'
    'U|Software\Policies\Microsoft\Office\16.0\Common\Security|OpenXMLEncryption'
    'U|software\policies\microsoft\office\16.0\common\security\trusted locations|allow user locations'
    'U|software\policies\microsoft\office\common\smart tag|neverloadmanifests'
    'U|SOFTWARE\Policies\Microsoft\vba\security|LoadControlsInForms'
    'M|SOFTWARE\Microsoft\Office\Common\COM Compatibility|COMMENT'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\trusted locations|AllowNetworkLocations'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security|vbawarnings'
    'U|software\policies\microsoft\office\16.0\excel\security\external content|disableddeserverlaunch'
    'U|software\policies\microsoft\office\16.0\excel\security\external content|disableddeserverlookup'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|DBaseFiles'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|DifandSylkFiles'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL2Macros'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL2Worksheets'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL3Macros'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL3Worksheets'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL4Macros'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL4Workbooks'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|XL4Worksheets'
    'U|software\policies\microsoft\office\16.0\excel\security\fileblock|xl95workbooks'
    'U|Software\Policies\Microsoft\office\16.0\excel\security\fileblock|XL9597WorkbooksandTemplates'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\fileblock|OpenInProtectedView'
    'U|software\policies\microsoft\office\16.0\excel\security\fileblock|htmlandxmlssfiles'
    'U|software\policies\microsoft\office\16.0\excel\options|extractdatadisableui'
    'U|software\policies\microsoft\office\16.0\excel\options\binaryoptions|fupdateext_78_1'
    'U|software\policies\microsoft\office\16.0\excel\internet|donotloadpictures'
    'U|software\policies\microsoft\office\16.0\excel\options|disableautorepublish'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Options|disableautorepublishwarning'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security|extensionhardening'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security|excelbypassencryptiedmacrosscan'
    'U|software\policies\microsoft\office\16.0\excel\security\filevalidation|enableonload'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security|webservicefunctionwarnings'
    'U|software\policies\microsoft\office\16.0\excel\security|blockcontentexecutionfrominternet'
    'U|software\policies\microsoft\office\16.0\excel\security|notbpromptunsignedaddin'
    'U|Software\Policies\Microsoft\Office\16.0\excel\security\external content|enableblockunsecurequeryfiles'
    'U|software\policies\microsoft\office\16.0\excel\security\protectedview|enabledatabasefileprotectedview'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security\ProtectedView|DisableInternetFilesInPV'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security\ProtectedView|DisableUnsafeLocationsInPV'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security\FileValidation|openinprotectedview'
    'U|Software\Policies\Microsoft\Office\16.0\Excel\Security\FileValidation|DisableEditFromPV'
    'U|software\policies\microsoft\office\16.0\excel\security\protectedview|DisableAttachmentsInPV'
    'M|Software\Policies\Microsoft\office\16.0\lync|enablesiphighsecuritymode'
    'M|Software\Policies\Microsoft\office\16.0\lync|disablehttpconnect'
    'U|software\policies\microsoft\office\16.0\outlook\rpc|enablerpcencryption'
    'U|software\policies\microsoft\office\16.0\outlook\security|publicfolderscript'
    'U|software\policies\microsoft\office\16.0\outlook\security|sharedfolderscript'
    'U|software\policies\microsoft\office\16.0\outlook\options\general|msgformat'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\Options\Mail|junkmailprotection'
    'U|software\policies\microsoft\office\16.0\outlook\security|allowactivexoneoffforms'
    'U|software\policies\microsoft\office\16.0\outlook|disallowattachmentcustomization'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\options\mail|Internet'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\security|publishtogaldisabled'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\Security|minenckey'
    'U|software\policies\microsoft\office\16.0\outlook\security|warnaboutinvalid'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\security|usecrlchasing'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\security|adminsecuritymode'
    'U|software\policies\microsoft\office\16.0\outlook\security|allowuserstolowerattachments'
    'U|Software\Policies\Microsoft\Office\16.0\outlook\security|ShowLevel1Attach'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\Security|FileExtensionsRemoveLevel1'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\Security|FileExtensionsRemoveLevel2'
    'U|Software\Policies\Microsoft\Office\16.0\outlook\security|EnableOneOffFormScripts'
    'U|software\policies\microsoft\office\16.0\outlook\security|promptoomcustomaction'
    'U|software\policies\microsoft\office\16.0\outlook\security|promptoomaddressbookaccess'
    'U|Software\Policies\Microsoft\Office\16.0\outlook\security|PromptOOMFormulaAccess'
    'U|software\policies\microsoft\office\16.0\outlook\security|promptoomsaveas'
    'U|software\policies\microsoft\office\16.0\outlook\security|promptoomaddressinformationaccess'
    'U|software\policies\microsoft\office\16.0\outlook\security|promptoommeetingtaskrequestresponse'
    'U|software\policies\microsoft\office\16.0\outlook\security|promptoomsend'
    'U|Software\Policies\Microsoft\Office\16.0\outlook\options\mail|JunkMailEnableLinks'
    'U|software\policies\microsoft\office\16.0\outlook\security|level'
    'U|software\policies\microsoft\office\16.0\ms project\security\trusted locations|allownetworklocations'
    'U|software\policies\Microsoft\office\16.0\ms project\security|notbpromptunsignedaddin'
    'U|Software\Policies\Microsoft\Office\16.0\Project\Security|vbawarnings'
    'U|software\policies\microsoft\office\16.0\powerpoint\security|vbawarnings'
    'U|Software\Policies\Microsoft\Office\16.0\Outlook\Security|runprograms'
    'U|software\policies\microsoft\office\16.0\powerpoint\security\fileblock|binaryfiles'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\security\fileblock|OpenInProtectedView'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\Security|PowerPointBypassEncryptedMacroScan'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\security\filevalidation|EnableOnLoad'
    'U|Software\Policies\Microsoft\Office\16.0\powerpoint\security|blockcontentexecutionfrominternet'
    'U|software\policies\Microsoft\office\16.0\powerpoint\security|notbpromptunsignedaddin'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\security\protectedview|DisableInternetFilesInPV'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\security\protectedview|DisableAttachmentsInPV'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\security\protectedview|DisableUnsafeLocationsInPV'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\Security\FileValidation|openinprotectedview'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\Security\FileValidation|DisableEditFromPV'
    'U|Software\Policies\Microsoft\Office\16.0\PowerPoint\security\trusted locations|AllowNetworkLocations'
    'U|software\policies\microsoft\office\common\security|automationsecuritypublisher'
    'U|software\policies\microsoft\office\16.0\publisher\security|notbpromptunsignedaddin'
    'U|Software\Policies\Microsoft\Office\16.0\Publisher\Security|vbawarnings'
    'U|Software\Policies\Microsoft\Office\16.0\Visio\Security|vbawarnings'
    'U|software\policies\microsoft\office\16.0\visio\security\trusted locations|allownetworklocations'
    'U|software\policies\microsoft\office\16.0\visio\security|notbpromptunsignedaddin'
    'U|Software\Policies\Microsoft\Office\16.0\visio\security\fileblock|visio2000files'
    'U|Software\Policies\Microsoft\Office\16.0\visio\security\fileblock|visio2003files'
    'U|Software\Policies\Microsoft\Office\16.0\visio\security\fileblock|visio50andearlierfiles'
    'U|software\policies\microsoft\office\16.0\visio\security|blockcontentexecutionfrominternet'
    'U|software\policies\microsoft\office\16.0\word\security|notbpromptunsignedaddin'
    'U|Software\Policies\Microsoft\Office\16.0\Word\Security|WordBypassEncryptedMacroScan'
    'U|Software\Policies\Microsoft\Office\16.0\Word\Security\ProtectedView|DisableInternetFilesInPV'
    'U|Software\Policies\Microsoft\Office\16.0\Word\Security\ProtectedView|DisableUnsafeLocationsInPV'
    'U|Software\Policies\Microsoft\Office\16.0\Word\Security\FileValidation|openinprotectedview'
    'U|Software\Policies\Microsoft\Office\16.0\Word\Security\FileValidation|DisableEditFromPV'
    'U|software\policies\microsoft\office\16.0\word\security\protectedview|disableattachmentsinpv'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|OpenInProtectedView'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|Word2Files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|Word2000Files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|word2003files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|word2007files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|word60files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|word95files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|word97files'
    'U|Software\Policies\Microsoft\Office\16.0\word\security\fileblock|wordxpfiles'
    'U|Software\Policies\Microsoft\Office\16.0\word\security|blockcontentexecutionfrominternet'
    'U|software\policies\microsoft\office\16.0\word\security\trusted locations|allownetworklocations'
    'U|Software\Policies\Microsoft\Office\16.0\Word\Security|vbawarnings'
    'U|software\policies\microsoft\office\16.0\word\security\filevalidation|enableonload'
    'M|SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|SMB1'
    'M|SYSTEM\CurrentControlSet\Services\mrxsmb10|Start'
    'M|SOFTWARE\Policies\Microsoft\Windows\Personalization|NoLockScreenSlideshow'
    'M|SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest|UseLogonCredential'
    'M|SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters|DisableIPSourceRouting'
    'M|SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|DisableIPSourceRouting'
    'M|SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|EnableICMPRedirect'
    'M|SYSTEM\CurrentControlSet\Services\Netbt\Parameters|NoNameReleaseOnDemand'
    'M|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation|AllowInsecureGuestAuth'
    'M|SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths|\\*\NETLOGON'
    'M|SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths|\\*\SYSVOL'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit|ProcessCreationIncludeCmdLine_Enabled'
    'M|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|EnableVirtualizationBasedSecurity'
    'M|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|RequirePlatformSecurityFeatures'
    'M|SYSTEM\CurrentControlSet\Policies\EarlyLaunch|DriverLoadPolicy'
    'M|SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}|NoGPOListChanges'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Printers|DisableWebPnPDownload'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Printers|DisableHTTPPrinting'
    'M|SOFTWARE\Policies\Microsoft\Windows\System|DontDisplayNetworkSelectionUI'
    'M|SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51|DCSettingIndex'
    'M|SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51|ACSettingIndex'
    'M|SOFTWARE\Policies\Microsoft\Windows\AppCompat|DisableInventory'
    'M|SOFTWARE\Policies\Microsoft\Windows\Explorer|NoAutoplayfornonVolume'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoAutorun'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer|NoDriveTypeAutoRun'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI|EnumerateAdministrators'
    'M|SOFTWARE\Policies\Microsoft\Windows\DataCollection|AllowTelemetry'
    'M|SOFTWARE\Policies\Microsoft\Windows\EventLog\Application|MaxSize'
    'M|SOFTWARE\Policies\Microsoft\Windows\EventLog\Security|MaxSize'
    'M|SOFTWARE\Policies\Microsoft\Windows\EventLog\System|MaxSize'
    'M|SOFTWARE\Policies\Microsoft\Windows\System|EnableSmartScreen'
    'M|SOFTWARE\Policies\Microsoft\Windows\Explorer|NoDataExecutionPrevention'
    'M|SOFTWARE\Policies\Microsoft\Windows\Explorer|NoHeapTerminationOnCorruption'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|PreXPSP2ShellProtocolBehavior'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|DisablePasswordSaving'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fDisableCdm'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fPromptForPassword'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fEncryptRPCTraffic'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|MinEncryptionLevel'
    'M|SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds|DisableEnclosureDownload'
    'M|SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds|AllowBasicAuthInClear'
    'M|SOFTWARE\Policies\Microsoft\Windows\Windows Search|AllowIndexingEncryptedStoresOrItems'
    'M|SOFTWARE\Policies\Microsoft\Windows\Installer|EnableUserControl'
    'M|SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated'
    'M|SOFTWARE\Policies\Microsoft\Windows\Installer|SafeForScripting'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|DisableAutomaticRestartSignOn'
    'M|SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging'
    'M|SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowBasic'
    'M|SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowUnencryptedTraffic'
    'M|SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowDigest'
    'M|SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowBasic'
    'M|SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowUnencryptedTraffic'
    'M|SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|DisableRunAs'
    'M|SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LDAPServerIntegrity'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RefusePasswordChange'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|LimitBlankPasswordUse'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|SCENoApplyLegacyAuditPolicy'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RequireSignOrSeal'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|SealSecureChannel'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|SignSecureChannel'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|DisablePasswordChange'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|MaximumPasswordAge'
    'M|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RequireStrongKey'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|InactivityTimeoutSecs'
    'M|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|scremoveoption'
    'M|SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|RequireSecuritySignature'
    'M|SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|EnableSecuritySignature'
    'M|SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|EnablePlainTextPassword'
    'M|SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RequireSecuritySignature'
    'M|SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|EnableSecuritySignature'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymousSAM'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymous'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|EveryoneIncludesAnonymous'
    'M|SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RestrictNullSessAccess'
    'M|SYSTEM\CurrentControlSet\Control\LSA|UseMachineId'
    'M|SYSTEM\CurrentControlSet\Control\LSA\MSV1_0|allownullsessionfallback'
    'M|SYSTEM\CurrentControlSet\Control\LSA\pku2u|AllowOnlineID'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters|SupportedEncryptionTypes'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|NoLMHash'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel'
    'M|SYSTEM\CurrentControlSet\Services\LDAP|LDAPClientIntegrity'
    'M|SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0|NTLMMinClientSec'
    'M|SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0|NTLMMinServerSec'
    'M|SOFTWARE\Policies\Microsoft\Cryptography|ForceKeyProtection'
    'M|SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy|Enabled'
    'M|SYSTEM\CurrentControlSet\Control\Session Manager|ProtectionMode'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|FilterAdministratorToken'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableUIADesktopToggle'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorAdmin'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorUser'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableInstallerDetection'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableSecureUIAPaths'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableVirtualization'
    'U|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments|SaveZoneInformation'
    'U|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoPreviewPane'
    'U|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoReadingPane'
    'M|SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription|EnableTranscripting'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LocalAccountTokenFilterPolicy'
    'M|SOFTWARE\Policies\Microsoft\Windows\System|EnumerateLocalUsers'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Rpc|RestrictRemoteClients'
    'M|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|CachedLogonsCount'
    'M|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|LsaCfgFlags'
    'M|SYSTEM\CurrentControlSet\Control\Lsa|RestrictRemoteSAM'
    'M|SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation|AllowProtectedCreds'
    'M|SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization|DODownloadMode'
    'M|SYSTEM\CurrentControlSet\Services\Kdc|StrongCertificateBindingEnforcement'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LegalNoticeCaption'
    'M|SOFTWARE\Policies\Microsoft\FVE|UseAdvancedStartup'
    'M|SOFTWARE\Policies\Microsoft\FVE|UseTPMPIN'
    'M|Software\Policies\Microsoft\FVE|MinimumPIN'
    'M|SYSTEM\CurrentControlSet\Control\Session Manager\kernel|DisableExceptionChainValidation'
    'M|SOFTWARE\Microsoft\PolicyManager\current\device\Connectivity|AllowBluetooth'
    'M|SOFTWARE\Policies\Microsoft\Windows\Personalization|NoLockScreenCamera'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam|Value'
    'M|SOFTWARE\Classes\batfile\shell\runasuser|SuppressionPolicy'
    'M|SOFTWARE\Classes\cmdfile\shell\runasuser|SuppressionPolicy'
    'M|SOFTWARE\Classes\exefile\shell\runasuser|SuppressionPolicy'
    'M|SOFTWARE\Classes\mscfile\shell\runasuser|SuppressionPolicy'
    'M|SOFTWARE\Policies\Microsoft\Windows\Network Connections|NC_ShowSharedAccessUI'
    'M|SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy|fMinimizeConnections'
    'M|SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy|fBlockNonDomain'
    'M|SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config|AutoConnectAllowedOEM'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoWebServices'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters|DevicePKInitEnabled'
    'M|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fAllowToGetHelp'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|MSAOptional'
    'M|SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures|EnhancedAntiSpoofing'
    'M|SOFTWARE\Policies\Microsoft\Windows\CloudContent|DisableWindowsConsumerFeatures'
    'M|SOFTWARE\Policies\Microsoft\Windows\DataCollection|LimitEnhancedDiagnosticDataWindowsAnalytics'
    'M|SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config|DODownloadMode'
    'M|SOFTWARE\Policies\Microsoft\Windows\System|ShellSmartScreenLevel'
    'M|SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter|PreventOverride'
    'M|SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter|PreventOverrideAppRepUnknown'
    'M|SOFTWARE\Policies\Microsoft\MicrosoftEdge\Internet Settings|PreventCertErrorOverrides'
    'M|SOFTWARE\Policies\Microsoft\MicrosoftEdge\Main|FormSuggest Passwords'
    'M|SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter|EnabledV9'
    'M|SOFTWARE\Policies\Microsoft\Windows\GameDVR|AllowGameDVR'
    'M|SOFTWARE\Policies\Microsoft\PassportForWork|RequireSecurityDevice'
    'M|SOFTWARE\Policies\Microsoft\PassportForWork\PINComplexity|MinimumPINLength'
    'M|SOFTWARE\Policies\Microsoft\Windows\AppPrivacy|LetAppsActivateWithVoiceAboveLock'
    'M|SOFTWARE\Policies\Microsoft\Windows\AppPrivacy|LetAppsActivateWithVoice'
    'M|Software\Policies\Microsoft\Windows\System|AllowDomainPINLogon'
    'M|Software\Policies\Microsoft\WindowsInkWorkspace|AllowWindowsInkWorkspace'
    'U|SOFTWARE\Policies\Microsoft\Windows\CloudContent|DisableThirdPartySuggestions'
    'M|Software\Policies\Microsoft\Windows\Kernel DMA Protection|DeviceEnumerationPolicy'
    'U|SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications|NoToastApplicationNotificationOnLockScreen'
    'M|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|HypervisorEnforcedCodeIntegrity'
    'M|SOFTWARE\Policies\Microsoft\MicrosoftAccount|DisableUserAuth'
)
# END STIG-REGISTRY
$stig = Invoke-Section 'stig' {
    $machine = @(); $userPaths = @()
    foreach ($line in $stigRegistryList) {
        Step-Spinner 'Collecting DISA STIG registry values'
        $parts = $line.Split('|')
        if ($parts[0] -eq 'U') { $userPaths += , $parts; continue }
        $v = Get-RegValue ('HKLM:\' + $parts[1]) $parts[2]
        if ($null -ne $v) { $machine += [ordered]@{ k = $parts[1]; n = $parts[2]; v = $(if ($v -is [array]) { ($v -join ',') } else { $v }) } }
        # Brave reads the Chromium policies under its own key: the Chrome rules are read there too.
        if ($parts[0] -eq 'M' -and $parts[1] -like 'Software\Policies\Google\Chrome*') {
            $bk = 'Software\Policies\BraveSoftware\Brave' + $parts[1].Substring('Software\Policies\Google\Chrome'.Length)
            $bv = Get-RegValue ('HKLM:\' + $bk) $parts[2]
            if ($null -ne $bv) { $machine += [ordered]@{ k = $bk; n = $parts[2]; v = $(if ($bv -is [array]) { ($bv -join ',') } else { $bv }) } }
        }
    }
    # Brave's own policies (Brave Group Policy documentation).
    foreach ($bn in @('TorDisabled', 'BraveRewardsDisabled', 'BraveWalletDisabled')) {
        $bv = Get-RegValue 'HKLM:\Software\Policies\BraveSoftware\Brave' $bn
        if ($null -ne $bv) { $machine += [ordered]@{ k = 'Software\Policies\BraveSoftware\Brave'; n = $bn; v = $bv } }
    }
    $users = @()
    foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $vals = @()
        foreach ($parts in $userPaths) {
            $v = Get-RegValue ("Registry::HKEY_USERS\$($hive.PSChildName)\" + $parts[1]) $parts[2]
            if ($null -ne $v) { $vals += [ordered]@{ k = $parts[1]; n = $parts[2]; v = $(if ($v -is [array]) { ($v -join ',') } else { $v }) } }
        }
        $users += [ordered]@{ sid = $hive.PSChildName; values = $vals }
    }
    [ordered]@{
        products = [ordered]@{
            edge    = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Edge') -or (Test-Path -LiteralPath "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"))
            chrome  = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Google\Chrome'))
            firefox = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Mozilla\Mozilla Firefox') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'))
            office  = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot'))
            adobereader = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Adobe\Acrobat Reader\DC') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Adobe\Acrobat Reader\DC'))
            adobepro    = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Adobe\Adobe Acrobat\DC') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Adobe\Adobe Acrobat\DC'))
            brave   = [bool]((Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\brave.exe') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave') -or (Test-Path -LiteralPath "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe"))
        }
        machine  = $machine
        users    = $users
    }
}
# ------------------------------------------------------------------ write
$hostName =if ($hostInfo) { $hostInfo.name } else { "$env:COMPUTERNAME" }
$now = (Get-Date).ToUniversalTime()
$snapshot = [ordered]@{
    meta                 = [ordered]@{
        tool             = 'HostBadger'
        kind             = 'host'
        computerName     = "$env:COMPUTERNAME"
        schemaVersion    = $script:SchemaVersion
        collectorVersion = $script:CollectorVersion
        collectedAtUtc   = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        collectedBy      = "$([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
        runningAsSystem  = $isSystem
        runningAsAdmin   = $isAdmin
        psVersion        = "$($PSVersionTable.PSVersion)"
        options          = [ordered]@{ skipAcl = [bool]$SkipAcl; checkUpdates = [bool]$CheckUpdates; namedPipes = [bool]$NamedPipes; encryption = $(if ($script:EncCert) { 'certificate' } elseif ($EncryptPassword) { 'password' } else { 'none' }) }
        # ToArray(): @() over a List inside a hashtable throws "Argument types do not match".
        sectionsCollected = $script:Sections.ToArray()
        collectionErrors = $script:Errors.ToArray()
        sectionSeconds   = $script:SectionSeconds
    }
    host                 = $hostInfo
    patches              = $patches
    defender             = $defender
    bitlocker            = $bitlocker
    boot                 = $boot
    credentialProtection = $credProt
    network              = $network
    remoteAccess         = $remote
    localAccounts        = $accounts
    laps                 = $laps
    uac                  = $uac
    powershell           = $psLogging
    audit                = $audit
    securityPolicy       = $secPolicy
    hardening            = $hardening
    stig                 = $stig
    software             = @($software | Where-Object { $_ })
    sqlServer            = @($sqlServer | Where-Object { $_ })
    appx                 = @($appx | Where-Object { $_ })
    updatesPending       = $updatesPending
    # A section that returns an empty list hands back $null, and @($null) would be one empty entry.
    services             = @($services | Where-Object { $_ })
    drivers              = $drivers
    scheduledTasks       = @($tasks | Where-Object { $_ })
    autoruns             = @($autoruns | Where-Object { $_ })
    writablePaths        = $writablePaths
    credentialExposure   = $credExposure
    persistence          = $persistence
    loadPoints           = $loadPoints
    tamper               = $tamper
    localGroups          = $localGroups
    shares               = @($shares | Where-Object { $_ })
    dns                  = $dns
    surface              = $surface
    certificates         = $certificates
    wifi                 = @($wifi | Where-Object { $_ })
    browserExtensions    = $browserExtensions
    eventIndicators      = $eventInd
    adcs                 = $adcs
}

if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$base = Join-Path $OutDir ("hostsnapshot_{0}_{1}" -f ($hostName -replace '[^\w\-]', '_'), $now.ToString('yyyyMMddHHmmss'))
$json = $snapshot | ConvertTo-Json -Depth 10
# Windows PowerShell 5.1 writes an empty array inside a hashtable as {}. Every empty object in this
# snapshot is really an empty list, so we put the brackets back.
$json = [regex]::Replace($json, '(?<=[^\\]"):\s*\{\s*\}', ': []')
# A conditional that can produce an empty array in one branch (...$(if (cond) { @(...) } else { @() })...)
# can come out of ConvertTo-Json as a bare null instead of [], even on PowerShell 7, once it sits deep
# enough inside a large nested structure. Harmless for the analyzer (every reader of these fields
# wraps with @(... | Where-Object { $_ })), but it should read as an empty array like every other list
# field in the schema, not as null. Scoped by field name: other fields use null on purpose (for
# example startableBy, where null means "could not be determined", not "nobody").
foreach ($arrayField in 'writableBy', 'ancestorControl', 'permissions') {
    $json = [regex]::Replace($json, "`"$arrayField`":\s*null", "`"$arrayField`": []")
}
if ($EncryptPassword -or $script:EncCert) {
    # Encrypted: the zip is built in memory and only the .hbx reaches the disk.
    Step-Spinner 'Encrypting the snapshot'
    Add-Type -AssemblyName System.IO.Compression
    $zipStream = New-Object System.IO.MemoryStream
    $archive = New-Object System.IO.Compression.ZipArchive -ArgumentList $zipStream, ([System.IO.Compression.ZipArchiveMode]::Create), $true
    $entry = $archive.CreateEntry("$(Split-Path -Leaf $base).json", [System.IO.Compression.CompressionLevel]::Optimal)
    $writer = New-Object System.IO.StreamWriter -ArgumentList $entry.Open(), (New-Object System.Text.UTF8Encoding($false))
    $writer.Write($json); $writer.Dispose(); $archive.Dispose()
    $sealed = Protect-SnapshotBytes -Data $zipStream.ToArray() -Password $EncryptPassword -Certificate $script:EncCert
    [System.IO.File]::WriteAllBytes("$base.hbx", $sealed)
    $outPath = "$base.hbx"
}
else {
    [System.IO.File]::WriteAllText("$base.json", $json, (New-Object System.Text.UTF8Encoding($false)))
    $outPath = "$base.json"
    if (-not $NoZip) {
        try {
            Step-Spinner 'Compressing the snapshot'
            Compress-Archive -LiteralPath "$base.json" -DestinationPath "$base.zip" -Force
            Remove-Item -LiteralPath "$base.json"
            $outPath = "$base.zip"
        }
        catch { Stop-Spinner; Write-Warning "Compression failed ($($_.Exception.Message)); the JSON is kept." }
    }
}
Stop-Spinner
$slowest = @($script:SectionSeconds.GetEnumerator() | Where-Object { $_.Value -ge 2 } | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key) $($_.Value) s" })
if ($slowest.Count -gt 0) { Write-Host "Slowest sections: $($slowest -join ', ')" }
Write-Host "Sections: $($script:Sections.Count) collected, $($script:Errors.Count) error(s)."
Write-Host "Snapshot: $outPath"
