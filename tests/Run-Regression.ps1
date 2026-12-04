<#
.SYNOPSIS
    HostBadger regression: builds the synthetic fleet, analyzes it and checks
    exact finding counts, the "not evaluated" rule, roles, exceptions,
    comparison, JSON Lines, zip input and the safety review. Exit 1 on any
    failure. Run it on Windows PowerShell 5.1 and PowerShell 7.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'lib\Common.ps1')
. (Join-Path $root 'lib\Checks.ps1')
. (Join-Path $root 'lib\AI.ps1')
. (Join-Path $root 'lib\Remediation.ps1')
. (Join-Path $root 'lib\Reporting.ps1')

$script:pass = 0; $script:fail = 0
function Assert-True([bool]$Cond, [string]$What) {
    if ($Cond) { $script:pass++ } else { $script:fail++; Write-Host "FAIL $What" -ForegroundColor Red }
}
function Assert-Equal($Actual, $Expected, [string]$What) {
    if ("$Actual" -ceq "$Expected") { $script:pass++ } else { $script:fail++; Write-Host "FAIL $What`n   expected: $Expected`n   actual  : $Actual" -ForegroundColor Red }
}

# No test may reach the real Gemini, whatever goes wrong (a launcher test whose typed answers slipped
# once sent the synthetic fleet to Google with the developer's key): a fake key, and the AI endpoint
# on a local port where nothing listens. The tests that use the mock endpoint put this back after.
$savedGeminiKey = $env:GEMINI_API_KEY; $savedGeminiBase = $env:HOSTBADGER_GEMINI_BASEURL
$env:GEMINI_API_KEY = 'regression-fake-key'
# The guided menu's saved progress is off in every test but the one that checks it: a test that stopped
# halfway must not leave a "resume?" question that shifts the typed answers of the next one.
$env:HOSTBADGER_NO_RESUME = '1'
$savedNoSpinner = $env:HOSTBADGER_NO_SPINNER; $env:HOSTBADGER_NO_SPINNER = '1'
$script:NoGemini = 'http://127.0.0.1:9'
$env:HOSTBADGER_GEMINI_BASEURL = $script:NoGemini
# Every test writes under $work: the project folder must not gain a report or an AI file.
$rootFilesBefore = @(Get-ChildItem -LiteralPath (Split-Path $PSScriptRoot -Parent) -File | ForEach-Object { $_.Name })
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("hostbadger_regression_{0}" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work -Force | Out-Null
$fleet = Join-Path $work 'fleet'
foreach ($sc in 'weak', 'hardened', 'laptop', 'dc', 'partial') {
    & (Join-Path $PSScriptRoot 'New-SyntheticHostSnapshot.ps1') -Scenario $sc -OutFile (Join-Path $fleet "hostsnapshot_$sc.json") 6>$null | Out-Null
}
$config = @{ AllowedAdmins = @(); MaxPatchAgeDays = 45; MaxSignatureAgeDays = 7; SupportWarningDays = 90; MaxCachedLogonsWorkstation = 4; MaxCachedLogonsServer = 1; MinSecurityLogKB = 196608; ExpectedEdr = @(); ExtraEdrServices = @(); DormantAccountDays = 180 }

function Invoke-One([string]$File, [hashtable]$Cfg = $config) { return Invoke-HostChecks -Snapshot (Import-HostSnapshot $File) -Config $Cfg }
function Has($Result, [string]$Type, [string]$Object = '', [string]$Severity = '') {
    return @($Result.Findings | Where-Object { $_.Type -eq $Type -and (-not $Object -or $_.Object -eq $Object) -and (-not $Severity -or $_.Severity -eq $Severity) }).Count -gt 0
}

# ------------------------------------------------------------------ per host
$weak = Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json')
$hard = Invoke-One (Join-Path $fleet 'hostsnapshot_hardened.json')
$lap = Invoke-One (Join-Path $fleet 'hostsnapshot_laptop.json')
$dc = Invoke-One (Join-Path $fleet 'hostsnapshot_dc.json')
$part = Invoke-One (Join-Path $fleet 'hostsnapshot_partial.json')

Assert-Equal @($weak.Findings).Count 341 'weak: total findings'
Assert-Equal @($hard.Findings).Count 3 'hardened: total findings'
Assert-Equal @($lap.Findings).Count 22 'laptop: total findings'
Assert-Equal @($dc.Findings).Count 35 'dc: total findings'
Assert-Equal @($part.Findings).Count 3 'partial: total findings'
$all = @($weak.Findings) + @($hard.Findings) + @($lap.Findings) + @($dc.Findings) + @($part.Findings)
Assert-Equal ((@('Critical', 'High', 'Medium', 'Low') | ForEach-Object { $s = $_; @($all | Where-Object { $_.Severity -eq $s }).Count }) -join '/') '2/101/157/144' 'fleet: severity split'
# A date in a finding is the date the snapshot holds, never the one this engine formats: ConvertFrom-Json
# turns an ISO string into a DateTime on PowerShell 7 and leaves it a string on 5.1, so interpolating
# the value as it comes wrote "09/28/2026 23:41:00" on one engine and "2026-09-28T23:41:00Z" on the
# other - the same snapshot gave two different reports (ConvertTo-UtcText, ConvertTo-EolDateText).
Assert-Equal (@($all | Where-Object { "$($_.Detail) $($_.Object) $($_.Found) $($_.Expected)" -match '\b\d{1,2}/\d{1,2}/\d{4}\b' } | ForEach-Object { "$($_.Type): $($_.Detail)" } | Select-Object -First 3) -join ' | ') '' 'findings quote the dates of the snapshot, never a date this engine formatted'
# A STIG value no policy sets, with the setting in effect compliant (the weak host's firewall profiles are on): still a finding, at Low.
$effFw = @($weak.Findings | Where-Object { $_.Type -eq 'stig_firewall' -and $_.Found -like 'not configured (in effect:*' })
Assert-True ($effFw.Count -eq 3 -and @($effFw | Where-Object { $_.Severity -ne 'Low' }).Count -eq 0 -and $effFw[0].Detail -match 'setting in effect is compliant') 'STIG: a rule no policy sets but compliant in effect is a Low finding that says so'
# The score measures exposure: DISA STIG, the Brave policy gaps and NoScore findings stay out of it.
$mkF = { param($ty, $sv, $cat, $ns) [PSCustomObject]@{ Type = $ty; Severity = $sv; Category = $cat; NoScore = $ns } }
Assert-Equal (Get-HostScore @((& $mkF 'stig_defender' 'High' 'DISA STIG' $false), (& $mkF 'brave_policy_gaps' 'Medium' 'System Hardening' $false), (& $mkF 'kev_software_match' 'Medium' 'Software' $true))).Score 100 'score: STIG rules, Brave policy gaps and findings counted elsewhere do not lower it'
Assert-Equal (Get-HostScore @((& $mkF 'kev_software_match' 'Low' 'Software' $false))).Score 99 'score: a KEV match not judged by version still counts'
Assert-Equal (Get-HostScore @(1..15 | ForEach-Object { & $mkF "low_check_$_" 'Low' 'System Hardening' $false })).Score 90 'score: the Low checks add 10 at most'
Assert-True (Has $weak 'webclient_webdav_enabled' 'service: WebClient') 'host: the WebClient (WebDAV) service enabled is a coercion/relay finding'
Assert-True (Has $weak 'wpad_not_disabled' 'WPAD auto-discovery') 'host: WPAD not disabled is an NTLM-capture finding'
# edr_expected_missing only exists when the operator names the EDR every host should run.
$cfgEdr = $config.Clone(); $cfgEdr['ExpectedEdr'] = @('SentinelOne')
$edrExpected = Invoke-One (Join-Path $fleet 'hostsnapshot_hardened.json') $cfgEdr
$allWithConfig = @($all) + @($edrExpected.Findings)
# Server 2016 and Server 2025 are not in the five-host fleet; generate one of each (in a separate
# folder, so the fleet analysis still sees five hosts) to exercise the stig_server2016 /
# stig_server2025 checks (and that they quote their own benchmark).
$extra = Join-Path $work 'extra'
foreach ($sc in 'dc2016', 'srv2025') {
    & (Join-Path $PSScriptRoot 'New-SyntheticHostSnapshot.ps1') -Scenario $sc -OutFile (Join-Path $extra "hostsnapshot_$sc.json") 6>$null | Out-Null
}
$dc2016 = Invoke-One (Join-Path $extra 'hostsnapshot_dc2016.json')
$srv2025 = Invoke-One (Join-Path $extra 'hostsnapshot_srv2025.json')
$allWithConfig = @($allWithConfig) + @($dc2016.Findings) + @($srv2025.Findings)
Assert-True (@($dc2016.Findings | Where-Object { $_.Type -eq 'stig_server2016' -and $_.Object -match '^WN16-DC V-' }).Count -eq 2) 'STIG: a Server 2016 domain controller gets the 2016 DC rules'
Assert-True (@($srv2025.Findings | Where-Object { $_.Type -eq 'stig_server2025' -and $_.Object -match '^WN25-MS V-' }).Count -eq 2) 'STIG: a Server 2025 member server gets the 2025 MS rules'
# Script file types, download tools blocked outbound, programs from USB (AtlantHarden gap analysis).
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -eq 'script_files_execute_on_open' }) | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Found)" }) -join ';') 'file type: .js|Medium|JSFile;file type: .vbs|Medium|VBSFile;file type: .hta|Medium|htafile' 'script types: .js, .vbs and .hta run on a double click (.ps1 opens in Notepad and is not listed)'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'lolbin_outbound_not_blocked' -and $_.Detail -match '^7 of 7 tools have no outbound block rule' }).Count -eq 1 -and @($weak.Findings | Where-Object { $_.Type -eq 'removable_media_execute_allowed' -and $_.Found -eq 'not configured' }).Count -eq 1 -and @($hard.Findings | Where-Object { $_.Type -in 'script_files_execute_on_open', 'lolbin_outbound_not_blocked', 'removable_media_execute_allowed' }).Count -eq 0) 'LOLBins and removable media: flagged on the weak host, clean on the hardened one'
$wshOff = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $wshOff.hardening.scriptHostEnabled = 0
Assert-Equal ((@((Invoke-HostChecks -Snapshot $wshOff -Config $config).Findings | Where-Object { $_.Type -eq 'script_files_execute_on_open' }) | ForEach-Object { $_.Object }) -join ',') 'file type: .hta' 'script types: with Windows Script Host disabled only .hta (mshta) is left'
$oldSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); foreach ($f in 'fileAssociations', 'lolbinOutboundBlocks', 'removableStorage') { $oldSnap.hardening.PSObject.Properties.Remove($f) }
Assert-Equal @((Invoke-HostChecks -Snapshot $oldSnap -Config $config).Findings | Where-Object { $_.Type -in 'script_files_execute_on_open', 'lolbin_outbound_not_blocked', 'removable_media_execute_allowed' }).Count 0 'a snapshot from before these fields is not judged on them'
$jsFix = @(Get-RemediationActions -Finding @($weak.Findings | Where-Object { $_.Object -eq 'file type: .js' })[0] -Role 'workstation' -Config $config)
Assert-True ($jsFix.Count -eq 1 -and $jsFix[0].Path -eq 'HKLM:\SOFTWARE\Classes\.js' -and $jsFix[0].Name -eq '(default)' -and $jsFix[0].Value -eq 'txtfile') 'script types: the fix opens the extension as text (default value txtfile)'
# Bloatware: Store apps installed or provisioned, and antivirus trials, from a curated list.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'bloatware_installed' -and $_.Detail -eq 'King games (Candy Crush...) (installed); Microsoft Solitaire Collection (provisioned for new users).' -and $_.Severity -eq 'Low' }).Count -eq 1 -and @($hard.Findings | Where-Object { $_.Type -eq 'bloatware_installed' }).Count -eq 0) 'bloatware: listed with where it is (installed, provisioned), Calculator and Photos left alone'
$noAppx = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $noAppx.meta.sectionsCollected = @($noAppx.meta.sectionsCollected | Where-Object { $_ -ne 'appx' })
Assert-True (@((Invoke-HostChecks -Snapshot $noAppx -Config $config).NotEvaluated | Where-Object { $_.Type -eq 'bloatware_installed' -and $_.Reason -match "section 'appx' not in the snapshot" }).Count -eq 1) 'bloatware: a snapshot without the Store app list says so (not evaluated), never clean'
# Bloatware and telemetry as information (Get-PrivacyStatus): the same functions as the two checks.
$prWeak = Get-PrivacyStatus -Snapshot (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')) -NotEvaluated @() -PolicyOff @()
$prHard = Get-PrivacyStatus -Snapshot (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')) -NotEvaluated @() -PolicyOff @()
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'telemetry_active' -and $_.Severity -eq 'Low' -and $_.Found -match 'AllowTelemetry not set' }).Count -eq 1 -and @($hard.Findings | Where-Object { $_.Type -eq 'telemetry_active' }).Count -eq 0) 'telemetry: no policy and DiagTrack running is a finding, required level with the service gone is not'
Assert-Equal "$($prWeak.Bloatware.State)/$($prWeak.Bloatware.Count)/$($prWeak.Telemetry.State)/$($prHard.Bloatware.State)/$($prHard.Telemetry.State)" 'found/2/active/none/off' 'privacy status: weak host has bloatware and active telemetry, hardened host neither'
$prOff = Get-PrivacyStatus -Snapshot (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')) -NotEvaluated @() -PolicyOff @('bloatware_installed', 'telemetry_active')
$prOld = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $prOld.hardening.PSObject.Properties.Remove('allowTelemetry')
Assert-Equal "$($prOff.Bloatware.State)/$($prOff.Telemetry.State)/$((Get-PrivacyStatus -Snapshot $prOld -NotEvaluated @() -PolicyOff @()).Telemetry.State)" 'unknown/unknown/unknown' 'privacy status: a check turned off by the policy, or a snapshot without the field, is not judged, never clean'
$prLim = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $prLim.hardening.allowTelemetry = 1
Assert-True ((Get-TelemetryState $prLim).State -eq 'limited' -and @((Invoke-HostChecks -Snapshot $prLim -Config $config).Findings | Where-Object { $_.Type -eq 'telemetry_active' }).Count -eq 0) 'telemetry: required level with the service running is shown as limited and is not a finding'
# Adobe Acrobat Reader DC STIG (V2R1): two rules not configured on the Server 2025 host, which has Reader.
Assert-Equal ((@($srv2025.Findings | Where-Object { $_.Type -eq 'stig_adobe' }) | ForEach-Object { $_.Object }) -join ';') 'ARDC V-213168: bEnhancedSecurityStandalone;ARDC V-213169: bEnhancedSecurityInBrowser' 'STIG Adobe: an installed Acrobat Reader is judged on its STIG, hosts without it are not'
# Brave: the Chrome STIG rules read under Brave's policy key and Brave's own policies (not a DISA STIG).
Assert-Equal ((@($srv2025.Findings | Where-Object { $_.Type -eq 'brave_policy_gaps' }) | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Found)|$($_.Expected)" }) -join ';') 'Brave (DTBC V-221558): RemoteAccessHostFirewallTraversal|Medium|not configured|0;Brave: TorDisabled|Medium|not configured|1' 'Brave: a Chrome STIG policy missing under the Brave key and Tor not disabled; wallet and Rewards off are fine'
Assert-Equal @($all | Where-Object { $_.Type -eq 'brave_policy_gaps' }).Count 0 'Brave: hosts without Brave are not judged on it'
# CIS server services: Print Spooler on a member server (Server 2022 5.2, L2); a domain controller is
# left to spooler_on_dc, a disabled Spooler gives nothing.
$spoolSrv = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
foreach ($sv in @($spoolSrv.services | Where-Object { $_.name -eq 'Spooler' })) { $sv.startMode = 'Auto' }
$spoolRes = @((Invoke-HostChecks -Snapshot $spoolSrv -Config $config).Findings | Where-Object { $_.Type -eq 'service_should_be_disabled' })
Assert-Equal (($spoolRes | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Cis)|$($_.Found)|$($_.Expected)" }) -join ';') 'service: Spooler|Low|5.2 (L2)|Stopped, start mode Auto|disabled unless this is a print server' 'CIS server services: Print Spooler on a member server quotes the server rule 5.2 (L2)'
Assert-True ($spoolRes[0].Detail -match '\(CIS Server 2022 5\.2 expects disabled' -and @($hard.Findings | Where-Object { $_.Type -eq 'service_should_be_disabled' }).Count -eq 0 -and @($dc.Findings | Where-Object { $_.Type -eq 'service_should_be_disabled' }).Count -eq 0) 'CIS server services: the detail names the server benchmark; disabled on the hardened server and left to spooler_on_dc on a DC'
Assert-True (@($dc2016.Findings | Where-Object { $_.Type -in 'stig_server2019', 'stig_server2022', 'stig_server2025' }).Count -eq 0 -and @($srv2025.Findings | Where-Object { $_.Type -in 'stig_server2016', 'stig_server2019', 'stig_server2022' }).Count -eq 0) 'STIG: each server version gets only its own STIG'
# Credentials on disk, persistence, trust and exposure.
Assert-True ((Has $weak 'unattend_credentials' 'file: C:\Windows\Panther\Unattend.xml' 'Critical') -and -not (Has $hard 'unattend_credentials')) 'answer file: a domain join password left by setup is Critical; a cleaned file is not reported'
Assert-True ((Has $weak 'service_domain_account' 'account: CORP\svc_backup') -and (Has $weak 'service_domain_account' 'account: CORP\svc_sync') -and @($weak.Findings | Where-Object { $_.Object -like '*gmsa_reports*' -or $_.Object -like '*SYSTEM*' -and $_.Type -eq 'service_domain_account' }).Count -eq 0) 'domain accounts: a service and a Password task are reported, a gMSA and SYSTEM are not'
$krb = @($weak.Findings | Where-Object { $_.Type -eq 'kerberos_rc4_allowed' })[0]
Assert-True ($krb.Found -eq 'not set' -and $krb.Expected -eq '2147483640' -and -not (Has $hard 'kerberos_rc4_allowed')) 'Kerberos: not set is a CIS finding with Found and Expected; AES only is clean'
$krbSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $krbSnap.hardening.kerberosEncryptionTypes = 0x1F
Assert-True (@((Invoke-HostChecks -Snapshot $krbSnap -Config $config).Findings | Where-Object { $_.Type -eq 'kerberos_rc4_allowed' -and $_.Severity -eq 'High' -and $_.Detail -match 'allows DES and RC4' }).Count -eq 1) 'Kerberos: DES allowed is High'
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -eq 'persistence_registry_hijack' }) | ForEach-Object { "$($_.Object)|$($_.Severity)" }) -join ';') 'IFEO debugger: sethc.exe|High;LSA notification package: mspwfilt|High;print monitor: Contoso Print Monitor|Low' 'persistence: the logon screen debugger and an unsigned LSA package are High, a vendor-signed print monitor Low, Microsoft-signed entries are not listed'
# A password filter sees a password only if it registers InitializeChangeNotify: one that does not is a
# step lower and says so, and an unreadable export table stays unconfirmed.
$lsaSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'persistence_registry_hijack' -and $_.Object -eq 'LSA notification package: mspwfilt' -and $_.Detail -match 'registers InitializeChangeNotify' }).Count -eq 1) 'LSA password filter: with InitializeChangeNotify the finding says every new password reaches it'
foreach ($l in @($lsaSnap.persistence.lsa.notification | Where-Object { $_.name -eq 'mspwfilt' })) { $l.changeNotify = $false }
Assert-True (@((Invoke-HostChecks -Snapshot $lsaSnap -Config $config).Findings | Where-Object { $_.Type -eq 'persistence_registry_hijack' -and $_.Object -eq 'LSA notification package: mspwfilt' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'exports no InitializeChangeNotify' }).Count -eq 1) 'LSA password filter: without InitializeChangeNotify LSASS drops it, so it is a step lower and sees no password'
foreach ($l in @($lsaSnap.persistence.lsa.notification | Where-Object { $_.name -eq 'mspwfilt' })) { $l.PSObject.Properties.Remove('changeNotify') }
Assert-True (@((Invoke-HostChecks -Snapshot $lsaSnap -Config $config).Findings | Where-Object { $_.Type -eq 'persistence_registry_hijack' -and $_.Object -eq 'LSA notification package: mspwfilt' -and $_.Severity -eq 'High' -and $_.Detail -match 'unconfirmed' }).Count -eq 1) 'LSA password filter: an older snapshot without the export field keeps High and says it is unconfirmed'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'persistence_registry_hijack' -and $_.Object -like 'LSA security*' }).Count -eq 0 -and @($dc.Findings | Where-Object { $_.Type -eq 'persistence_registry_hijack' -and $_.Object -like 'LSA*' }).Count -eq 0) 'LSA packages: Windows'' own security and authentication packages are not reported'
Assert-True ((Has $weak 'root_ca_added' 'root CA: 0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C' 'High') -and @($all | Where-Object { $_.Type -eq 'root_ca_added' -and $_.Object -match '245C97DF' }).Count -eq 0) 'root CAs: an added root with its private key on the host is High; a Windows default outside the program is not reported'
Assert-True ((Has $weak 'remote_access_tool' 'tool: VNC server' 'Low') -and (Has $lap 'remote_access_tool' 'tool: TeamViewer' 'Low')) 'remote access tools: found by service and by software, Low without an approved list'
$cfgRat = $config.Clone(); $cfgRat['AllowedRemoteTools'] = @('TeamViewer')
$ratLap = Invoke-One (Join-Path $fleet 'hostsnapshot_laptop.json') $cfgRat; $ratWeak = Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json') $cfgRat
Assert-True (-not (Has $ratLap 'remote_access_tool') -and (Has $ratWeak 'remote_access_tool' 'tool: VNC server' 'Medium')) 'remote access tools: an approved tool is not reported, the others become Medium'
# Browser extensions: removed from the store as malware (High) or adware but disabled (Low), loaded in
# developer mode, able to read every site (Low without a list); a store extension for one site and one
# pushed by policy are not reported.
$extMal = @($weak.Findings | Where-Object { $_.Type -eq 'browser_extension_malicious' -and $_.Object -eq 'extension: Token.im - Browser Extension (nhjjepfbhpdhehdeiolbnjembodcgaee)' })
Assert-True ($extMal.Count -eq 1 -and $extMal[0].Severity -eq 'High' -and $extMal[0].Detail -match '^Removed from the store: Malware \(listed \d{4}-\d{2}-\d{2} by malext\.io, CC BY 4\.0\)' -and $extMal[0].Detail -match 'Installed in: Brave mbianchi/Profile 1\.$') 'browser extensions: one the store removed as malware is High, with the reason, the date, the list it comes from and where it is installed'
Assert-True ((Has $weak 'browser_extension_malicious' 'extension: Jinx Arcane Lol Live Wallpaper (manfnidnmcdlomkeabeoimjiikhbdloe)' 'Low') -and -not (Has $weak 'browser_extension_broad_access' 'extension: Token.im - Browser Extension (nhjjepfbhpdhehdeiolbnjembodcgaee)')) 'browser extensions: a removed one disabled everywhere is Low, and a removed one is reported once'
Assert-True ((Has $weak 'browser_extension_sideloaded' 'extension: Acme Ledger Bridge (ddddeeeeffffgggghhhhiiiijjjjkkkk)' 'Medium') -and (Has $weak 'browser_extension_broad_access' 'extension: Page Translator Plus (eeeeffffgggghhhhiiiijjjjkkkkllll)' 'Low') -and @($weak.Findings | Where-Object { $_.Type -eq 'browser_extension_broad_access' -and $_.Detail -match 'also uses cookies, scripting' }).Count -eq 1) 'browser extensions: developer mode is sideloaded, every site with cookies is Low with the APIs named'
Assert-True (@($hard.Findings | Where-Object { $_.Type -like 'browser_extension_*' }).Count -eq 0) 'browser extensions: a one-site store extension and one pushed by policy are not reported'
$cfgExt = $config.Clone(); $cfgExt['AllowedExtensions'] = @('Page Translator*', 'ddddeeeeffffgggghhhhiiiijjjjkkkk')
$extWeak = Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json') $cfgExt
Assert-True (-not (Has $extWeak 'browser_extension_broad_access') -and -not (Has $extWeak 'browser_extension_sideloaded') -and -not (Has $extWeak 'browser_extension_not_allowed' 'extension: Page Translator Plus (eeeeffffgggghhhhiiiijjjjkkkk)') -and (Has $extWeak 'browser_extension_not_allowed' 'extension: Docs Viewer (bbbbccccddddeeeeffffgggghhhhiiii)' 'Medium') -and -not (Has $extWeak 'browser_extension_not_allowed' 'extension: Corp SSO (ccccddddeeeeffffgggghhhhiiiijjjj)') -and (Has $extWeak 'browser_extension_malicious' 'extension: Token.im - Browser Extension (nhjjepfbhpdhehdeiolbnjembodcgaee)' 'High')) 'browser extensions: with -AllowedExtensions (names with wildcards, ids) the others are not allowed, policy ones count as approved, a removed one is still reported'
$allWithConfig = @($allWithConfig) + @($extWeak.Findings)
# The store list: the converter keeps the reason, the date and an address source; the catalog joins
# Palant's ids; a downloaded list replaces the store part and keeps Palant's.
$extCsv = "extension_id,name,reason,source,insert_date_fmt,blocklist,store,version,sha256`n" + "nhjjepfbhpdhehdeiolbnjembodcgaee,Token.im,Adware,Store Monitoring,2026-11-01,false,Google Chrome,1,x`n" + "notanid,Bad,Malware,x,2026-11-01,false,Google Chrome,1,x"
$extConv = @(ConvertFrom-ExtensionSentryCsv ([char]0xFEFF + $extCsv))
Assert-True ($extConv.Count -eq 1 -and $extConv[0].r -eq 'Adware' -and $extConv[0].s -eq '' -and $extConv[0].d -eq '2026-11-01' -and $extConv[0].f -eq 'sentry') 'browser extensions: the store list converter keeps valid ids with their reason and date'
$extShipped = Get-ExtensionCatalog $null
$extFresh = Get-ExtensionCatalog @{ Extensions = $extConv }
Assert-True ($extShipped.Count -gt 7000 -and @($extShipped.Values | Where-Object { $_.f -eq 'palant' }).Count -gt 100 -and $extFresh['nhjjepfbhpdhehdeiolbnjembodcgaee'].r -eq 'Adware' -and $extFresh.ContainsKey('kacljcbejojnapnmiifgckbafkojcncf') -and -not $extFresh.ContainsKey('manfnidnmcdlomkeabeoimjiikhbdloe')) 'browser extensions: the shipped catalog joins the store list and Palant''s; a fresh store list replaces the store part and keeps Palant''s'
Assert-True ((Get-ExtensionCatalogSeverity @{ f = 'sentry'; r = 'Spyware' }) -eq 'High' -and (Get-ExtensionCatalogSeverity @{ f = 'sentry'; r = 'Search Hijacking' }) -eq 'Medium' -and (Get-ExtensionCatalogSeverity @{ f = 'sentry'; r = 'Policy Violation' }) -eq 'Low' -and (Get-ExtensionCatalogSeverity @{ f = 'palant'; r = '' }) -eq 'High') 'browser extensions: severity follows the reason the store gave'
Assert-True ((Has $weak 'wifi_profile_insecure' 'Wi-Fi: CafeGuest-5G' 'Medium') -and (Has $lap 'wifi_profile_insecure' 'Wi-Fi: Hotel Lobby' 'Low') -and -not (Has $hard 'wifi_profile_insecure')) 'Wi-Fi: open and automatic is Medium, open and manual Low, WPA2 clean'
# Load points, evasion, groups and shares (2.3): what triggers, at which severity, and what stays clean.
$newTypes = @('persistence_credential_capture', 'persistence_dll_load_point', 'persistence_service_hook', 'service_hidden', 'scheduled_task_hidden', 'persistence_logon_script', 'persistence_powershell_profile', 'persistence_office_hooks', 'office_vba_object_model_trusted', 'persistence_ssh_authorized_keys', 'persistence_bits_job', 'accessibility_binary_replaced', 'autostart_suspicious_command', 'autostart_target_missing', 'local_account_rid_hijack', 'local_account_hidden_name', 'local_privileged_group_member', 'event_logging_suppressed', 'boot_integrity_weakened', 'hosts_file_redirect', 'winhttp_proxy_set', 'trusted_publisher_added', 'credssp_encryption_oracle_weak', 'credential_delegation_any_server', 'winrm_trusted_hosts_any', 'remote_session_takeover', 'dsrm_network_logon', 'sudo_inline_enabled', 'developer_mode_enabled', 'recall_snapshots_enabled', 'share_writable_by_everyone', 'dns_cleartext_resolver')
Assert-Equal ((@($hard.Findings | Where-Object { $newTypes -contains $_.Type }) | ForEach-Object { "$($_.Type) $($_.Object)" }) -join "; ") "" 'load points and evasion: the hardened server (Windows'' own providers, a GPO publisher, a read-only share, delegation to a named server) has none'
Assert-True ((Has $weak 'persistence_credential_capture' 'network provider: CredSniff' 'High') -and (Has $weak 'persistence_credential_capture' 'credential filter: {0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}' 'Medium')) 'credential capture: an unsigned NPLogonNotify network provider is High, a vendor-signed credential filter Medium'
Assert-True (-not (Has $hard 'persistence_credential_capture' 'network provider: WinFsp.Np')) 'credential capture: a drive-mapping provider that exports no NPLogonNotify (logonNotify false) is not reported'
Assert-True ((Has $weak 'persistence_dll_load_point' 'print processor: ContosoPrint (Windows x64)' 'Medium') -and (Has $weak 'persistence_dll_load_point' 'Session Manager BootExecute: bootsvc.exe /q' 'High') -and -not (Has $weak 'persistence_dll_load_point' 'Session Manager BootExecute: autocheck autochk *')) 'load points: a vendor print processor is Medium, a boot program High, autocheck is Windows'' own'
Assert-True ((Has $weak 'accessibility_binary_replaced' 'program: sethc.exe' 'High') -and @($weak.Findings | Where-Object { $_.Type -eq 'accessibility_binary_replaced' }).Count -eq 1) 'accessibility: a Microsoft-signed copy of cmd.exe over sethc.exe is High, the originals (utilman2, SR, ScreenMagnifier) are not reported'
Assert-True ((Has $weak 'local_account_rid_hijack' 'account: helper$' 'High') -and (Has $weak 'local_account_hidden_name' 'account: helper$' 'Medium') -and (Has $weak 'local_privileged_group_member' 'group: Backup Operators' 'High') -and (Has $weak 'local_privileged_group_member' 'group: Remote Management Users' 'Medium')) 'accounts: RID hijack, a name ending in $, Backup Operators used, everyone in a remote access group'
Assert-True ((Has $weak 'event_logging_suppressed' 'autologger: EventLog-System' 'High') -and (Has $weak 'event_logging_suppressed' 'autologger: DefenderApiLogger' 'Medium') -and (Has $weak 'hosts_file_redirect' 'hosts: update.microsoft.com' 'High') -and (Has $weak 'winhttp_proxy_set' 'WinHTTP proxy' 'Medium')) 'evasion: an EventLog autologger off is High, a Defender one Medium; update names in hosts; a local WinHTTP proxy is Medium'
Assert-True ((Has $weak 'remote_session_takeover' 'Solicited Remote Assistance' 'Low') -and @($weak.Findings | Where-Object { $_.Type -eq 'remote_session_takeover' -and (-not $_.Found -or -not $_.Expected) }).Count -eq 0 -and (Has $dc 'dsrm_network_logon' 'DsrmAdminLogonBehavior' 'High')) 'settings: Remote Assistance and shadowing carry found/expected; DSRM logon on the domain controller'
Assert-True ((Has $weak 'dns_cleartext_resolver' 'adapter: Realtek Wi-Fi 6 Adapter' 'Medium') -and @($weak.Findings | Where-Object { $_.Type -eq 'dns_cleartext_resolver' }).Count -eq 1) 'DNS: a public resolver in clear is reported (Medium on a workstation); internal resolvers and a public one over DoH are not'
Assert-True ((Has $weak 'autostart_suspicious_command' 'autorun: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run MediaSync') -and -not (Has $weak 'autostart_suspicious_command' 'task: \Backup -> C:\Program Files\Backup\agent.exe')) 'suspicious command: mshta from a URL is reported, an ordinary task is not'
$hiddenOnly = [PSCustomObject]@{ path = '\Microsoft\Windows\SMB\'; name = 'UninstallSMB1ClientTask'; userId = 'SYSTEM'; actions = @([PSCustomObject]@{ execute = '%windir%\system32\WindowsPowerShell\v1.0\powershell.exe'; arguments = '-ExecutionPolicy Unrestricted -NonInteractive -NoProfile -WindowStyle Hidden "& %windir%\x.ps1"'; executable = 'C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe' }) }
$hiddenSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $hiddenSnap.scheduledTasks = @($hiddenSnap.scheduledTasks) + @($hiddenOnly)
Assert-True (@((Invoke-HostChecks -Snapshot $hiddenSnap -Config $config).Findings | Where-Object { $_.Type -eq 'autostart_suspicious_command' }).Count -eq 0) 'suspicious command: a hidden window alone (how Windows'' own tasks start PowerShell) is not reported'
$oldLp = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $oldLp.meta.sectionsCollected = @($oldLp.meta.sectionsCollected | Where-Object { $_ -notin 'loadPoints', 'tamper', 'localGroups', 'shares', 'dns' })
foreach ($p in 'loadPoints', 'tamper', 'localGroups', 'shares', 'dns') { $oldLp.PSObject.Properties.Remove($p) }
foreach ($p in 'credsspDelegation', 'winrmClient', 'remoteSessionControl', 'dsrmAdminLogonBehavior', 'sudo', 'developerMode', 'recall') { $oldLp.hardening.PSObject.Properties.Remove($p) }
$oldLpRes = Invoke-HostChecks -Snapshot $oldLp -Config $config
Assert-True (@($oldLpRes.Findings | Where-Object { $newTypes -contains $_.Type -and $_.Type -notin 'local_account_hidden_name', 'autostart_suspicious_command' }).Count -eq 0 -and @($oldLpRes.NotEvaluated | Where-Object { $newTypes -contains $_.Type }).Count -eq 29) 'a snapshot from an older collector lists the new checks as not evaluated (29; hidden names and suspicious commands use older sections)'
# Attack surface (2.3): what the weak workstation shows, what stays quiet, and older snapshots.
$surfTypes = @('print_spooler_no_printers', 'wsl_distribution_installed', 'client_hypervisor_enabled', 'named_pipe_writable_by_everyone', 'office_addin_unsigned', 'credential_manager_saved', 'defender_asr_exclusion_broad', 'shadow_copies_disabled', 'windows_hello_software_keys', 'firewall_inbound_user_program')
Assert-Equal ((@(foreach ($sn in $hard, $lap) { $sn.Findings | Where-Object { $surfTypes -contains $_.Type } }) | ForEach-Object { "$($_.Type) $($_.Object)" }) -join '; ') '' 'attack surface: the hardened server and the laptop (a signed Office add-in, a TPM behind the PIN, a printer, few saved credentials) have none'
Assert-True ((Has $weak 'named_pipe_writable_by_everyone' 'pipe: FabrikamUpdaterPipe' 'Low') -and -not (Has $weak 'named_pipe_writable_by_everyone' 'pipe: lsass') -and (Has $weak 'office_addin_unsigned' 'add-in: Excel PriceSync.Connect' 'High') -and -not (Has $weak 'office_addin_unsigned' 'add-in: Outlook UCAddin.LyncAddin.1')) 'attack surface: a vendor pipe open to everyone is a lead, Windows'' own RPC pipes are not; an unsigned add-in in the profile is High, a signed one is not reported'
$pipeFind = @($weak.Findings | Where-Object { $_.Type -eq 'named_pipe_writable_by_everyone' -and $_.Object -eq 'pipe: FabrikamUpdaterPipe' })[0]
Assert-True ($pipeFind -and $pipeFind.Detail -match 'Exposed by FabrikamUpdaterSvc\.exe \(C:\\Program Files\\Fabrikam\\FabrikamUpdaterSvc\.exe\)\.') 'named pipes: the finding names the process that exposes the pipe (collector GetNamedPipeServerProcessId)'
Assert-True ((Has $weak 'defender_asr_exclusion_broad' 'ASR: C:\Users\jsmith\AppData\Local\Temp' 'High') -and (Has $weak 'defender_asr_exclusion_broad' 'ASR d4f940ab-401b-4efc-aadc-ad5f3c50688a: C:\Program Files\Contoso ERP\erp.exe' 'Medium') -and (Has $weak 'firewall_inbound_user_program' 'program: C:\Users\jsmith\Downloads\AnyDesk.exe' 'Medium') -and @($weak.Findings | Where-Object { $_.Type -eq 'firewall_inbound_user_program' }).Count -eq 1) 'attack surface: an ASR exclusion of Temp is High, a per-rule one of a program Medium; two rules of one program in Downloads on the Public profile are one Medium finding'
Assert-True ((Has $weak 'shadow_copies_disabled' 'service: VSS' 'Medium') -and (Has $weak 'shadow_copies_disabled' 'policy: DisableSR' 'Low') -and (Has $weak 'windows_hello_software_keys' 'Windows Hello' 'Medium') -and (Has $weak 'credential_manager_saved' 'profile: jsmith' 'Low') -and (Has $weak 'wsl_distribution_installed' 'WSL: Ubuntu-24.04 (jsmith)' 'Low') -and (Has $weak 'client_hypervisor_enabled' 'feature: Hyper-V' 'Low')) 'attack surface: VSS disabled, System Restore off, Hello without a TPM, saved credentials, WSL and Hyper-V on the weak workstation'
$noPipes = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $noPipes.meta.options.namedPipes = $false; $noPipes.surface.namedPipes = $null
$noPipesRes = Invoke-HostChecks -Snapshot $noPipes -Config $config
Assert-True (@($noPipesRes.Findings + $noPipesRes.NotEvaluated | Where-Object { $_.Type -eq 'named_pipe_writable_by_everyone' }).Count -eq 0) 'named pipes: without -NamedPipes the check is off, not "not evaluated"'
$oldSf = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $oldSf.meta.sectionsCollected = @($oldSf.meta.sectionsCollected | Where-Object { $_ -ne 'surface' }); $oldSf.PSObject.Properties.Remove('surface'); $oldSf.meta.options.namedPipes = $false
foreach ($p in 'asrExclusions', 'asrRuleExclusions') { $oldSf.defender.PSObject.Properties.Remove($p) }
$oldSfRes = Invoke-HostChecks -Snapshot $oldSf -Config $config
Assert-True (@($oldSfRes.Findings | Where-Object { $surfTypes -contains $_.Type }).Count -eq 0 -and @($oldSfRes.NotEvaluated | Where-Object { $surfTypes -contains $_.Type }).Count -eq 8) 'attack surface: a snapshot from an older collector lists them as not evaluated (8 on a workstation: the spooler one is for servers, the pipes one opt-in)'
Assert-True ((Has $weak 'reboot_overdue' 'restart' 'Medium') -and -not (Has $lap 'reboot_overdue')) 'restart: 122 days up with a restart pending is Medium; two days is not reported'
Assert-True ((Has $weak 'log_forwarding_missing') -and (Has $dc 'sysmon_missing') -and -not (Has $dc 'log_forwarding_missing') -and -not (Has $hard 'sysmon_missing')) 'logging: no forwarding without WEF, agent or EDR; Sysmon missing when the EDR is stopped; a running EDR covers both'
# PowerShell logging switched on and logging nothing: both halves of the policy are judged, and a
# snapshot from a collector that never read the second half says so instead of reading as clean.
Assert-True ((Has $lap 'powershell_module_logging_no_modules' 'PowerShell module logging' 'Low') -and (Has $lap 'powershell_transcription_no_dir' 'PowerShell transcript folder' 'Low') -and -not (Has $lap 'powershell_module_logging_off') -and -not (Has $lap 'powershell_transcription_off') -and @(@($hard.Findings) + @($weak.Findings) | Where-Object { $_.Type -in 'powershell_module_logging_no_modules', 'powershell_transcription_no_dir' }).Count -eq 0) 'PowerShell logging: module logging with no module name and transcription with no output directory are reported; a complete pair and a policy that is off are not'
$oldPs = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_laptop.json')
$oldPs.powershell.PSObject.Properties.Remove('moduleLoggingNames'); $oldPs.powershell.PSObject.Properties.Remove('transcriptionDir')
$oldPsRes = Invoke-HostChecks -Snapshot $oldPs -Config $config
$oldPsNe = @($oldPsRes.NotEvaluated | ForEach-Object { $_.Type })
Assert-True (@(@('powershell_module_logging_no_modules', 'powershell_transcription_no_dir') | Where-Object { $oldPsNe -notcontains $_ }).Count -eq 0 -and @($oldPsRes.Findings | Where-Object { $_.Type -in 'powershell_module_logging_no_modules', 'powershell_transcription_no_dir' }).Count -eq 0) 'PowerShell logging: a snapshot from before the two fields lists both checks as not evaluated, never clean'
$oldExp = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
foreach ($sec in 'credentialExposure', 'persistence', 'certificates', 'wifi') { $oldExp.PSObject.Properties.Remove($sec) }
$oldExp.meta.sectionsCollected = @($oldExp.meta.sectionsCollected | Where-Object { $_ -notin 'credentialExposure', 'persistence', 'certificates', 'wifi' })
$oldExp.hardening.PSObject.Properties.Remove('kerberosEncryptionTypes'); $oldExp.hardening.PSObject.Properties.Remove('wefSubscriptionManager')
$oldRes = Invoke-HostChecks -Snapshot $oldExp -Config $config
$oldNe = @($oldRes.NotEvaluated | ForEach-Object { $_.Type })
Assert-True (@(@('unattend_credentials', 'persistence_wmi_subscription', 'root_ca_added', 'wifi_profile_insecure', 'kerberos_rc4_allowed', 'log_forwarding_missing') | Where-Object { $oldNe -notcontains $_ }).Count -eq 0 -and @($oldRes.Findings | Where-Object { $_.Type -in 'unattend_credentials', 'kerberos_rc4_allowed', 'log_forwarding_missing' }).Count -eq 0) 'a snapshot without the new sections lists the new checks as not evaluated, never clean'
# Harden-Windows-Security gap analysis: exploit protection, VBS policy, Defender actions and network
# blocks, Enhanced Phishing Protection, NTLM audit, AMSI signing, Administrator protection, BitLocker
# exposure, SMB encryption, optional protections, TLS defaults and suite order.
$newTypes = @('exploit_protection_off', 'vbs_policy_gaps', 'defender_threat_action_allow', 'defender_network_blocks_off', 'phishing_protection_off', 'ntlm_audit_off', 'amsi_provider_signing_off', 'uac_admin_protection_off', 'bitlocker_unlock_exposure', 'smb_encryption_off', 'os_hardening_extras')
Assert-Equal @($hard.Findings | Where-Object { $_.Type -in $newTypes }).Count 0 'gap checks: the hardened server has none of them'
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -eq 'exploit_protection_off' }) | ForEach-Object { "$($_.Object)|$($_.Severity)" }) -join ';') 'exploit protection: DEP|Medium;exploit protection: Control Flow Guard|Medium' 'exploit protection: DEP and CFG off for the machine are reported, a mitigation set On or left at the default is not'
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -eq 'defender_threat_action_allow' }) | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Found)" }) -join ';') 'default action: severe threats|High|6 (Allow);default action: moderate threats|Medium|9 (No action);per-threat overrides|High|2' 'Defender: Allow and No action for a threat level, and per-threat overrides that allow threats'
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -eq 'defender_network_blocks_off' }) | ForEach-Object { "$($_.Object)|$($_.Found)" }) -join ';') 'Brute-force protection|0 (not configured);Remote encryption protection|2 (audit)' 'Defender: brute-force and remote encryption protection not blocking'
Assert-True ((Has $weak 'defender_protection_features_off' 'Archive scanning' 'Low') -and (Has $weak 'defender_protection_features_off' 'Network file scanning' 'Low')) 'Defender: archive and network file scanning turned off are Low'
$vbs = @($weak.Findings | Where-Object { $_.Type -eq 'vbs_policy_gaps' })
Assert-True ($vbs.Count -eq 3 -and @($vbs | Where-Object { -not $_.Found -or $_.Expected -ne '1' }).Count -eq 0 -and @($vbs | Where-Object { $_.Object -eq 'Device Guard: Kernel-mode hardware-enforced stack protection' -and $_.Found -eq '2' }).Count -eq 1) 'VBS policy: three CIS 18.9.5 rules with Found and Expected (audit mode 2 is not enforcement)'
$suite = @($weak.Findings | Where-Object { $_.Type -eq 'schannel_legacy_crypto_enabled' -and $_.Object -eq 'cipher suite order policy' })
Assert-True ($suite.Count -eq 1 -and $suite[0].Detail -match 'TLS_RSA_WITH_RC4_128_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA\.$' -and (Has $weak 'schannel_legacy_crypto_enabled' 'protocol: TLS 1.1 (client)' 'Low')) 'TLS: weak suites in the suite order policy, and a protocol offered by default (DisabledByDefault = 0)'
$phish = @($lap.Findings | Where-Object { $_.Type -eq 'phishing_protection_off' })
Assert-Equal (($phish | ForEach-Object { "$($_.Object)|$($_.Found)|$($_.Expected)" }) -join ';') 'Enhanced Phishing Protection: Notify Password Reuse|not set|1;Enhanced Phishing Protection: Notify Unsafe App|0|1' 'phishing protection: the password warnings off on Windows 11, with CIS Found and Expected'
Assert-True (-not (Has $weak 'phishing_protection_off') -and -not (Has $weak 'uac_admin_protection_off') -and (Has $part 'uac_admin_protection_off' 'Administrator protection') -and -not (Has $lap 'uac_admin_protection_off')) 'Windows 10 is not judged on Enhanced Phishing Protection, Administrator protection only from build 26100'
Assert-Equal ((@($lap.Findings | Where-Object { $_.Type -eq 'bitlocker_unlock_exposure' }) | ForEach-Object { "$($_.Object)|$($_.Found)" }) -join ';') 'Standby (S1-S3) on battery|not set;Machine account lockout threshold|0' 'BitLocker exposure: standby on battery and no lockout threshold on a BitLocker laptop'
Assert-True (-not (Has $weak 'bitlocker_unlock_exposure') -and (Has $dc 'smb_encryption_off' 'SMB server encryption') -and -not (Has $weak 'smb_encryption_off')) 'BitLocker exposure needs a protected OS volume; SMB encryption is judged on servers and domain controllers'
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -in 'ntlm_audit_off', 'amsi_provider_signing_off', 'os_hardening_extras' }) | ForEach-Object { $_.Object }) -join ';') 'Incoming NTLM traffic;Outgoing NTLM traffic;AMSI provider signature check;svchost.exe mitigation options;LMHOSTS lookup;Smart multi-homed name resolution;User information on the locked screen;Kerberos armoring (client)' 'NTLM audit, AMSI signing and the optional protections on the weak host'
$oldGap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
foreach ($p in 'exploitProtection', 'deviceGuardPolicy', 'phishingProtection', 'ntlmAudit', 'amsiFeatureBits', 'uacAdminApprovalType', 'bitlockerExposure', 'osExtras') { $oldGap.hardening.PSObject.Properties.Remove($p) }
foreach ($p in 'threatDefaultActions', 'threatIdAllowCount', 'bruteForceProtection', 'remoteEncryptionProtection') { $oldGap.defender.PSObject.Properties.Remove($p) }
$oldGapRes = Invoke-HostChecks -Snapshot $oldGap -Config $config
$oldGapNe = @($oldGapRes.NotEvaluated | ForEach-Object { $_.Type })
Assert-True (@($newTypes | Where-Object { $_ -notin 'smb_encryption_off', 'uac_admin_protection_off', 'phishing_protection_off', 'bitlocker_unlock_exposure' -and $oldGapNe -notcontains $_ }).Count -eq 0 -and @($oldGapRes.Findings | Where-Object { $_.Type -in $newTypes }).Count -eq 0) 'gap checks: a snapshot from an older collector lists them as not evaluated, never clean'
$noMit = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $noMit.hardening.exploitProtection = $null
$noMit.meta.collectionErrors = @($noMit.meta.collectionErrors) + @([PSCustomObject]@{ section = 'hardening.exploitProtection'; message = 'Get-ProcessMitigation not available' })
Assert-True (@((Invoke-HostChecks -Snapshot $noMit -Config $config).NotEvaluated | Where-Object { $_.Type -eq 'exploit_protection_off' }).Count -eq 1) 'exploit protection: a failed read is not evaluated'
# Fleet checks: five copies of the laptop (cloned without Sysprep, one image password), one with UAC changed by hand.
$clones = @(foreach ($i in 1..5) {
        $c = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_laptop.json')
        $c.host.name = "LT-CLONE-0$i"; $c.meta.computerName = "LT-CLONE-0$i"; $c.localAccounts.users[0].enabled = $true
        if ($i -eq 5) { $c.uac.consentPromptBehaviorAdmin = 5 }
        $c
    })
$fleetF = @(Invoke-FleetChecks -Snapshots $clones -Config $config)
Assert-Equal @($fleetF | Where-Object { $_.Type -eq 'local_admin_password_shared' -and $_.Object -eq 'account: LocalAdm' -and $_.Detail -match 'RID 500.*4 other host' }).Count 5 'fleet: the same image password on five hosts is reported on each'
Assert-Equal @($fleetF | Where-Object { $_.Type -eq 'machine_sid_duplicate' }).Count 5 'fleet: a machine SID shared by five clones'
$drift = @($fleetF | Where-Object { $_.Type -eq 'config_drift' })
Assert-True ($drift.Count -eq 1 -and $drift[0].Host -eq 'LT-CLONE-05' -and $drift[0].NoScore -and $drift[0].Detail -match 'uac\.consentPromptBehaviorAdmin = 5 \(fleet: 2\)') 'fleet: the one host that differs from the other four is listed, out of the score'
Assert-Equal @(Invoke-FleetChecks -Snapshots @($clones[0]) -Config $config).Count 0 'fleet: one host alone gives no fleet finding'
$neClone = @{ 'LT-CLONE-01' = @('machine_sid_duplicate') }
Assert-Equal @(Invoke-FleetChecks -Snapshots $clones -NotEvaluated $neClone -Config $config | Where-Object { $_.Type -eq 'machine_sid_duplicate' }).Count 4 'fleet: a host where the check is not evaluated is left out'
$allWithConfig = @($allWithConfig) + @($fleetF)
# Print Spooler: judged on member servers only; the hardened server, with the spooler running and no
# printer, and with one printer.
$spSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
foreach ($sv in @($spSnap.services | Where-Object { $_.name -eq 'Spooler' })) { $sv.state = 'Running'; $sv.startMode = 'Auto' }
$spSnap.surface.printers.local = 0
$spF = @((Invoke-HostChecks -Snapshot $spSnap -Config $config).Findings | Where-Object { $_.Type -eq 'print_spooler_no_printers' })
$spSnap.surface.printers.local = 1
$spF1 = @((Invoke-HostChecks -Snapshot $spSnap -Config $config).Findings | Where-Object { $_.Type -eq 'print_spooler_no_printers' })
Assert-True ($spF.Count -eq 1 -and $spF[0].Object -eq 'service: Spooler' -and $spF1.Count -eq 0) 'spooler: running on a server with no printer is reported, with a printer it is not'
$allWithConfig = @($allWithConfig) + @($spF)
# kev_software_match needs a KEV catalog and software_outdated endoflife.date data; both are exercised
# with sample data further down.
$never = @($script:CheckCatalog.Keys | Where-Object { $t = $_; $t -notin 'kev_software_match', 'software_outdated', 'software_cve' -and @($allWithConfig | Where-Object { $_.Type -eq $t }).Count -eq 0 })
Assert-Equal ($never -join ',') '' 'every check triggers in at least one scenario'
$dups = @($all | Group-Object { "$($_.Type)|$($_.Host)|$($_.Object)" } | Where-Object { $_.Count -gt 1 })
Assert-Equal $dups.Count 0 'Type + Host + Object unique'

# Windows Home: the same risk, a different way out, and no PIN to ask for.
$homeSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $homeSnap.host.os.editionId = 'CoreSingleLanguage'
$homeRes = Invoke-HostChecks -Snapshot $homeSnap -Config $config
Assert-True (@($homeRes.Findings | Where-Object { $_.Type -eq 'bitlocker_os_volume_off' -and $_.Severity -eq 'High' -and $_.Detail -match 'Device encryption' }).Count -eq 1) 'Home: OS volume still High, with the Device encryption way out'
Assert-True (@($homeRes.Findings | Where-Object { $_.Type -eq 'bitlocker_data_volume_off' -and $_.Detail -match 'Home cannot encrypt data volumes' }).Count -eq 1) 'Home: data volume finding says BitLocker is not available'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'bitlocker_os_volume_off' -and $_.Detail -match 'Device encryption' }).Count -eq 0) 'Pro: no Home advice'
Assert-True (-not (Has $homeRes 'credential_guard_off') -and @($homeRes.NotEvaluated | Where-Object { $_.Type -eq 'credential_guard_off' -and $_.Reason -match 'Windows Home' }).Count -eq 1 -and (Has $weak 'credential_guard_off')) 'Home: Credential Guard not judged (the edition has none), still a finding on Pro'
$homeLap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_laptop.json'); $homeLap.host.os.editionId = 'Core'
Assert-Equal @((Invoke-HostChecks -Snapshot $homeLap -Config $config).Findings | Where-Object { $_.Type -eq 'bitlocker_tpm_only' }).Count 0 'Home: no "TPM without PIN" finding (a PIN cannot be set)'
Assert-Equal @($lap.Findings | Where-Object { $_.Type -eq 'bitlocker_tpm_only' }).Count 1 'Enterprise laptop: TPM without PIN still flagged'

# BitLocker policy: weak values with their own severity, unset DMA/USB judged only on workstations
# that can have the policy, organizational choices only when set and different.
$blw = @($weak.Findings | Where-Object { $_.Type -eq 'bitlocker_policy_weak' })
Assert-Equal (($blw | Sort-Object Object | ForEach-Object { "$($_.Object -replace '^BitLocker policy: ')=$($_.Severity)" }) -join ',') 'DisableExternalDMAUnderLock=Low,EnableBDEWithNoTPM=Medium,OSHardwareEncryption=Medium,RDVDenyWriteAccess=Low' 'BitLocker policy: weak values and their severity'
Assert-Equal @($blw | Where-Object { $_.Detail -match 'not set' } | ForEach-Object { $_.Object }) 'BitLocker policy: DisableExternalDMAUnderLock' 'BitLocker policy: unset DMA policy judged on a workstation'
Assert-Equal ((@($weak.Findings | Where-Object { $_.Type -eq 'bitlocker_policy_gaps' }) | Sort-Object Object | ForEach-Object { $_.Object -replace '^BitLocker policy: ' }) -join ',') 'FDVDiscoveryVolumeType,OSActiveDirectoryBackup' 'BitLocker policy: gaps only for set values that differ ("1 or 2" accepted)'
Assert-Equal ((@($homeRes.Findings | Where-Object { $_.Type -eq 'bitlocker_policy_weak' }) | Sort-Object Object | ForEach-Object { $_.Object -replace '^BitLocker policy: ' }) -join ',') 'EnableBDEWithNoTPM,OSHardwareEncryption,RDVDenyWriteAccess' 'Home: unset BitLocker policy not judged, explicit values still are'
Assert-Equal @($hard.Findings | Where-Object { $_.Type -like 'bitlocker_policy_*' }).Count 0 'BitLocker policy: hardened host clean'
# CIS on servers: the same checks quote the Windows Server 2022/2019 rule (data\cis-map.json), the
# domain controller or member server variant by role, and "Windows 11 x.y" when the server benchmark
# has no such rule.
$srv = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
$srv.host.os.caption = 'Microsoft Windows Server 2022 Standard'; $srv.host.os.build = 20348; $srv.host.os.productType = 3; $srv.host.role = 'server'
$srvRes = @((Invoke-HostChecks -Snapshot $srv -Config $config).Findings)
$f = $srvRes | Where-Object { $_.Type -eq 'winrm_insecure_auth' -and $_.Object -eq 'WinRM service: RunAs credential storage' }
Assert-Equal "$($f.Cis)|$($f.CisBenchmark)|$($f.Detail -match 'CIS Server 2022 18\.10\.89\.2\.4 expects 1')" '18.10.89.2.4 (L1)|CIS Microsoft Windows Server 2022 Benchmark v4.0.0|True' 'CIS server: Server 2022 rule, benchmark and detail'
$f = $srvRes | Where-Object { $_.Type -eq 'bitlocker_policy_weak' -and $_.Object -eq 'BitLocker policy: OSHardwareEncryption' }
Assert-Equal "$($f.Cis)|$($f.CisBenchmark)" 'Windows 11 18.10.9.2.11|CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0' 'CIS server: a rule with no server counterpart keeps its Windows 11 number and says so'
Assert-Equal (@($srvRes | Where-Object { $_.Type -eq 'cached_logons_high' }).Cis) '2.3.7.6 (L2)' 'CIS server: member server variant, with the server profile level'
Assert-Equal (@($weak.Findings | Where-Object { $_.Type -eq 'ldap_client_signing_off' }) | ForEach-Object { "$($_.Cis)|$($_.CisBenchmark)" }) '2.3.11.8 (L1)|CIS Microsoft Windows 10 Enterprise Benchmark v3.0.0' 'CIS Windows 10: the weak host quotes the Windows 10 benchmark'
$w11 = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'); $w11.host.os.caption = 'Microsoft Windows 11 Enterprise'; $w11.host.os.build = 22631
$w11Res = @((Invoke-HostChecks -Snapshot $w11 -Config $config).Findings)
$ssdp = @($w11Res | Where-Object { $_.Type -eq 'service_should_be_disabled' -and $_.Object -eq 'service: SSDPSRV' })
Assert-True ($ssdp.Count -eq 1 -and $ssdp[0].Cis -eq '5.30 (L1)' -and $ssdp[0].CisBenchmark -match 'Windows 11' -and $ssdp[0].Detail -match 'CIS 5\.30 expects') 'CIS Windows 11: the rule numbers the checks are written with, unchanged'
Assert-Equal (@($weak.Findings | Where-Object { $_.Type -eq 'logon_banner_missing' }).Detail) 'No LegalNoticeCaption or LegalNoticeText (CIS Windows 10 2.3.7.5, 2.3.7.6).' 'CIS: every number of a list is translated, the benchmark named once'
$srv.host.os.caption = 'Microsoft Windows Server 2019 Standard'; $srv.host.os.build = 17763
Assert-Equal (@((Invoke-HostChecks -Snapshot $srv -Config $config).Findings | Where-Object { $_.Type -eq 'ldap_client_signing_off' }).Cis) '2.3.11.8 (L1)' 'CIS server: Server 2019 has its own numbers (2.3.11.8, 2.3.11.9 on 2022)'
$srv.host.os.caption = 'Microsoft Windows Server 2022 Standard'; $srv.host.os.build = 20348; $srv.host.os.productType = 2; $srv.host.role = 'dc'
$dcRes = @((Invoke-HostChecks -Snapshot $srv -Config $config).Findings)
Assert-Equal (@($dcRes | Where-Object { $_.Type -eq 'null_session_access' -and $_.Object -eq 'NullSessionPipes' }) | ForEach-Object { "$($_.Cis)|$($_.Detail -match 'besides LSARPC')" }) '2.3.10.6 (L1)|True' 'CIS DC: domain controller variant; pipes judged besides LSARPC, NETLOGON, SAMR'
Assert-Equal (@($dcRes | Where-Object { $_.Type -eq 'anonymous_sam_enum' }).Cis) 'Windows 11 2.3.10.2 (L1)' 'CIS DC: a member-server-only rule is not quoted on a DC'
$srv.hardening.nullSessionPipesCount = 3; $srv.hardening.nullSessionPipesNonDcCount = 0
Assert-Equal @((Invoke-HostChecks -Snapshot $srv -Config $config).Findings | Where-Object { $_.Type -eq 'null_session_access' -and $_.Object -eq 'NullSessionPipes' }).Count 0 'DC: LSARPC, NETLOGON and SAMR alone are not a finding'
$srv.host.role = 'server'; $srv.host.os.productType = 3
Assert-Equal @((Invoke-HostChecks -Snapshot $srv -Config $config).Findings | Where-Object { $_.Type -eq 'null_session_access' -and $_.Object -eq 'NullSessionPipes' }).Count 1 'member server: the same three pipes are a finding'
Assert-True (@(Get-Content (Join-Path $root 'data\cis-map.json') -Raw | ConvertFrom-Json).rules.'2.2.2'.srv2022.Count -eq 2) 'CIS map: user rights map to the DC and the member server variants'

$dcSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_dc.json'); $dcSnap.hardening.bitlockerPolicy = [pscustomobject]@{ UseTPM = 1 }
Assert-Equal (@((Invoke-HostChecks -Snapshot $dcSnap -Config $config).Findings | Where-Object { $_.Type -like 'bitlocker_policy_*' } | ForEach-Object { $_.Type }) -join ',') 'bitlocker_policy_gaps' 'BitLocker policy: unset DMA/USB not judged on a server'

# Patching: the hotfix list decides. The update history (definitions, .NET, PowerShell...) must not
# hide an unpatched Windows.
$staleSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$staleSnap.patches.hotfixes = @([PSCustomObject]@{ id = 'KB5068865'; description = 'Security Update'; installedOnUtc = '2025-11-20T00:00:00Z' }); $staleSnap.patches.lastUpdateInstalledUtc = '2026-09-30T08:00:00Z'
Assert-True (@((Invoke-HostChecks -Snapshot $staleSnap -Config $config).Findings | Where-Object { $_.Type -eq 'updates_stale' -and $_.Detail -match 'hotfix list' -and $_.Detail -match '2025-11-20' -and $_.Detail -match 'history shows a later item on 2026-09-30' }).Count -eq 1) 'updates_stale: an old hotfix list is not hidden by a recent update history, and the finding says why the screen shows a later date'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'updates_stale' -and $_.Detail -notmatch 'later item' }).Count -eq 1) 'updates_stale: no explanation when the history shows nothing later'
$undatedSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$undatedSnap.patches.hotfixes = @([PSCustomObject]@{ id = 'KB5068865'; description = 'Security Update'; installedOnUtc = $null }); $undatedSnap.patches.lastUpdateInstalledUtc = '2026-09-30T08:00:00Z'
Assert-Equal @((Invoke-HostChecks -Snapshot $undatedSnap -Config $config).Findings | Where-Object { $_.Type -eq 'updates_stale' }).Count 0 'updates_stale: without dated hotfixes the update history is used'

# EDR agents: found by the name or the display name of their services, never confused with Defender alone.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'edr_not_found' -and $_.Severity -eq 'Low' }).Count -eq 1) 'EDR: a workstation with no agent is Low'
Assert-True (@($dc.Findings | Where-Object { $_.Type -eq 'edr_agent_stopped' -and $_.Severity -eq 'High' -and $_.Detail -match 'CSFalconService' }).Count -eq 1) 'EDR: an agent that is installed but stopped is High'
Assert-Equal @($hard.Findings + $lap.Findings + $part.Findings | Where-Object { $_.Type -like 'edr_*' }).Count 0 'EDR: hosts with a running agent have no EDR finding'
Assert-True (@($edrExpected.Findings | Where-Object { $_.Type -eq 'edr_expected_missing' -and $_.Object -eq 'expected: SentinelOne' -and $_.Severity -eq 'High' }).Count -eq 1 -and @($edrExpected.Findings | Where-Object { $_.Type -eq 'edr_not_found' }).Count -eq 0) 'EDR: the expected product missing is High, and then "no EDR found" is not also raised'
$cfgHave = $config.Clone(); $cfgHave['ExpectedEdr'] = @('crowdstrike')
Assert-Equal @((Invoke-One (Join-Path $fleet 'hostsnapshot_hardened.json') $cfgHave).Findings | Where-Object { $_.Type -like 'edr_*' }).Count 0 'EDR: the expected product is found, whatever the case of the name'
$cfgOwn = $config.Clone(); $cfgOwn['ExpectedEdr'] = @('Dnscache')
Assert-Equal @((Invoke-One (Join-Path $fleet 'hostsnapshot_hardened.json') $cfgOwn).Findings | Where-Object { $_.Type -like 'edr_*' }).Count 0 'EDR: any other text is looked for in the service names'
$cfgExtra = $config.Clone(); $cfgExtra['ExtraEdrServices'] = @('Spooler')
Assert-Equal @((Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json') $cfgExtra).Findings | Where-Object { $_.Type -eq 'edr_not_found' }).Count 0 'EDR: a service named with -ExtraEdrServices counts as an agent'
$senseSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$senseSnap.services = @([PSCustomObject]@{ name = 'Sense'; displayName = 'Windows Defender Advanced Threat Protection Service'; startMode = 'Manual'; state = 'Stopped'; account = 'LocalSystem'; pathName = ''; executable = ''; writableBy = @() })
$senseRes = Invoke-HostChecks -Snapshot $senseSnap -Config $config
Assert-True (@($senseRes.Findings | Where-Object { $_.Type -eq 'edr_not_found' -and $_.Severity -eq 'Medium' }).Count -eq 1 -and @($senseRes.Findings | Where-Object { $_.Type -eq 'edr_agent_stopped' }).Count -eq 0) 'EDR: the Defender for Endpoint service that was never onboarded is not an agent (and a server without one is Medium)'
$senseSnap.services[0].startMode = 'Auto'
Assert-Equal @((Invoke-HostChecks -Snapshot $senseSnap -Config $config).Findings | Where-Object { $_.Type -eq 'edr_agent_stopped' }).Count 1 'EDR: an onboarded Defender for Endpoint service that is stopped is flagged'
# CIS rule: the finding quotes its own rule, not the range that belongs to the check.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'service_should_be_disabled' -and $_.Object -eq 'service: SSDPSRV' -and $_.Severity -eq 'Medium' -and $_.Cis -eq '5.31 (L1)' }).Count -eq 1) 'service finding carries its own CIS rule and level (Windows 10 numbering: 5.31)'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'service_should_be_disabled' -and $_.Object -eq 'service: XblAuthManager' -and $_.Severity -eq 'Low' }).Count -eq 1) 'non network CIS service is Low'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'autologon_enabled' -and $_.Severity -eq 'High' }).Count -eq 1) 'automatic logon with a stored password is High'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'uac_hardening_gaps' -and $_.Object -eq 'Secure desktop for prompts' -and $_.Severity -eq 'Medium' }).Count -eq 1) 'secure desktop off is Medium'
Assert-Equal (@($weak.Findings | Where-Object { $_.Type -eq 'event_logs_small' } | ForEach-Object { $_.Cis } | Sort-Object) -join ',') '18.10.25.1.2 (L1),18.10.25.4.2 (L1)' 'event log findings quote their own rule'
Assert-Equal @($hard.Findings | Where-Object { $_.Cis }).Count 0 'hardened host: no CIS finding'
Assert-True (@($part.NotEvaluated | Where-Object { $_.Type -eq 'defender_pua_off' }).Count -eq 1) 'Defender passive mode: PUA check not evaluated'

# Severity that depends on the case.
Assert-True (Has $weak 'defender_exclusion' 'path: C:\Users\Public\Tools' 'High') 'exclusion of a user folder is High'
Assert-True (Has $weak 'defender_exclusion' 'path: C:\Program Files\Contoso ERP\Cache' 'Low') 'exclusion under Program Files is Low'
Assert-True (Has $weak 'defender_exclusion' 'extension: ps1' 'High') 'script extension exclusion is High'
Assert-True (Has $weak 'service_binary_writable' 'service: VendorAgent' 'High') 'writable service file is High'
Assert-True (Has $weak 'service_binary_writable' 'service: PrintHelper' 'Medium') 'writable service folder only is Medium'
Assert-True (Has $weak 'bitlocker_os_volume_off' '' 'High') 'unencrypted OS volume on a workstation is High'
Assert-True (Has $dc 'smb_server_signing_not_required' '' 'High') 'SMB signing on a DC is High'
Assert-True (Has $weak 'smb_server_signing_not_required' '' 'Medium') 'SMB signing on a workstation is Medium'
Assert-True (Has $weak 'builtin_admin_enabled' '' 'Medium') 'built-in admin without LAPS is Medium'
Assert-True (Has $hard 'builtin_admin_enabled' '' 'Low') 'built-in admin under LAPS is Low'
Assert-True (Has $weak 'local_admin_member' 'member: CORP/Helpdesk' 'Low') 'domain group in Administrators is Low'
Assert-True (Has $weak 'local_admin_member' 'member: CORP/jsmith' 'Medium') 'domain user in Administrators is Medium'
Assert-True (-not (Has $weak 'local_admin_member' 'member: CORP/Domain Admins')) 'Domain Admins expected in Administrators'
Assert-True (-not (Has $lap 'local_admin_member')) 'Entra role SIDs expected on Entra joined devices'
Assert-True (-not (Has $weak 'task_binary_writable' 'task: \UserSync -> C:\Users\Public\sync.exe')) 'task running as Users is not a privilege escalation'
Assert-True (Has $weak 'risky_listener' 'tcp/5985 (WinRM over HTTP)') 'WinRM HTTP flagged on a workstation'
Assert-True (-not (Has $weak 'risky_listener' 'tcp/3306 (MySQL)')) 'loopback listener ignored'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'risky_listener' -and $_.Object -like 'tcp/5900*' }).Count 1 'same port on IPv4 and IPv6 reported once'
Assert-True ((Has $weak 'risky_listener' 'tcp/11434 (Ollama)') -and -not (Has $weak 'risky_listener' 'tcp/2375 (Docker API (no TLS))')) 'AI model server and Docker API: reported on a non-loopback address, ignored on loopback'
# 3.5: Secure Boot certificates, secrets in profiles, traces in the event logs, certification authority
# settings, Kernel DMA Protection, startup hooks, module folders, Remote Registry, remote SAM.
Assert-True ((Has $lap 'secure_boot_ca_2023_missing' 'Secure Boot certificates' 'Medium') -and -not (Has $hard 'secure_boot_ca_2023_missing') -and -not (Has $weak 'secure_boot_ca_2023_missing')) 'Secure Boot 2023 certificates: a laptop still on the 2011 chain is reported, a host that is current or has no Secure Boot is not'
Assert-True ((Has $lap 'kernel_dma_protection_off' 'Kernel DMA Protection' 'Low') -and -not (Has $hard 'kernel_dma_protection_off')) 'Kernel DMA Protection: a physical laptop without it is reported, a virtual machine is not'
Assert-True ((Has $weak 'developer_secrets_on_disk' 'profile: jsmith' 'High') -and @($weak.Findings | Where-Object { $_.Type -eq 'developer_secrets_on_disk' -and $_.Detail -match 'AWS access keys, Kubernetes credentials, npm token' }).Count -eq 1) 'developer secrets: three kinds in one profile are High and named, never their content'
Assert-True ((Has $weak 'event_log_cleared' 'Security log' 'High') -and (Has $lap 'event_log_cleared' 'System log' 'Medium') -and -not (Has $hard 'event_log_cleared')) 'cleared logs: the Security log is High, the System log Medium, a clean host has none'
Assert-True ((Has $weak 'defender_recent_detection' 'Defender detections (30 days)' 'High') -and (Has $weak 'defender_recent_detection' 'Defender protection switched off (30 days)' 'High') -and (Has $lap 'defender_recent_detection' 'Defender detections (30 days)' 'Medium') -and -not (Has $lap 'defender_recent_detection' 'Defender protection switched off (30 days)')) 'Defender events: a failed action or a protection switched off is High, a plain detection Medium'
Assert-True ((Has $weak 'service_install_suspicious' 'service: PSEXESVC' 'High') -and (Has $weak 'service_install_suspicious' 'service: WinUpdSvc' 'High') -and @($weak.Findings | Where-Object { $_.Type -eq 'service_install_suspicious' }).Count -eq 2) 'service installs: a program on a share and one in a user folder are reported by name'
Assert-True ((Has $dc 'adcs_ca_weak_config' 'CA setting: EDITF_ATTRIBUTESUBJECTALTNAME2' 'High') -and (Has $dc 'adcs_ca_weak_config' 'CA setting: IF_ENFORCEENCRYPTICERTREQUEST' 'Medium') -and (Has $dc 'adcs_ca_weak_config' 'CA setting: SID security extension disabled' 'High') -and (Has $dc 'adcs_ca_weak_config' 'CA web enrollment' 'Medium') -and -not (Has $hard 'adcs_ca_weak_config')) 'ADCS: ESC6, ESC11, ESC16 and web enrollment are judged on a certification authority; a host without one has nothing'
Assert-True ((Has $weak 'persistence_startup_hook' 'cmd.exe AutoRun (machine)' 'Medium') -and (Has $weak 'persistence_startup_hook' 'screen saver: jsmith' 'High') -and (Has $weak 'persistence_startup_hook' 'Active Setup: {0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9}' 'High') -and (Has $weak 'persistence_startup_hook' 'profiler variables: jsmith' 'High') -and -not (Has $hard 'persistence_startup_hook') -and @($weak.Findings | Where-Object { $_.Type -eq 'persistence_startup_hook' }).Count -eq 4) 'startup hooks: cmd AutoRun, a screen saver in a user folder, an unsigned Active Setup stub and per-user profiler variables are reported; Windows'' own Active Setup entry is not'
Assert-True ((Has $weak 'psmodulepath_writable' 'module folder: C:\Tools\PSModules' 'High') -and -not (Has $hard 'psmodulepath_writable')) 'PSModulePath: a folder every authenticated user may write is High, the stock ones are not reported'
Assert-True ((Has $weak 'remote_registry_running' 'service: RemoteRegistry' 'Low') -and (Has $weak 'restrict_remote_sam_missing' 'RestrictRemoteSAM' 'Low') -and -not (Has $hard 'restrict_remote_sam_missing') -and -not (Has $hard 'remote_registry_running')) 'Remote Registry and remote SAM: reported when on and unset, not on the hardened server'
$newTypes35 = @('secure_boot_ca_2023_missing', 'kernel_dma_protection_off', 'developer_secrets_on_disk', 'event_log_cleared', 'defender_recent_detection', 'service_install_suspicious', 'adcs_ca_weak_config', 'persistence_startup_hook', 'psmodulepath_writable', 'remote_registry_running', 'restrict_remote_sam_missing')
Assert-Equal @($hard.Findings | Where-Object { $_.Type -in $newTypes35 }).Count 0 '3.5 checks: the hardened server triggers none of them'
# A snapshot from a 3.4 collector has none of the new fields: they are listed as not evaluated, never as clean.
$old35 = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
$old35.boot.PSObject.Properties.Remove('secureBootServicing')
foreach ($f in 'securityPropertiesAvailable', 'restrictRemoteSam') { $old35.credentialProtection.PSObject.Properties.Remove($f) }
$old35.credentialExposure.PSObject.Properties.Remove('devSecrets')
foreach ($f in 'activeSetup', 'cmdAutoRun', 'screensavers', 'userProfilerEnv', 'psModulePath') { $old35.loadPoints.PSObject.Properties.Remove($f) }
$old35.PSObject.Properties.Remove('eventIndicators'); $old35.PSObject.Properties.Remove('adcs')
$old35.meta.sectionsCollected = @($old35.meta.sectionsCollected | Where-Object { $_ -notin 'eventIndicators', 'adcs' })
$old35Res = Invoke-HostChecks -Snapshot $old35 -Config $config
$old35Ne = @($old35Res.NotEvaluated | ForEach-Object { $_.Type })
$old35Types = @($newTypes35 | Where-Object { $_ -notin 'adcs_ca_weak_config', 'remote_registry_running' })
Assert-True (@($old35Types | Where-Object { $old35Ne -notcontains $_ }).Count -eq 0 -and @($old35Res.Findings | Where-Object { $_.Type -in $old35Types }).Count -eq 0) '3.5 checks: a snapshot from an older collector lists them as not evaluated and judges none of them'
Assert-True (Has $lap 'os_support_ending') 'Windows 11 23H2 Enterprise: support ending'
Assert-True (Has $weak 'os_unsupported' 'Windows 10 22H2 Home/Pro') 'Windows 10 22H2 Pro: out of support'

# Roles: checks that don't apply are neither findings nor "not evaluated".
foreach ($t in 'credential_guard_off', 'cached_logons_high', 'laps_not_configured', 'local_admin_member', 'rdp_enabled_workstation') {
    Assert-True (-not (Has $dc $t)) "dc: no $t finding"
    Assert-True (@($dc.NotEvaluated | Where-Object { $_.Type -eq $t }).Count -eq 0) "dc: $t not listed as not evaluated"
}
Assert-True (-not (Has $hard 'spooler_on_dc')) 'spooler check only on DCs'
Assert-True (Has $dc 'spooler_on_dc') 'spooler running on a DC'

# Not evaluated: never silently clean.
$neTypes = @($part.NotEvaluated | ForEach-Object { $_.Type } | Sort-Object)
Assert-Equal $neTypes.Count 76 'partial: checks not evaluated'
foreach ($t in 'defender_realtime_off', 'defender_tamper_off', 'defender_signatures_stale', 'defender_exclusion', 'asr_standard_rules_missing',
    'bitlocker_os_volume_off', 'bitlocker_tpm_only', 'bitlocker_data_volume_off', 'audit_policy_gaps', 'cmdline_audit_off', 'security_log_small',
    'local_admin_member', 'service_binary_writable', 'task_binary_writable', 'autorun_writable', 'credential_guard_off') {
    Assert-True ($neTypes -contains $t) "partial: $t not evaluated"
    Assert-True (-not (Has $part $t)) "partial: no $t finding"
}
Assert-True (@($part.NotEvaluated | Where-Object { $_.Type -eq 'defender_tamper_off' -and $_.Reason -match 'Passive Mode' }).Count -eq 1) 'passive Defender reason given'
Assert-True (@($part.NotEvaluated | Where-Object { $_.Type -eq 'service_binary_writable' -and $_.Reason -match 'SkipAcl' }).Count -eq 1) '-SkipAcl reason given'
Assert-True (@($part.NotEvaluated | Where-Object { $_.Type -eq 'bitlocker_tpm_only' -and $_.Reason -match "collection of 'bitlocker' failed" }).Count -eq 1) 'failed section reason given'
Assert-Equal @($weak.NotEvaluated).Count 0 'weak: everything evaluated'

# A failed parent section covers its children, not the other way round.
$snap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$snap.meta.collectionErrors = @([PSCustomObject]@{ section = 'defender'; message = 'Get-MpComputerStatus failed' })
$ne = @(Get-NotEvaluatedChecks -Snapshot $snap)
Assert-True (@($ne | Where-Object { $_.Type -eq 'defender_exclusion' }).Count -eq 1) "error on 'defender' covers 'defender.exclusions'"
$snap.meta.collectionErrors = @([PSCustomObject]@{ section = 'defender.exclusions'; message = 'not readable' })
$ne = @(Get-NotEvaluatedChecks -Snapshot $snap)
Assert-True (@($ne | Where-Object { $_.Type -eq 'defender_realtime_off' }).Count -eq 0) "error on 'defender.exclusions' leaves 'defender' checks alone"

# Determinism: ages come from the collection date, not today.
$again = Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json')
Assert-Equal ((@($again.Findings) | ForEach-Object { "$($_.Type)|$($_.Object)|$($_.Detail)" }) -join "`n") ((@($weak.Findings) | ForEach-Object { "$($_.Type)|$($_.Object)|$($_.Detail)" }) -join "`n") 'same snapshot, same findings'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'updates_stale' -and $_.Detail -match '140 days' -and $_.Detail -match 'hotfix list' }).Count -eq 1) 'patch age counted at collection time, from the hotfix list'

# AllowedAdmins.
$cfg2 = $config.Clone(); $cfg2.AllowedAdmins = @('CORP/Helpdesk', 'jsmith')
$w2 = Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json') $cfg2
Assert-Equal @($w2.Findings | Where-Object { $_.Type -eq 'local_admin_member' }).Count 1 '-AllowedAdmins by path and by bare name'

# Old collectors wrote empty lists as {}.
$legacy = Join-Path $work 'legacy\hostsnapshot_legacy.json'
New-Item -ItemType Directory -Path (Split-Path $legacy) -Force | Out-Null
$txt = [System.IO.File]::ReadAllText((Join-Path $fleet 'hostsnapshot_hardened.json'))
[System.IO.File]::WriteAllText($legacy, ($txt -replace '"exclusionPaths":\s*\[\s*\]', '"exclusionPaths":  {}'))
Assert-Equal @((Invoke-One $legacy).Findings).Count 3 'legacy {} for an empty list read as empty'

# ------------------------------------------------------------------ end to end
$out = Join-Path $work 'run1'
New-Item -ItemType Directory -Path $out -Force | Out-Null
# Zip input, plus an older snapshot of the same host that must be ignored.
$zipDir = Join-Path $work 'zipped'
New-Item -ItemType Directory -Path $zipDir -Force | Out-Null
Compress-Archive -LiteralPath (Join-Path $fleet 'hostsnapshot_laptop.json') -DestinationPath (Join-Path $zipDir 'hostsnapshot_LT-SALES-112_20261001080000.zip') -Force
& (Join-Path $PSScriptRoot 'New-SyntheticHostSnapshot.ps1') -Scenario laptop -OutFile (Join-Path $zipDir 'hostsnapshot_LT-SALES-112_old.json') -CollectedAtUtc '2026-01-01T08:00:00Z' 6>$null | Out-Null
$mainArgs = @{ Snapshot = @($fleet, $zipDir); OutHtml = (Join-Path $out 'r.html'); OutJsonl = (Join-Path $out 'r.jsonl'); OutRemediation = (Join-Path $out 'rem'); Nis2Acn = $true }
& (Join-Path $root 'HostBadger.ps1') @mainArgs *>&1 | Out-Null
$csv = @(Import-Csv (Join-Path $out 'r.csv'))
Assert-Equal $csv.Count 406 'end to end: findings CSV (zip read, older duplicate ignored)'
Assert-Equal @($csv | Where-Object { $_.Host -eq 'LT-SALES-112' -and $_.Type -eq 'os_support_ending' } | ForEach-Object { $_.Detail -match '39 days' }).Count 1 'newest snapshot of a host used'
$html = [System.IO.File]::ReadAllText((Join-Path $out 'r.html'))
Assert-True ($html -match 'Incomplete coverage' -and $html -match 'WKS-HR-004') 'report lists not evaluated checks with the host'
Assert-True ($html -match '5 hosts' -and $html -match 'Weakest: WKS-ACCT-017') 'fleet cards'
Assert-True ($html -notmatch '(?:href|src)\s*=\s*["'']?https?://(?!attack\.mitre\.org)' -and $html -notmatch 'url\(\s*["'']?https?:') 'report has no external links except MITRE'
$lines = @(Get-Content (Join-Path $out 'r.jsonl'))
Assert-Equal $lines.Count 411 'JSON Lines: 406 findings + 5 host summaries'
$parsed = @($lines | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Equal @($parsed | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-HR-004' -and $_.not_evaluated -eq 76 }).Count 1 'host summary carries the not evaluated count'
$id1 = @($parsed | Where-Object { $_.check -eq 'uac_disabled' })[0].finding_id
# Recent attacks: for each vector, the hosts a check of it reports something on (exposed), the hosts
# where none of its checks could be judged, and the rest. Not a detection: the condition on the host.
$raHosts = @(@(@($weak, 'WKS-ACCT-017', 'workstation'), @($hard, 'SRV-APP-02', 'server'), @($lap, 'LT-SALES-112', 'workstation'), @($dc, 'DC01', 'dc'), @($part, 'WKS-HR-004', 'workstation')) | ForEach-Object {
        [PSCustomObject]@{ Name = $_[1]; Role = $_[2]; NotEvaluated = @($_[0].NotEvaluated); OptionalOff = @($_[0].Off); PolicyOff = @($_[0].PolicyOff) } })
$raFleet = @(Get-RecentAttackCoverage -Hosts $raHosts -Findings $all)
Assert-Equal $raFleet.Count @((Get-RecentAttacks).attacks).Count 'recent attacks: every vector is judged on the fleet'
$raClick = @($raFleet | Where-Object { $_.Name -like 'ClickFix*' })[0]
Assert-True ($raClick -and @($raClick.Exposed) -contains 'WKS-ACCT-017' -and @($raClick.Exposed) -notcontains 'LT-SALES-112' -and @($raClick.HitChecks) -contains 'run_dialog_payload') 'recent attacks: the host with a pasted command is exposed to ClickFix, the others are not'
$raWsus = @($raFleet | Where-Object { $_.Name -like 'Updates taken over*' })[0]
Assert-True (@($raWsus.Exposed) -contains 'WKS-ACCT-017' -and @($raWsus.Covered) -contains 'DC01') 'recent attacks: a vector with one check is exposed where it fires and covered where it does not'
# A workstation is not exposed by a check that only applies to a domain controller, and a check the
# host could not judge leaves the vector not judged there instead of clean.
$raSpool = @($raFleet | Where-Object { $_.Name -like 'PrintNightmare*' })[0]
Assert-True (@($raSpool.Exposed) -contains 'WKS-ACCT-017' -and @($raSpool.Covered) -notcontains 'DC01') 'recent attacks: role-only checks count for the roles they apply to'
$raBlind = @($raFleet | Where-Object { @($_.Unknown) -contains 'WKS-HR-004' })
Assert-True ($raBlind.Count -gt 0 -and @($raBlind[0].Covered) -notcontains 'WKS-HR-004') 'recent attacks: a host whose checks could not be judged is listed apart, never as clean'
# A check that only makes a vector easier or worse ("related") is context: it is reported next to the
# vector and never puts a host in the exposed column by itself.
$raRelData = @(@((Get-RecentAttacks).attacks) | Where-Object { @($_.related).Count -gt 0 })
Assert-True ($raRelData.Count -gt 0) 'recent attacks: vectors carry their context checks apart from the condition they need'
Assert-Equal (@(@((Get-RecentAttacks).attacks) | ForEach-Object { $a0 = $_; @($a0.related) | Where-Object { @($a0.checks) -contains $_ } }) -join ',') '' 'no check is both the condition a vector needs and context for it'
$raRelChecks = @(@((Get-RecentAttacks).attacks) | ForEach-Object { @($_.related) } | Where-Object { $_ } | Select-Object -Unique)
Assert-Equal (@($raRelChecks | Where-Object { -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'every context check named in recent-attacks.json is in the catalog'
# A host whose only finding for a vector is a context check: Controlled Folder Access off without a
# shadow-copy finding does not make the host exposed to ransomware clearing the way back. It is
# reported as context, and the vector counts as nothing found.
$raCtxHost = @($raHosts | Where-Object { $_.Name -eq 'WKS-ACCT-017' })
$raCtxCov = @(Get-RecentAttackCoverage -Hosts $raCtxHost -Findings @([PSCustomObject]@{ Host = 'WKS-ACCT-017'; Type = 'controlled_folder_access_off' }))
$raCtxRansom = @($raCtxCov | Where-Object { $_.Name -like 'Ransomware clearing*' })[0]
Assert-True ($raCtxRansom -and @($raCtxRansom.Exposed).Count -eq 0 -and @($raCtxRansom.Covered) -contains 'WKS-ACCT-017' -and @($raCtxRansom.RelatedHit) -contains 'controlled_folder_access_off') 'recent attacks: a context check alone leaves the host out of the exposed column and is reported as context'
$raShadowCov = @(Get-RecentAttackCoverage -Hosts $raCtxHost -Findings @([PSCustomObject]@{ Host = 'WKS-ACCT-017'; Type = 'shadow_copies_disabled' }))
Assert-True (@(@($raShadowCov | Where-Object { $_.Name -like 'Ransomware clearing*' })[0].Exposed) -contains 'WKS-ACCT-017') 'recent attacks: the condition the vector needs does make the host exposed'
Assert-True ($html -match 'Would make it worse, but is not what it needs') 'report: the recent attacks panel names the context conditions apart'
Assert-True ($html -match 'Protection against recent attacks' -and $html -match 'exposed on \d+ host') 'report: the recent attacks panel is in the dashboard'
$raSum = @($parsed | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-ACCT-017' })[0]
# The ADCS vector needs a certification authority, which a workstation cannot have: it is left out of that host's total.
Assert-True ([int]$raSum.recent_attacks_total -eq ($raFleet.Count - 1) -and @($raSum.recent_attacks_exposed).Count -gt 0 -and [int]$raSum.recent_attacks_judged -gt 0) 'JSON Lines: the host summary carries the recent attacks it is exposed to'

# Attack paths: the chains of data\attack-paths.json, stage by stage. A stage is open when a check of
# it reports its condition, grey when nothing about it could be judged (never clean), and a chain is
# drawn for one host, never for the stages of several hosts put together.
$apFleet = @(Get-AttackPathStatus -Hosts $raHosts -Findings $all)
Assert-True ($apFleet.Count -gt 0) 'attack paths: the chains are judged on the fleet'
$apPaste = @($apFleet | Where-Object { $_.Id -eq 'paste_to_creds' })[0]
Assert-True ($apPaste -and @($apPaste.Complete) -contains 'WKS-ACCT-017' -and @($apPaste.Complete) -notcontains 'LT-SALES-112') 'attack paths: the weak host carries a complete chain, the hardened laptop does not'
Assert-Equal $apPaste.DrawnHost 'WKS-ACCT-017' 'attack paths: the chain is drawn for the worst of the hosts'
Assert-Equal $apPaste.OpenSteps $apPaste.TotalSteps 'attack paths: every stage of a complete chain is drawn open'
Assert-True (@($apPaste.Steps | Where-Object { $_.State -eq 'open' -and @($_.HitChecks) -contains 'run_dialog_payload' }).Count -eq 1) 'attack paths: a stage names the check that opened it'
# A chain of one role is judged on that role alone, and the laptop keeps the chains where it is clean.
$apDc = @($apFleet | Where-Object { $_.Id -eq 'dc_reach' })[0]
Assert-Equal (@(@($apDc.Complete) + @($apDc.Partial) + @($apDc.Blocked) + @($apDc.Unjudged)) -join ',') 'DC01' 'attack paths: a chain of a role is judged only on the hosts of that role'
$apLap = @(Get-AttackPathStatus -Hosts @($raHosts | Where-Object { $_.Name -eq 'LT-SALES-112' }) -Findings $all)
Assert-True (@($apLap | Where-Object { @($_.Blocked) -contains 'LT-SALES-112' }).Count -gt 0 -and @($apLap | Where-Object { @($_.Complete).Count -gt 0 }).Count -eq 0) 'attack paths: the hardened laptop has chains with nothing found and none complete'
# The host collected as a standard user: a stage nothing could be judged about is drawn apart, never
# clean, and the chain says so.
$apHr = @(Get-AttackPathStatus -Hosts @($raHosts | Where-Object { $_.Name -eq 'WKS-HR-004' }) -Findings $all)
$apHrBlind = @($apHr | Where-Object { [int]$_.BlindSteps -gt 0 })
Assert-True ($apHrBlind.Count -gt 0 -and @($apHrBlind[0].Steps | Where-Object { $_.State -eq 'unknown' -and @($_.BlindHosts) -contains 'WKS-HR-004' }).Count -gt 0) 'attack paths: on a host collected as a standard user a stage that could not be judged is drawn apart'
Assert-Equal (@($apHr | Where-Object { @($_.Complete).Count -gt 0 -and [int]$_.BlindSteps -gt 0 }).Count) 0 'attack paths: a chain with a stage nothing could be judged about is never complete'
# The data file: a renamed check, an unknown stage or a role no check covers must fail here, not leave
# a chain pointing at nothing.
$apData = Get-AttackPaths
Assert-True ($null -ne $apData -and @($apData.paths).Count -gt 0 -and @($apData.stages).Count -gt 0) 'data\attack-paths.json holds the chains and the stages'
Assert-Equal (@(@($apData.stages) | Where-Object { -not $_.id -or -not $_.name -or -not $_.short -or -not $_.mitre }).Count) 0 'every stage has an id, a name, a short label and a tactic'
$apStageIds = @(@($apData.stages) | ForEach-Object { "$($_.id)" })
$apBadRows = @()
foreach ($apP in @($apData.paths)) {
    if (-not $apP.id -or -not $apP.name -or -not $apP.why -or @($apP.roles).Count -eq 0 -or @($apP.steps).Count -lt 2) { $apBadRows += "$($apP.id)" }
    foreach ($apS in @($apP.steps)) { if ($apStageIds -notcontains "$($apS.stage)" -or -not $apS.needs -or @($apS.checks).Count -eq 0) { $apBadRows += "$($apP.id)/$($apS.stage)" } }
}
Assert-Equal ($apBadRows -join ',') '' 'every chain has an id, a name, a why, roles and at least two steps, and every step a known stage, what it needs and its checks'
$apChecks = @(@($apData.paths) | ForEach-Object { @($_.steps) } | ForEach-Object { @($_.checks) } | Where-Object { $_ } | Select-Object -Unique)
Assert-Equal (@($apChecks | Where-Object { -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'every check named in attack-paths.json is in the catalog'
Assert-Equal (@(@($apData.paths) | ForEach-Object { @($_.roles) } | Select-Object -Unique | Where-Object { $script:AllRoles -notcontains $_ }) -join ',') '' 'the chains name only roles the checks know'
$apEmpty = @()
foreach ($apP in @($apData.paths)) {
    foreach ($apS in @($apP.steps)) {
        foreach ($apR in @($apP.roles)) {
            if (@(@($apS.checks) | Where-Object { $script:CheckCatalog.Contains($_) -and $script:CheckCatalog[$_].Roles -contains $apR }).Count -eq 0) { $apEmpty += "$($apP.id)/$($apS.stage)/$apR" }
        }
    }
}
Assert-Equal ($apEmpty -join ',') '' 'every stage keeps at least one check for each role its chain is judged on'
Assert-True ($html -match "class='dash-panel dash-paths'" -and $html -match '<div class=.dash-panel-title.>Attack paths</div>' -and $html -match "<svg class='chain'") 'report: the attack paths panel and its chains are in the dashboard'
Assert-True (@([regex]::Matches($html, 'dash-panel dash-paths')).Count -gt 1) 'report: the attack paths panel follows the host selector (one per host besides the fleet)'
Assert-True ($html -match 'Chain drawn for WKS-ACCT-017') 'report: the panel says which host a chain is drawn for'
$apSum = @($parsed | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-ACCT-017' })[0]
Assert-True (@($apSum.attack_paths_complete).Count -gt 0 -and [int]$apSum.attack_paths_total -gt 0 -and [int]$apSum.attack_paths_judged -gt 0 -and [int]$apSum.attack_paths_open_stages -gt 0) 'JSON Lines: the host summary carries the chains complete on the host'
$apSumLap = @($parsed | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'LT-SALES-112' })[0]
Assert-Equal (@($apSumLap.attack_paths_complete).Count) 0 'JSON Lines: a host with no complete chain says so'
$apBlock = if ($html -match '(?s)<script type="application/json" id="hostbadger-summary">(.*?)</script>') { $Matches[1] | ConvertFrom-Json } else { $null }
Assert-True ($apBlock -and @($apBlock.hosts | Where-Object { $null -eq $_.attackPaths -or $null -eq $_.attackPaths.total }).Count -eq 0) 'report: the overview block carries the attack paths of every host'
# The block also carries the complete chains stage by stage: that is what -AiReport reads to build the
# same AI prompt as the analysis, so a chain there must name a chain of the catalog and real checks.
$apBlockChains = @(@($apBlock.hosts | Where-Object { $_.name -eq 'WKS-ACCT-017' })[0].attackPaths.chains)
Assert-True ($apBlockChains.Count -gt 0 -and @($apBlockChains | Where-Object { -not $_.id -or @($_.stages).Count -eq 0 }).Count -eq 0) 'report: the overview block carries the complete chains with their stages'
Assert-Equal (@($apBlockChains | ForEach-Object { "$($_.id)" } | Where-Object { @(@((Get-AttackPaths).paths) | ForEach-Object { "$($_.id)" }) -notcontains $_ }) -join ',') '' 'the overview block names only chains of attack-paths.json'
Assert-Equal (@($apBlockChains | ForEach-Object { @($_.stages) } | ForEach-Object { @($_.checks) } | Where-Object { -not $script:CheckCatalog.Contains("$_") }) -join ',') '' 'every check in a chain of the overview block is in the catalog'
# Where to break a chain: only a chain complete on the host it is drawn for carries one, the stage is
# open there, exactly one stage is marked, and nothing cheaper was left aside (a stage every reported
# check of which has a fix script counts first, then the fewest checks, then the earliest stage).
$apBreak = @($apFleet | Where-Object { $_.Break })
Assert-True ($apBreak.Count -gt 0) 'attack paths: a complete chain says which stage breaks it'
Assert-Equal (@($apFleet | Where-Object { $_.Break -and @($_.Complete).Count -eq 0 }).Count) 0 'attack paths: a chain complete on no host names no stage to break'
$apBreakBad = @()
foreach ($apP in $apBreak) {
    $apMark = @($apP.Steps | Where-Object { $_.IsBreak })
    if ($apMark.Count -ne 1) { $apBreakBad += "$($apP.Id): $($apMark.Count) stage(s) marked"; continue }
    if ("$($apMark[0].StageId)" -ne "$($apP.Break.StageId)") { $apBreakBad += "$($apP.Id): marks $($apMark[0].StageId)" }
    if ("$($apMark[0].State)" -ne 'open') { $apBreakBad += "$($apP.Id): the marked stage is not open" }
    if ((@($apMark[0].DrawnChecks) -join ',') -ne (@($apP.Break.Checks) -join ',')) { $apBreakBad += "$($apP.Id): checks other than the drawn host's" }
    foreach ($apS in @($apP.Steps | Where-Object { $_.State -eq 'open' -and -not $_.IsBreak })) {
        $apFixable = @(@($apS.DrawnChecks) | Where-Object { $script:FixTypes.ContainsKey("$_") }).Count -eq @($apS.DrawnChecks).Count
        if ($apFixable -and -not [bool]$apP.Break.Scripted) { $apBreakBad += "$($apP.Id)/$($apS.StageId) has a script for every check" }
        if ($apFixable -eq [bool]$apP.Break.Scripted -and @($apS.DrawnChecks).Count -lt @($apP.Break.Checks).Count) { $apBreakBad += "$($apP.Id)/$($apS.StageId) takes fewer settings" }
    }
}
Assert-Equal ($apBreakBad -join '; ') '' 'attack paths: one open stage is marked, it names what reported on the host the chain is drawn for, and no other open stage of it is cheaper'
$apRelay = @($apFleet | Where-Object { $_.Id -eq 'relay_to_lateral' })[0]
Assert-Equal "$($apRelay.Break.StageId)" 'lateral_movement' 'attack paths: the relay chain is broken where signing is required, the one stage with a fix script for every check that reported'
Assert-True ([bool]$apRelay.Break.Scripted -and [int]$apRelay.Break.FixCount -eq @($apRelay.Break.Checks).Count) 'attack paths: a stage every reported check of which has a fix script is marked as such'
# A host the chain is not judged on (its role leaves fewer than two stages) must leave nothing in the
# stages of the hosts it was read with, and a stage lists its checks in its own order, not in the order
# the hosts happened to be given in.
$apStepBad = @()
foreach ($apP in $apFleet) {
    $apJudgedOn = @(@($apP.Complete) + @($apP.Partial) + @($apP.Blocked) + @($apP.Unjudged))
    foreach ($apS in @($apP.Steps)) {
        foreach ($apN in @(@($apS.OpenHosts) + @($apS.BlindHosts))) { if ($apJudgedOn -notcontains $apN) { $apStepBad += "$($apP.Id)/$($apS.StageId): $apN" } }
        $apOrder = @(@($apS.Checks) | Where-Object { @($apS.HitChecks) -contains $_ })
        if ((@($apS.HitChecks) -join ',') -ne ($apOrder -join ',')) { $apStepBad += "$($apP.Id)/$($apS.StageId): order" }
    }
}
Assert-Equal ($apStepBad -join '; ') '' 'attack paths: a stage names only hosts the chain is judged on, with its checks in the order of the stage'
Assert-True ($html -match 'Break it at: ' -and $html -match "class='chain-open chain-break'" -and $html -match 'close this one first') 'report: the panel says where to break a complete chain and outlines that stage'
Assert-True (@($apSum.attack_paths_break).Count -gt 0 -and @($apSum.attack_paths_break | Where-Object { "$_" -notmatch '^[a-z0-9_]+:[a-z0-9_]+$' }).Count -eq 0 -and @($apSum.attack_paths_break_checks).Count -gt 0) 'JSON Lines: the host summary carries the stage that breaks each complete chain and the checks to settle'
Assert-Equal (@($apSumLap.attack_paths_break).Count) 0 'JSON Lines: a host with no complete chain names no stage to break'
Assert-Equal (@($apBlockChains | Where-Object { -not $_.break -or @($_.breakChecks).Count -eq 0 } | ForEach-Object { "$($_.id)" }) -join ',') '' 'report: every complete chain of the overview block carries the stage that breaks it (what -AiReport reads back)'

# Exceptions and comparison on a second run where the weak host fixed UAC.
$fixed = Join-Path $work 'fleet2'
New-Item -ItemType Directory -Path $fixed -Force | Out-Null
foreach ($f in Get-ChildItem $fleet -Filter *.json) { if ($f.Name -notmatch 'partial') { Copy-Item $f.FullName $fixed } }
$wj = Join-Path $fixed 'hostsnapshot_weak.json'
[System.IO.File]::WriteAllText($wj, ([System.IO.File]::ReadAllText($wj) -replace '"enableLua":\s*0', '"enableLua":  1'))
$exc = Join-Path $work 'exceptions.json'
@(
    [ordered]@{ type = 'smb1_server_enabled'; host = 'WKS-ACCT-017'; object = '*'; reason = 'legacy scanner, replacement ordered'; owner = 'it-ops'; expires = '2027-01-31' },
    [ordered]@{ type = 'netbios_enabled'; host = '*'; object = '*'; reason = 'needed by the label printers'; owner = 'it-ops'; expires = '' },
    [ordered]@{ type = 'guest_enabled'; host = '*'; object = '*'; reason = 'expired on purpose'; owner = 'it-ops'; expires = '2026-01-01' }
) | ConvertTo-Json | Set-Content -LiteralPath $exc -Encoding UTF8
$out2 = Join-Path $work 'run2'
New-Item -ItemType Directory -Path $out2 -Force | Out-Null
$args2 = @{ Snapshot = @($fixed); OutHtml = (Join-Path $out2 'r.html'); OutJsonl = (Join-Path $out2 'r.jsonl'); CompareTo = (Join-Path $out 'r.csv'); ExceptionsFile = $exc }
& (Join-Path $root 'HostBadger.ps1') @args2 *>&1 | Out-Null
$csv2 = @(Import-Csv (Join-Path $out2 'r.csv'))
# 365 - 5 (partial host not collected; with it gone the hardened server shares its LocalAdm password with nobody) - 1 (UAC fixed) - 1 (SMBv1 accepted) - 2 (NetBIOS accepted) = 356
Assert-Equal $csv2.Count 397 'second run: fixed, accepted and missing-host findings gone'
Assert-True (@($csv2 | Where-Object { $_.Type -eq 'guest_enabled' }).Count -eq 1) 'expired exception ignored'
$j2 = @(Get-Content (Join-Path $out2 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
$resolved = @($j2 | Where-Object { $_.event_type -eq 'resolved' })
Assert-True (@($resolved | Where-Object { $_.check -eq 'uac_disabled' -and $_.finding_id -eq $id1 }).Count -eq 1) 'fixed finding resolved, same finding_id'
Assert-True (@($resolved | Where-Object { $_.host -eq 'WKS-HR-004' }).Count -eq 0) 'host missing from the run is not "resolved"'
$html2 = [System.IO.File]::ReadAllText((Join-Path $out2 'r.html'))
Assert-True ($html2 -match 'Accepted risks' -and $html2 -match 'Expired exceptions ignored') 'report shows accepted and expired exceptions'

# Hosts analyzed at once (-Threads): the same CSV and JSON Lines as one at a time, on both editions.
$thrOut = Join-Path $work 'threads'
foreach ($n in 1, 3) { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $thrOut "t$n.html") -OutJsonl (Join-Path $thrOut "t$n.jsonl") -Threads $n -NoLog *>&1 | Out-Null }
Assert-True ([System.IO.File]::ReadAllText((Join-Path $thrOut 't1.csv')) -ceq [System.IO.File]::ReadAllText((Join-Path $thrOut 't3.csv'))) 'threads: three hosts at once give the same findings CSV as one at a time'
Assert-True ([System.IO.File]::ReadAllText((Join-Path $thrOut 't1.jsonl')) -ceq [System.IO.File]::ReadAllText((Join-Path $thrOut 't3.jsonl'))) 'threads: and the same JSON Lines'
$thrRows = @(Invoke-HostAnalysisParallel -Snapshots @{ A = (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')); B = (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_dc.json')) } -Names @('B', 'A') -Config $config -Threads 2 -SkipStig $false)
Assert-Equal (($thrRows | ForEach-Object { "$($_.Name):$(@($_.Findings).Count)" }) -join ',') "DC01:$(@($dc.Findings).Count),WKS-ACCT-017:$(@($weak.Findings).Count)" 'threads: the rows come back in the order asked, with the findings of one host at a time'
$thrBad = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_laptop.json'); $thrBad.meta.collectedAtUtc = $null
$thrErr = try { $null = Invoke-HostAnalysisParallel -Snapshots @{ X = $thrBad } -Names @('X') -Config $config -Threads 1 -SkipStig $false; '' } catch { "$($_.Exception.Message)" }
Assert-True ($thrErr -match 'collectedAtUtc missing') "threads: a host that cannot be analyzed stops the run, as one at a time ($thrErr)"

# Score history (-History): a first run, then the same hosts collected a week later with UAC fixed on the
# weak host; the same snapshots analyzed again replace their lines.
$histOut = Join-Path $work 'history'
$histFile = Join-Path $histOut 'hostbadger-history.csv'
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $histOut 'a.html') -OutJsonl (Join-Path $histOut 'a.jsonl') -History $histFile -NoLog *>&1 | Out-Null
$histLater = Join-Path $work 'fleet_later'
New-Item -ItemType Directory -Path $histLater -Force | Out-Null
foreach ($f in Get-ChildItem $fleet -Filter *.json) {
    $txt = [System.IO.File]::ReadAllText($f.FullName) -replace '"collectedAtUtc":\s*"2026-10-01T08:00:00Z"', '"collectedAtUtc": "2026-10-08T08:00:00Z"'
    if ($f.Name -match 'weak') { $txt = $txt -replace '"enableLua":\s*0', '"enableLua":  1' }
    [System.IO.File]::WriteAllText((Join-Path $histLater $f.Name), $txt)
}
foreach ($n in 'b', 'c') { & (Join-Path $root 'HostBadger.ps1') -Snapshot $histLater -OutHtml (Join-Path $histOut "$n.html") -OutJsonl (Join-Path $histOut "$n.jsonl") -History $histFile -NoLog *>&1 | Out-Null }
$histLines = @(Get-Content -LiteralPath $histFile)
Assert-Equal $histLines[0] 'host,collected_utc,score,grade,critical,high,medium,low,findings,not_evaluated,tool_version' 'history: header'
Assert-Equal ($histLines.Count - 1) 10 'history: two snapshots of five hosts (the third run replaced the lines of the second)'
$sumA = @(Get-Content (Join-Path $histOut 'a.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-ACCT-017' })[0]
$sumC = @(Get-Content (Join-Path $histOut 'c.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-ACCT-017' })[0]
Assert-True ($null -eq $sumA.score_previous -and $null -eq $sumA.score_change -and $sumA.score_history_points -eq 1) 'history: a first run has no previous score'
Assert-True ($sumC.score_previous -eq $sumA.score -and $sumC.score_change -eq ($sumC.score - $sumA.score) -and $sumC.score_history_points -eq 2 -and (ConvertTo-UtcDate $sumC.score_previous_collected).ToString("yyyy-MM-ddTHH:mm", [Globalization.CultureInfo]::InvariantCulture) -eq "2026-10-01T08:00") "history: the later run names the previous score and the change ($($sumA.score) -> $($sumC.score))"
$htmlC = [System.IO.File]::ReadAllText((Join-Path $histOut 'c.html'))
Assert-True ($htmlC -match '<th>Trend</th>' -and $htmlC -match "class='trend'" -and $htmlC -match 'since 2026-10-01 \(2 runs\)') 'history: the Hosts table draws the trend'
Assert-True ([System.IO.File]::ReadAllText((Join-Path $histOut 'a.html')) -notmatch '<th>Trend</th>') 'history: no Trend column before a second run'
$sumJsonC = if ($htmlC -match '(?s)<script type="application/json" id="hostbadger-summary">(.*?)</script>') { $Matches[1] | ConvertFrom-Json } else { $null }
Assert-True (@($sumJsonC.hosts | Where-Object { @($_.trend).Count -eq 2 -and $null -ne $_.scoreChange }).Count -eq 5) 'history: the summary block carries the trend of every host for the window'
$notHist = Join-Path $histOut 'notes.csv'
[System.IO.File]::WriteAllText($notHist, "name,value`nkeep,me`n")
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $histOut 'd.html') -History $notHist -NoLog *>&1 | Out-Null
Assert-Equal ([System.IO.File]::ReadAllText($notHist)) "name,value`nkeep,me`n" 'history: a file that is not a score history is left alone'
# The menu and the window keep the history next to their reports.
foreach ($ln in 'Start-HostBadger.ps1', 'Start-HostBadgerGui.ps1') { Assert-True ([System.IO.File]::ReadAllText((Join-Path $root $ln)) -match "\`$ap\['History'\] = .*'hostbadger-history\.csv'") "history: $ln passes -History next to the report" }

# Organization policy (-PolicyFile): the checks it turns off do not run, are not "not evaluated", are
# listed with their reason, and a name that matches no check stops the run.
$polFile = Join-Path $work 'policy.json'
[ordered]@{ name = 'Contoso baseline'; disabledChecks = @([ordered]@{ check = 'bloatware_installed'; reason = 'consumer apps allowed on this fleet' }, 'stig_*', 'service_binary_writable') } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $polFile -Encoding UTF8
$polOut = Join-Path $work 'policy'
New-Item -ItemType Directory -Path $polOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $polOut 'r.html') -OutJsonl (Join-Path $polOut 'r.jsonl') -PolicyFile $polFile *>&1 | Out-Null
$polCsv = @(Import-Csv (Join-Path $polOut 'r.csv'))
$baseCsv = @(Import-Csv (Join-Path $out 'r.csv'))
$polGone = @($baseCsv | Where-Object { $_.Type -eq 'bloatware_installed' -or $_.Type -like 'stig_*' -or $_.Type -eq 'service_binary_writable' }).Count
Assert-True ($polGone -gt 0 -and $polCsv.Count -eq $baseCsv.Count - $polGone -and @($polCsv | Where-Object { $_.Type -like 'stig_*' -or $_.Type -in 'bloatware_installed', 'service_binary_writable' }).Count -eq 0) 'policy: the checks it turns off (exact names and a pattern) leave the report, and nothing else does'
$polHr = @(Get-Content (Join-Path $polOut 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-HR-004' })[0]
Assert-True (@($polHr.policy_disabled_checks) -contains 'service_binary_writable' -and @($polHr.not_evaluated_checks) -notcontains 'service_binary_writable' -and $polHr.not_evaluated -eq 74) 'policy: a check it turns off is listed apart, not as "not evaluated" (76 less service_binary_writable and stig_defender)'
$polHtml = [System.IO.File]::ReadAllText((Join-Path $polOut 'r.html'))
Assert-True ($polHtml -match 'Turned off by the policy &ldquo;Contoso baseline&rdquo;' -and $polHtml -match 'consumer apps allowed on this fleet') 'policy: the report names the policy, the checks and the reason'
$polBad = Join-Path $work 'policy_bad.json'
[ordered]@{ disabledChecks = @('bloatware_instaled') } | ConvertTo-Json | Set-Content -LiteralPath $polBad -Encoding UTF8
$polErr = ''; try { $null = Import-HostBadgerPolicy $polBad } catch { $polErr = $_.Exception.Message }
Assert-True ($polErr -match "'bloatware_instaled' matches no check") 'policy: a check name with a typo stops the run'
Assert-Equal (@((Import-HostBadgerPolicy (Join-Path $root 'examples\policy.example.json')).Disabled.Keys) -join ',') 'bloatware_installed,sysmon_missing,stig_firefox' 'policy: the example policy names real checks'
# Essential Eight: a requirement whose checks are all turned off is not judged "met".
$polCfg = $config.Clone(); $polCfg.DisabledChecks = [ordered]@{ app_control_not_enforced = '' }
$polRes = Invoke-HostChecks -Snapshot (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')) -Config $polCfg
$polE8 = Get-E8Maturity -Role 'workstation' -Findings $polRes.Findings -NotEvaluated $polRes.NotEvaluated -Off (@($polRes.Off) + @($polRes.PolicyOff)) -StigByType $polRes.StigByType -SkipStig $false -Office $false
$polReqs = @($polE8.Values | ForEach-Object { $_.Requirements } | Where-Object { @($_.Checks).Count -gt 0 -and @($_.Checks | Where-Object { $_ -ne 'app_control_not_enforced' }).Count -eq 0 })
Assert-True (@($polRes.PolicyOff) -contains 'app_control_not_enforced' -and $polReqs.Count -gt 0 -and @($polReqs | Where-Object { $_.State -eq 'met' }).Count -eq 0) 'policy: an Essential Eight requirement judged only by a check it turns off is not "met"'

# ------------------------------------------------------------------ remediation scripts
# Level A only. The scripts are generated text and HostBadger never runs them. Only hosts with a
# fixable finding get a per-host file.
$remFiles = @(Get-ChildItem (Join-Path $out 'rem') -Filter 'remediate_*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name)
Assert-Equal ($remFiles.Name -join ',') 'remediate_DC01.ps1,remediate_LT-SALES-112.ps1,remediate_WKS-ACCT-017.ps1' 'remediation: a script only for hosts with a fixable finding'
$remWeak = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc '2026-10-01 08:00' -ToolVersion 'test'
$remDc = New-RemediationScript -HostName 'DC01' -Role 'dc' -Findings $all -Config $config -CollectedUtc '2026-10-01 08:00' -ToolVersion 'test'
Assert-Equal "$($remWeak.ActionCount)/$($remWeak.FixableFindings)/$($remWeak.TotalFindings)" '94/92/341' 'remediation: weak host settings / findings with a script / findings'
Assert-Equal "$($remDc.ActionCount)/$($remDc.FixableFindings)/$($remDc.TotalFindings)" '8/8/35' 'remediation: domain controller settings / findings with a script / findings'
Assert-Equal @(New-RemediationScript -HostName 'SRV-APP-02' -Role 'server' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test').ActionCount 0 'remediation: hardened server has nothing to fix'
# Every check type that promises a script must produce one for at least one finding of the fleet. A
# typo in an Object would otherwise hide it.
$roleOf = @{ 'WKS-ACCT-017' = 'workstation'; 'SRV-APP-02' = 'server'; 'LT-SALES-112' = 'workstation'; 'DC01' = 'dc'; 'WKS-HR-004' = 'workstation' }
# $allWithConfig holds the findings of the cases the fleet cannot show on its own (the spooler on a
# server with no printer, the catalogs): a fix promised for one of those counts too.
$fixPool = @(@($all) + @($allWithConfig) | Where-Object { $_ })
$noScript = @($script:FixTypes.Keys | Where-Object { $ty = $_; @($fixPool | Where-Object { $_.Type -eq $ty -and @(Get-RemediationActions -Finding $_ -Role $roleOf[$_.Host] -Config $config).Count -gt 0 }).Count -eq 0 })
Assert-Equal ($noScript -join ',') '' 'remediation: every promised fix produces a script line'
Assert-Equal @($script:FixTypes.Keys | Where-Object { -not $script:CheckCatalog.Contains($_) }).Count 0 'remediation: every fix type is a check in the catalog'
foreach ($rf in $remFiles) {
    $rtxt = [System.IO.File]::ReadAllText($rf.FullName)
    $perr = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($rtxt, [ref]$null, [ref]$perr)
    Assert-Equal @($perr).Count 0 "remediation: $($rf.Name) parses"
    Assert-True ($rtxt -notmatch '(?i)Invoke-Expression|\biex\b|DownloadString|DownloadFile|Start-Process|-EncodedCommand|FromBase64String|Add-Type|Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|Remove-Item\b(?!Property)') "remediation: $($rf.Name) has no download, hidden code or deletion"
    Assert-True ($rtxt -match '\[switch\]\$Apply' -and $rtxt -match 'if \(-not \$Apply\) \{ return \}') "remediation: $($rf.Name) previews unless -Apply"
    Assert-True (@([regex]::Matches($rtxt, "(?m)^Set-HbRegistry .*? -Path '([^']+)'") | Where-Object { $_.Groups[1].Value -notmatch '^HKLM:\\' }).Count -eq 0) "remediation: $($rf.Name) touches only HKLM registry paths"
}
# Remediation profiles (data\remediation-profiles.json): the tiers nest, every item quotes its rule and keeps
# to HKLM, apps stay off servers, and the script parses, previews, marks what cannot be undone and writes a
# setting that a finding already fixes once.
$rpData = Get-RemediationProfileData
$rpIds = @($rpData.Items | ForEach-Object { "$($_.id)" })
Assert-True ($rpIds.Count -gt 0 -and @($rpIds | Sort-Object -Unique).Count -eq $rpIds.Count -and @($rpData.Items | Where-Object { "$($_.tier)" -notin 'essential', 'recommended', 'strict' -or "$($_.kind)" -notin 'reg', 'service', 'feature', 'fwrule', 'task', 'capability' -or "$($_.ref)" -notmatch '^(CIS \d|Essential Eight ML\d|HostBadger strict)' -or ("$($_.kind)" -eq 'reg' -and "$($_.path)" -notmatch '^HKLM:\\') }).Count -eq 0) 'remediation profiles: unique ids, known tiers and kinds, every item quotes its rule, registry under HKLM only'
# PowerShell transcription: the policy's output directory belongs with EnableTranscripting, or every
# transcript lands in the user's Documents folder. The fix and the Strict item must name the same one.
$tsFix = @(Get-RemediationActions -Finding @($weak.Findings | Where-Object { $_.Type -eq 'powershell_transcription_off' })[0] -Role 'workstation' -Config $config)
$tsItem = @($rpData.Items | Where-Object { "$($_.id)" -eq 'powershell-transcription-dir' })[0]
Assert-True (@($tsFix | Where-Object { $_.Name -eq 'EnableTranscripting' -and $_.Value -eq 1 }).Count -eq 1 -and @($tsFix | Where-Object { $_.Name -eq 'OutputDirectory' -and $_.Type -eq 'ExpandString' -and "$($_.Value)" -eq $script:PsTranscriptDir }).Count -eq 1 -and $tsItem -and "$($tsItem.value)" -eq $script:PsTranscriptDir -and "$($tsItem.type)" -eq 'ExpandString' -and $script:PsTranscriptDir -match '^%USERPROFILE%\\') 'PowerShell transcription: the fix and the Strict profile item set the same transcript folder, a REG_EXPAND_SZ under the user profile'
# The fix for the missing half sets only that half: transcription is already on, so a second write of
# EnableTranscripting would be a change the finding did not ask for.
$tsDirFix = @(Get-RemediationActions -Finding @($lap.Findings | Where-Object { $_.Type -eq 'powershell_transcription_no_dir' })[0] -Role 'workstation' -Config $config)
Assert-True (@($tsDirFix).Count -eq 1 -and $tsDirFix[0].Kind -eq 'reg' -and $tsDirFix[0].Name -eq 'OutputDirectory' -and $tsDirFix[0].Type -eq 'ExpandString' -and "$($tsDirFix[0].Value)" -eq $script:PsTranscriptDir -and "$($tsDirFix[0].Path)" -like 'HKLM:\*') 'PowerShell transcription: the fix for the missing output directory sets that one value, to the same folder'
$rpE = @(Get-ProfileActions -ProfileName 'Essential' -Role 'workstation' | ForEach-Object { $_.Id })
$rpR = @(Get-ProfileActions -ProfileName 'Recommended' -Role 'workstation' | ForEach-Object { $_.Id })
$rpS = @(Get-ProfileActions -ProfileName 'Strict' -Role 'workstation')
Assert-True ($rpE.Count -lt $rpR.Count -and $rpR.Count -lt $rpS.Count -and @($rpE | Where-Object { $rpR -notcontains $_ }).Count -eq 0 -and @($rpR | Where-Object { @($rpS | ForEach-Object { $_.Id }) -notcontains $_ }).Count -eq 0) 'remediation profiles: Essential is in Recommended, Recommended in Strict'
Assert-True (@($rpS | Where-Object { $_.Kind -eq 'appx' }).Count -gt 0 -and @(Get-ProfileActions -ProfileName 'Strict' -Role 'server' | Where-Object { $_.Kind -eq 'appx' -or $_.Id -eq 'recommended/svc-xbox-auth' }).Count -eq 0 -and @(Get-ProfileActions -ProfileName 'Recommended' -Role 'workstation' | Where-Object { $_.Kind -eq 'appx' -or $_.NoUndo }).Count -eq 0) 'remediation profiles: apps and workstation-only items stay off servers; nothing irreversible below Strict'
$rpDebloat = @(Get-ProfileActions -ProfileName '' -Role 'workstation' -Debloat)
$rpDebItems = @($rpData.Items | Where-Object { $_.debloat -and @($_.roles) -contains 'workstation' })
Assert-True ($rpDebItems.Count -gt 0 -and @($rpDebItems | Where-Object { "$($_.category)" -eq 'privacy' -or "$($_.category)" -eq 'hardening' }).Count -eq 0 -and $rpDebloat.Count -eq @($script:BloatwareApps | Where-Object { $_.Appx }).Count + $rpDebItems.Count -and @($rpDebloat | Where-Object { $_.Kind -ne 'appx' -and $_.Id -notmatch '/(svc-|fax-|workfolders-|cap-)' }).Count -eq 0) 'remediation profiles: -Debloat on its own adds the app removals and the unused consumer services and components, nothing else'
$rpPriv = @(Get-ProfileActions -ProfileName '' -Role 'workstation' -Privacy)
$rpPrivAll = @($rpData.Items | Where-Object { "$($_.category)" -eq 'privacy' -and @($_.roles) -contains 'workstation' })
Assert-True ($rpPriv.Count -gt 0 -and $rpPriv.Count -eq $rpPrivAll.Count -and @(Get-ProfileActions -ProfileName 'Essential' -Role 'workstation' -Privacy).Count -eq $rpE.Count + @($rpPrivAll | Where-Object { "$($_.tier)" -ne 'essential' }).Count) 'remediation profiles: -Privacy adds the privacy settings of every tier and nothing else'
$rpDt = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test' -Debloat -Privacy
Assert-True ($rpDt.ProfileActions -eq $rpPriv.Count + $rpDebloat.Count -and $rpDt.Text -match '# ---- privacy: ' -and $rpDt.Text -notmatch '# ---- profile ' -and $rpDt.Text -match 'come from the removal of preinstalled apps and the privacy and telemetry settings') 'remediation profiles: debloat and telemetry only adds no hardening setting'
# The launcher's profile question: only the choices on screen, anything else is asked again.
$lnAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Start-HostBadger.ps1'), [ref]$null, [ref]$null)
$lnFns = @($lnAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Read-RemediationProfile', 'Set-ProfileParams' }, $true))
. ([scriptblock]::Create($lnAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:ProfileNames' }, $true).Extent.Text))
foreach ($fn in $lnFns) { . ([scriptblock]::Create($fn.Extent.Text)) }
$rpAnswers = New-Object System.Collections.Generic.Queue[string]
function Read-Line { param([string]$Prompt) $rpAnswers.Dequeue() }
foreach ($x in '1', 'x', 'd') { $rpAnswers.Enqueue($x) }
$rpPick = Read-RemediationProfile '' 6>$null
$rpLeft = $rpAnswers.Count
$rpAnswers.Enqueue(''); $rpPick2 = Read-RemediationProfile 'Strict' 6>$null
$rpPar = @{}; Set-ProfileParams $rpPar 'DebloatTelemetry'
Assert-True ($rpPick -eq 'DebloatTelemetry' -and $rpLeft -eq 0 -and $rpPick2 -eq 'Strict' -and $rpPar.RemediationDebloat -and $rpPar.RemediationPrivacy -and -not $rpPar.ContainsKey('RemediationProfile')) 'launcher: the profile question refuses a choice that is not on screen, D gives debloat and telemetry only'
Remove-Item Function:\Read-Line
$rpScript = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc '2026-10-01 08:00' -ToolVersion 'test' -ProfileName 'Strict'
$rpText = $rpScript.Text
$perr = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($rpText, [ref]$null, [ref]$perr)
Assert-True (@($perr).Count -eq 0 -and $rpText -match 'if \(-not \$Apply\) \{ return \}' -and $rpText -match "(?m)^Set-HbRegistry .*'RunAsPPL'.* -NoUndo\r?$" -and $rpText -match '(?m)^Remove-HbAppx ' -and $rpText -match "(?m)^Set-HbTask -Id 'strict/task-ceip-consolidator' " -and $rpText -match "(?m)^Remove-HbCapability -Id 'strict/cap-steps-recorder' -Name 'App.StepsRecorder'" -and $rpText -match '(?m)^Set-HbFwRule .*wmic\.exe' -and @([regex]::Matches($rpText, "(?m)^Set-HbRegistry .*? -Path '([^']+)'") | Where-Object { $_.Groups[1].Value -notmatch '^HKLM:\\' }).Count -eq 0) 'remediation profiles: the Strict script parses, previews, marks what cannot be undone, blocks the download tools, removes apps, registry under HKLM only'
Assert-True ($rpScript.ActionCount -eq $remWeak.ActionCount + $rpScript.ProfileActions -and @([regex]::Matches($rpText, "(?m)^Set-HbRegistry .*-Path 'HKLM:\\SOFTWARE\\Classes\\\.js' ")).Count -eq 1 -and $rpText -match 'come from the Strict remediation profile') 'remediation profiles: a setting a finding already fixes is written once, and the header counts the profile'
# Essential changes nothing the user sees: no CTRL+ALT+DEL, screen lock, prompts or Xbox services.
$rpEss = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test' -ProfileName 'Essential'
$rpRec = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test' -ProfileName 'Recommended'
Assert-True (@($rpEss.UxLeftOut).Count -gt 0 -and $rpEss.Text -notmatch "(?m)^Set-HbRegistry .*'(DisableCAD|DontDisplayLastUserName|InactivityTimeoutSecs)'" -and $rpEss.Text -match '# ---- left out by the Essential profile' -and $rpEss.Text -notmatch "Id 'essential/svc-xbox" -and $rpRec.Text -match "(?m)^Set-HbRegistry .*'DisableCAD'" -and $rpEss.TotalFindings -eq $rpRec.TotalFindings) 'remediation profiles: Essential leaves out the fixes that change what the user sees, Recommended applies them'
Assert-True (@(New-RemediationScript -HostName 'SRV-APP-02' -Role 'server' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test' -ProfileName 'Essential').ActionCount -gt 0) 'remediation profiles: a host without a fixable finding still gets the profile'
$rpOut = Join-Path $work 'rp'
& (Join-Path $root 'HostBadger.ps1') -Snapshot (Join-Path $fleet 'hostsnapshot_hardened.json') -OutHtml (Join-Path $rpOut 'r.html') -OutRemediation (Join-Path $rpOut 'rem') -RemediationProfile Recommended *>&1 | Out-Null
$rpFile = @(Get-ChildItem (Join-Path $rpOut 'rem') -Filter 'remediate_*.ps1' -ErrorAction SilentlyContinue)
Assert-True ($rpFile.Count -eq 1 -and [System.IO.File]::ReadAllText($rpFile[0].FullName) -match '# ---- profile Recommended: hardening') 'remediation profiles: -RemediationProfile reaches the per-host script'
$rpOnly = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test' -Debloat -Privacy -OnlyProfile
Assert-True ($rpOnly.ActionCount -eq $rpOnly.ProfileActions -and $rpOnly.ProfileActions -eq $rpPriv.Count + $rpDebloat.Count -and $rpOnly.Text -notmatch '# ---- (?!privacy|debloat)\w+: ' -and $rpOnly.Text -match "(?m)^Set-HbRegistry .*'AllowTelemetry'.* -AtMost\r?$") 'remediation profiles: debloat and telemetry only leaves the finding fixes out, and never raises diagnostic data'
$rpNoApps = New-RemediationScript -HostName 'WKS-ACCT-017' -Role 'workstation' -Findings $all -Config $config -CollectedUtc 'x' -ToolVersion 'test' -ProfileName 'Strict' -NoApps
Assert-True ($rpNoApps.Text -notmatch '(?m)^Remove-HbAppx ' -and $rpNoApps.Text -match "(?m)^Set-HbRegistry .*'RunAsPPL'") 'remediation profiles: -NoApps leaves the app removals to the guided menu, the rest of Strict stays'
# Menu 7 says what each run did: the profile from run.json, the counts from the rollback file.
$lnSum = $lnAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RemediationRunSummary' }, $true)
. ([scriptblock]::Create($lnSum.Extent.Text))
$rsDir = Join-Path $work 'runsum'; New-Item -ItemType Directory -Path $rsDir -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $rsDir 'run.json'), '{"profile":"Essential"}')
[System.IO.File]::WriteAllText((Join-Path $rsDir 'rollback.json'), '[{"kind":"registry","id":"wdigest_cleartext"},{"kind":"registry","id":"essential/x"},{"kind":"appx","id":"debloat/x","names":["a","b"]}]')
[System.IO.File]::WriteAllText((Join-Path $rsDir 'removed_apps.json'), '["c"]')
$rsText = Get-RemediationRunSummary $rsDir
[System.IO.File]::WriteAllText((Join-Path $rsDir 'run.json'), '{"profile":"DebloatTelemetry"}')
Assert-True ($rsText -eq 'profile Essential: 1 finding fix(es), 1 profile setting(s), 3 app(s) removed' -and (Get-RemediationRunSummary $rsDir) -like 'debloat and telemetry only: *') "launcher: menu 7 says what each run did ($rsText)"
$remHtml = [System.IO.File]::ReadAllText((Join-Path $out 'r.html'))
Assert-True ($remHtml -match '<th>EDR</th>' -and $remHtml -match 'CrowdStrike Falcon' -and $remHtml -match '\(stopped\)' -and $remHtml -match 'none found') 'report: the hosts table shows which EDR each host runs, stopped or missing'
Assert-True (@(Get-Content (Join-Path $out 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'DC01' -and @($_.edr) -contains 'CrowdStrike Falcon:stopped' }).Count -eq 1) 'JSON Lines: host_summary lists the EDR agents and their state'
Assert-True ($remHtml -match 'Remediation scripts' -and $remHtml -match 'remediate_WKS-ACCT-017\.ps1') 'report lists the remediation scripts'
Assert-True (@(Get-Content (Join-Path $out 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.check -eq 'wdigest_cleartext' -and $_.fix_available -eq $true }).Count -eq 1 -and @(Get-Content (Join-Path $out 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.check -eq 'bitlocker_os_volume_off' -and $_.fix_available -eq $false }).Count -eq 1) 'JSON Lines: fix_available follows the check'
# Found / expected: the value on the host next to what the framework requires, for CIS and STIG.
$jl = @(Get-Content (Join-Path $out 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'finding' })
$pick = { param($c, $o) @($jl | Where-Object { $_.check -eq $c -and $_.object -eq $o }) | ForEach-Object { "$($_.found)|$($_.expected)" } }
Assert-Equal (& $pick 'smb_insecure_guest_auth' 'SMB client') '1|0' 'found/expected: read from a CIS detail ("AllowInsecureGuestAuth = 1 (CIS ... expects 0)")'
Assert-Equal (& $pick 'wdigest_cleartext' 'WDigest') '1|0' 'found/expected: given by a check whose detail does not say it'
Assert-Equal (& $pick 'user_rights_excessive' 'right: SeDebugPrivilege') 'Administrators, Users|Administrators' 'found/expected: who holds a right and who may'
Assert-True (@($jl | Where-Object { $_.check -eq 'stig_windows11' -and $_.found -eq 'not configured' -and $_.expected }).Count -eq 2) 'found/expected: a STIG rule not configured says so, with the required value'
Assert-True (@($jl | Where-Object { $_.cis -and $_.check -notin 'audit_policy_gaps', 'asr_standard_rules_missing' -and -not ($_.found -and $_.expected) }).Count -eq 0) 'found/expected: every CIS finding has both, except the aggregate ones'
Assert-True (@($jl | Where-Object { $_.check -eq 'audit_policy_gaps' -and $null -eq $_.found -and $null -eq $_.expected }).Count -ge 1) 'found/expected: an aggregate finding leaves both null in JSON Lines'
$csvFe = @(Import-Csv (Join-Path $out 'r.csv') | Where-Object { $_.Type -eq 'wdigest_cleartext' })
Assert-True ($csvFe.Count -eq 1 -and $csvFe[0].Found -eq '1' -and $csvFe[0].Expected -eq '0') 'found/expected: CSV columns'
# Dashboard tab: the fleet and one view per host, STIG by product with its release, CIS, Essential Eight.
Assert-True ($remHtml -match "<button class='tab-btn active' data-for='dashboard'" -and $remHtml -match '<div data-tab="details" hidden>' -and [regex]::Matches($remHtml, "class='dash-scope' id='dash-").Count -eq 6 -and $remHtml -match "<option value='dash-host-\d'>WKS-ACCT-017 \(F") 'dashboard: opens first, with the fleet and one view per host in a selector; the full report is the Details tab'
Assert-True ($remHtml -match 'Windows 11 V2R7</td><td class=''num''>\d+/\d+</td>' -and $remHtml -match 'ACSC Essential Eight' -and $remHtml -match 'an upper bound, not an assessment' -and $remHtml -match 'Multi-factor authentication</td><td class=''num'' colspan=''2''>not visible from a host') 'dashboard: STIG compliance by product with its release, Essential Eight levels that say what they are not'
Assert-Equal (@($script:E8Requirements | ForEach-Object { $_.Checks } | Where-Object { $_ -and -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'Essential Eight: every check tied to a requirement exists'
Assert-Equal (@($script:E8Requirements | Where-Object { -not $script:E8Strategies.Contains($_.S) -or $_.L -notin 1, 2, 3 -or -not $_.Req }) | Measure-Object).Count 0 'Essential Eight: every requirement has a strategy, a level and the ASD wording'
# Maturity per strategy: the weak host misses Maturity Level One almost everywhere; a requirement with
# no check that could run (release data) stops the level instead of passing it.
$e8Weak = Get-E8Maturity -Role 'workstation' -Findings $weak.Findings -NotEvaluated $weak.NotEvaluated -Off $weak.Off -StigByType $weak.StigByType -Office $true -SkipStig $false
Assert-True ($null -ne $e8Weak -and $e8Weak.appcontrol.Level -eq 0 -and $e8Weak.macros.Level -eq 0 -and $null -eq $e8Weak.mfa.Level -and $null -eq $e8Weak.backups.Level -and @($e8Weak.appcontrol.Requirements | Where-Object { $_.State -eq 'unmet' -and $_.Req -like 'Application control is implemented on workstations*' }).Count -eq 1) 'Essential Eight: weak workstation at ML0 for application control and macros, MFA and backups not judged'
$e8Hard = Get-E8Maturity -Role 'server' -Findings $hard.Findings -NotEvaluated $hard.NotEvaluated -Off $hard.Off -StigByType $hard.StigByType -Office $true -SkipStig $false
Assert-True ($e8Hard.appcontrol.Level -eq 3 -and $e8Hard.userapp.Level -eq 3 -and $e8Hard.patch_apps.Capped -and @($e8Hard.appcontrol.Requirements | Where-Object { $_.Req -like '*on workstations*' }).State -eq 'na') 'Essential Eight: hardened server at ML3 for application control (the workstation requirement does not apply), patching applications capped without release data'
$e8NoOffice = Get-E8Maturity -Role 'workstation' -Findings @() -NotEvaluated @() -Off @() -StigByType @{} -Office $false -SkipStig $false
Assert-True ($null -eq $e8NoOffice.macros.Level -and $e8NoOffice.macros.NotApplicable) 'Essential Eight: macros not applicable without Microsoft Office'
# NIS2 / ACN basic measures: every check exists and every requirement has ACN's text; the weak host
# misses the credential and endpoint protection requirements; a row tied to an approved list is not
# judged without the list; the report and JSON Lines carry them.
Assert-Equal (@($script:AcnRequirements | ForEach-Object { $_.Checks } | Where-Object { $_ -and -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'ACN: every check tied to a requirement exists'
Assert-Equal (@($script:AcnRequirements | Where-Object { -not (Get-AcnMeasureText $_.Code $_.P) } | ForEach-Object { "$($_.Code).$($_.P)" }) -join ',') '' 'ACN: every requirement has its text in data\acn-nis2-measures.json'
$acnData = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $root 'data\acn-nis2-measures.json')))
Assert-True ($acnData.count -eq 116 -and @($acnData.measures | Where-Object { $_.important }).Count -eq 87 -and @($script:AcnRequirements | Where-Object { $c = $_.Code; $p = $_.P; [bool]$_.E -eq [bool]@($acnData.measures | Where-Object { $_.code -eq $c -and $_.point -eq $p -and $_.important }).Count }).Count -eq 0) 'ACN: 116 requirements for soggetti essenziali, 87 for importanti; a row is marked Allegato 2 only exactly when Allegato 1 lacks it'
$acnWeak = @(Get-AcnStatus -Role 'workstation' -Findings $weak.Findings -NotEvaluated $weak.NotEvaluated -Off $weak.Off -Config $config)
$acnState = { param($rows, $code, $p) @($rows | Where-Object { $_.Code -eq $code -and $_.Point -eq $p } | ForEach-Object { $_.State }) -join ',' }
Assert-True ((& $acnState $acnWeak 'PR.AA-01' 2) -eq 'unmet' -and (& $acnState $acnWeak 'DE.CM-09' 1) -eq 'unmet' -and (& $acnState $acnWeak 'ID.AM-02' 1) -eq 'unknown,unknown' -and (& $acnState $acnWeak 'PR.AA-01' 1) -match 'unmet' -and @($acnWeak | Where-Object { $_.Req -match '^Tutte le utenze' }).Count -eq 1) 'ACN: the weak host misses credentials and malware protection; the approved-list rows are not judged without a list'
$acnList = @(Get-AcnStatus -Role 'workstation' -Findings $ratWeak.Findings -NotEvaluated $ratWeak.NotEvaluated -Off $ratWeak.Off -Config @{ AllowedRemoteTools = @('TeamViewer') })
Assert-Equal (& $acnState $acnList 'ID.AM-02' 1) 'unmet,unknown' 'ACN: with -AllowedRemoteTools an unapproved tool is evidence against the software inventory'
$acnHard = @(Get-AcnStatus -Role 'server' -Findings $hard.Findings -NotEvaluated $hard.NotEvaluated -Off $hard.Off -Config $config)
Assert-True ((& $acnState $acnHard 'PR.DS-01' 1) -eq 'na' -and (& $acnState $acnHard 'DE.CM-09' 1) -eq 'met') 'ACN: encryption of portable devices is for workstations; the hardened server has malware protection'
$acnHs = @(Get-Content (Join-Path $out 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'host_summary' -and $_.host -eq 'WKS-ACCT-017' })
Assert-True ($acnHs.Count -eq 1 -and @($acnHs[0].acn_unmet) -contains 'PR.AA-01.2' -and @($acnHs[0].acn_not_judged) -contains 'PR.PS-01.1' -and $remHtml -match 'NIS2: ACN basic measures</div>' -and $remHtml -match "<span lang='it'>Le credenziali" -and $remHtml -match '<b>NIS2, ACN basic measures\.</b> PR\.AA-01 p\.2' -and $remHtml -match 'NIS2: ACN basic measures \(checks tied to its requirements\)') 'ACN: JSON Lines host_summary lists the requirements not met and not judged (drift needs five hosts of a role); the dashboard, the framework summary and each check quote them'
$acnOffHtml = [System.IO.File]::ReadAllText((Join-Path $polOut 'r.html'))
Assert-True ($acnOffHtml -notmatch 'NIS2' -and $acnOffHtml -notmatch 'ACN basic' -and @(Get-Content (Join-Path $polOut 'r.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'host_summary' -and $null -ne $_.acn_unmet }).Count -eq 0) 'ACN: only with -Nis2Acn (Italy); without it the report and JSON Lines say nothing about it'
Assert-Equal (@($script:CheckCatalog.Keys | Where-Object { $_ -like 'stig_*' -and -not $script:StigTypeLabel.Contains($_) }) -join ',') '' 'dashboard: every STIG check type has its release label'
# Attacks it enables: every check says what an attacker can do with it, in the report, CSV and JSON Lines.
Assert-Equal ((@($script:CheckCatalog.Keys | Where-Object { -not "$($script:CheckCatalog[$_].Attacks)".Trim() }) + @($script:CheckAttacks.Keys | Where-Object { -not $script:CheckCatalog.Contains($_) })) -join ',') '' 'attacks: every check has its "Attacks it enables" text, and every text belongs to a check'
Assert-True (@($jl | Where-Object { -not $_.attacks }).Count -eq 0 -and @($jl | Where-Object { $_.check -eq 'wdigest_cleartext' })[0].attacks -match 'mimikatz' -and $csvFe[0].Attacks -match '^Clear-text password theft') 'attacks: in every JSON Lines finding and in the CSV'
Assert-True ($remHtml -match '<div class="kv attacks"><b>Attacks it enables\.</b> Clear-text password theft') 'attacks: shown under each check of the report'
# Tools attackers use: the checks with a known offensive-tool association carry it into the report, CSV and JSON Lines.
Assert-Equal (@($script:CheckTools.Keys | Where-Object { -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'tools: every CheckTools entry is a check in the catalog'
Assert-True (@($jl | Where-Object { $_.check -eq 'wdigest_cleartext' })[0].tools -match 'Mimikatz' -and $csvFe[0].Tools -match 'Mimikatz') 'tools: in JSON Lines and the CSV for a check that has them'
Assert-True ($remHtml -match '<div class="kv tools"><b>Tools attackers use\.</b> Mimikatz') 'tools: shown under a check of the report'
$feHtml = [System.IO.File]::ReadAllText((Join-Path $out 'r.html'))
Assert-True ($feHtml -match '<th>Found</th><th>Required</th>' -and $feHtml -match '<td class="found">not configured</td>') 'found/expected: report columns'

# The fix scripts shown under each check in the report: one block under every check that has a safe
# fix and none under the others. Every block parses, and the registry ones really run in a private
# branch of HKCU (preview first, then apply).
$fixBlocks = @([regex]::Matches($remHtml, '<pre class="fix-code">(.*?)</pre>', 'Singleline') | ForEach-Object { [System.Net.WebUtility]::HtmlDecode($_.Groups[1].Value) })
$fixableSeen = @($script:FixTypes.Keys | Where-Object { $ty = $_; @($all | Where-Object { $_.Type -eq $ty }).Count -gt 0 })
Assert-Equal @([regex]::Matches($remHtml, '<details class="fix"')).Count $fixableSeen.Count 'report: a fix script under every check that has one, and under no other'
Assert-True (@($fixBlocks | Where-Object { $perr = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($_, [ref]$null, [ref]$perr); @($perr).Count -gt 0 }).Count -eq 0 -and $fixBlocks.Count -ge $fixableSeen.Count) 'report: every fix script parses'
Assert-True (@($fixBlocks | Where-Object { $_ -notmatch '\$Apply = \$false' }).Count -eq 0) 'report: every fix script previews unless $Apply is set to $true'
Assert-True ($remHtml -notmatch '(?i)<pre class="fix-code">[^<]*(Invoke-Expression|DownloadString|Start-Process|FromBase64String)') 'report: no download or hidden code in a fix script'
$inlineRoot = 'HKCU:\Software\HostBadgerInline_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
try {
    $regBlocks = @($fixBlocks | Where-Object { $_ -match '\$changes = @\(' })
    Assert-True ($regBlocks.Count -ge 20) 'report: the registry fix scripts are there to be tested'
    foreach ($rb in $regBlocks) { $null = & ([scriptblock]::Create($rb.Replace("'HKLM:\", "'$inlineRoot\"))) }
    Assert-True (-not (Test-Path $inlineRoot)) 'report fix scripts: the preview creates nothing'
    foreach ($rb in $regBlocks) { $null = & ([scriptblock]::Create($rb.Replace("'HKLM:\", "'$inlineRoot\").Replace('$Apply = $false', '$Apply = $true'))) }
    $wrong = @()
    foreach ($rb in $regBlocks) {
        foreach ($m in [regex]::Matches($rb, "@\{ Path = '([^']+)'; Name = '([^']+)'; Value = (.+?); Type = '(\w+)' \}")) {
            $pth = $m.Groups[1].Value.Replace('HKLM:\', "$inlineRoot\"); $nm = $m.Groups[2].Value; $vl = $m.Groups[3].Value; $ty = $m.Groups[4].Value
            # A REG_EXPAND_SZ reads back expanded unless asked otherwise; the kind must be the promised one too.
            $got = if ($ty -eq 'ExpandString') { $rk = Get-Item -LiteralPath $pth -ErrorAction SilentlyContinue; if ($rk -and "$($rk.GetValueKind($nm))" -eq 'ExpandString') { $rk.GetValue($nm, $null, 'DoNotExpandEnvironmentNames') } } else { (Get-ItemProperty -LiteralPath $pth -Name $nm -ErrorAction SilentlyContinue).$nm }
            $ok = if ($ty -eq 'MultiString') { @($got).Count -eq 0 } elseif ($ty -eq 'DWord') { [int64]$got -eq [int64]$vl } else { "$got" -eq $vl.Trim("'") }
            if (-not $ok) { $wrong += "$nm=$got (wanted $vl)" }
        }
    }
    Assert-Equal ($wrong -join '; ') '' 'report fix scripts: after $Apply = $true every registry value has the value the script promised'
}
finally { Remove-Item -LiteralPath $inlineRoot -Recurse -Force -ErrorAction SilentlyContinue }

# The registry part of the engine, for real, in a private branch of HKCU. The preview changes
# nothing, -Apply sets the value and writes the rollback, a second run changes nothing, and -Restore
# puts back what was there (and removes what was not).
$sbRoot = 'HKCU:\Software\HostBadgerTest_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
try {
    $weakText = [System.IO.File]::ReadAllText((Join-Path $out 'rem\remediate_WKS-ACCT-017.ps1'))
    $regLines = @($weakText -split "`r?`n" | Where-Object { $_ -match '^Set-HbRegistry ' } | ForEach-Object { $_.Replace("-Path 'HKLM:\", "-Path '$sbRoot\") })
    # -AtMost (diagnostic data): a value already lower is left alone, a higher one comes down.
    $amK = "$sbRoot\AtMost"
    $regLines += "Set-HbRegistry -Id 'test/atmost-low' -Path '$amK' -Name 'Low' -Value 1 -Type 'DWord' -Why 'test' -AtMost"
    $regLines += "Set-HbRegistry -Id 'test/atmost-high' -Path '$amK' -Name 'High' -Value 1 -Type 'DWord' -Why 'test' -AtMost"
    $head = $weakText.Substring(0, $weakText.IndexOf('# ---- '))
    $tail = $weakText.Substring($weakText.IndexOf('# ---------------------------------------------------------------- summary'))
    $sbText = ($head + ($regLines -join "`r`n") + "`r`n`r`n" + $tail).Replace('-not (Test-HbAdmin)', '$false')
    $sbScript = Join-Path $work 'sandbox_remediate.ps1'
    [System.IO.File]::WriteAllText($sbScript, $sbText, (New-Object System.Text.UTF8Encoding($true)))
    $lsaK = "$sbRoot\SYSTEM\CurrentControlSet\Control\Lsa"; $srvK = "$sbRoot\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    New-Item -Path $lsaK -Force | Out-Null; New-Item -Path $srvK -Force | Out-Null; New-Item -Path $amK -Force | Out-Null
    Set-ItemProperty -Path $amK -Name 'Low' -Value 0 -Type DWord; Set-ItemProperty -Path $amK -Name 'High' -Value 3 -Type DWord
    Set-ItemProperty -Path $lsaK -Name 'LmCompatibilityLevel' -Value 2 -Type DWord
    Set-ItemProperty -Path $srvK -Name 'NullSessionShares' -Value ([string[]]@('share1', 'share2')) -Type MultiString
    $rb = Join-Path $work 'rollback_test.json'
    $null = & $sbScript -IgnoreHostName *>&1
    Assert-Equal (Get-ItemProperty -Path $lsaK -Name 'LmCompatibilityLevel').LmCompatibilityLevel 2 'remediation engine: preview changes nothing (existing value)'
    Assert-True ($null -eq (Get-ItemProperty -Path $lsaK -Name 'NoLMHash' -ErrorAction SilentlyContinue)) 'remediation engine: preview creates nothing'
    $applyOut = & $sbScript -IgnoreHostName -Apply -RollbackFile $rb -NoRestorePoint *>&1 | Out-String
    Assert-Equal (Get-ItemProperty -Path $lsaK -Name 'LmCompatibilityLevel').LmCompatibilityLevel 5 'remediation engine: -Apply sets an existing value'
    Assert-Equal (Get-ItemProperty -Path $lsaK -Name 'NoLMHash').NoLMHash 1 'remediation engine: -Apply creates a missing value'
    Assert-Equal @((Get-ItemProperty -Path $srvK -Name 'NullSessionShares').NullSessionShares).Count 0 'remediation engine: -Apply empties a multi-string'
    Assert-True ((Get-ItemProperty -Path $amK).Low -eq 0 -and (Get-ItemProperty -Path $amK).High -eq 1) 'remediation engine: -AtMost never loosens a stricter value (telemetry 0 stays 0)'
    $rbEntries = @(); foreach ($x in (Get-Content $rb -Raw | ConvertFrom-Json)) { $rbEntries += $x }
    Assert-True ((Test-Path $rb) -and $rbEntries.Count -ge 30) 'remediation engine: rollback file lists every change'
    Assert-True ($applyOut -match 'Changed \d+' -and $applyOut -cnotmatch '(?m)^FAILED') 'remediation engine: -Apply reports no failure'
    $again = & $sbScript -IgnoreHostName -Apply -RollbackFile (Join-Path $work 'rollback_second.json') -NoRestorePoint *>&1 | Out-String
    Assert-True ($again -match 'Changed 0,') 'remediation engine: a second -Apply changes nothing'
    $null = & $sbScript -IgnoreHostName -Restore $rb -Apply *>&1
    Assert-Equal (Get-ItemProperty -Path $lsaK -Name 'LmCompatibilityLevel').LmCompatibilityLevel 2 'remediation engine: -Restore puts the old value back'
    Assert-True ($null -eq (Get-ItemProperty -Path $lsaK -Name 'NoLMHash' -ErrorAction SilentlyContinue)) 'remediation engine: -Restore removes what it had created'
    Assert-Equal ((Get-ItemProperty -Path $srvK -Name 'NullSessionShares').NullSessionShares -join ',') 'share1,share2' 'remediation engine: -Restore puts the multi-string back'
    # System Restore point: -NoRestorePoint neither makes nor offers one; with no console to ask (input
    # redirected, a child process like an RMM job) -Apply says so and goes on without asking.
    Assert-True ($applyOut -notmatch 'System Restore point') 'remediation engine: -NoRestorePoint neither makes nor offers a restore point'
    $rpOut = '' | & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $sbScript -IgnoreHostName -Apply -RollbackFile (Join-Path $work 'rollback_rp.json') 2>&1 | Out-String
    Assert-True ($rpOut -match 'No System Restore point offered \(no console to ask; add -RestorePoint' -and $rpOut -match 'Changed \d+') 'remediation engine: without a console -Apply does not ask for a restore point and goes on'
    $null = & $sbScript -IgnoreHostName -Restore (Join-Path $work 'rollback_rp.json') -Apply *>&1
    # Another computer: refused.
    $refused = $false; try { $null = & $sbScript -Apply *>&1 } catch { $refused = ($_.Exception.Message -match 'generated for WKS-ACCT-017') }
    Assert-True $refused 'remediation script refuses to run on another computer'
}
finally { Remove-Item -LiteralPath $sbRoot -Recurse -Force -ErrorAction SilentlyContinue }

# ------------------------------------------------------------------ optional AI step
# Nothing is sent without -SendToAI. The prompt carries no real name, a name that survives aborts
# the send, and a mock Gemini endpoint round-trips through the real code.
Assert-Equal @(Get-ChildItem $out -Filter '*_ai_*').Count 0 'no AI flag: no prompt, no response, nothing sent'

$aiOut = Join-Path $work 'ai'
New-Item -ItemType Directory -Path $aiOut -Force | Out-Null
$dry = Join-Path $aiOut 'dry.txt'
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $aiOut 'dry.html') -AiDryRun $dry *>&1 | Out-Null
Assert-True (Test-Path -LiteralPath $dry) 'AI dry run writes the prompt file'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $aiOut 'dry_ai_prompt.txt'))) 'AI dry run sends and keeps nothing else'
$prompt = [System.IO.File]::ReadAllText($dry)
$realNames = @('WKS-ACCT-017', 'DC01', 'LT-SALES-112', 'SRV-APP-02', 'WKS-HR-004', 'corp.example', 'jsmith', 'Helpdesk', 'Server Admins', 'LocalAdm',
    'VendorAgent', 'PrintHelper', 'TrayHelper', 'Inventory', 'tvnserver', 'Contoso', 'C:\Users\Public', 'S-1-5-21', 'Intel(R)',
    'svc_backup', 'svc_sync', 'UpdaterCheck', 'CafeGuest', 'Fabrikam', 'NightlySync', 'C:\Python27', 'C:\Python39', 'C:\Tools', 'Python 3.9.13', 'mbianchi', 'Acme Ledger Bridge',
    'helper$', 'ScanDrop', 'SysCacheSvc', 'WinHelperSvc', 'Font cache refresh', 'cdn.example.net', '203.0.113.10', 'CredSniff', 'NtpExtra', 'OldAgentSvc', 'pricing.xll', 'certhelp', 'crashmon', 'PriceSync', 'pricesync64', 'FabrikamUpdaterPipe', 'FabrikamUpdaterSvc.exe', 'Ubuntu-24.04', 'AnyDesk.exe', 'Contoso ERP',
    # The port forwarding rule, what was pasted into the Run dialog, the trusted location and the WSUS server.
    '10.20.0.15', '192.168.1.40', 'cdn.verify-human.example', 'files.example', 'wsus.corp.example', 'C:\ProgramData\Contoso')
$leaked = @($realNames | Where-Object { $prompt.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Assert-Equal ($leaked -join ', ') '' 'AI prompt contains no real host, account, path, service or SID'
Assert-True ($prompt -match 'HOST-1' -and $prompt -match 'Coverage gaps' -and $prompt -match 'PATH-\d+') 'AI prompt is tokenized and lists coverage gaps'
Assert-True ($prompt -notmatch 'failed: ') 'collector error messages never reach the prompt'
# The chains the tool computed reach the prompt as facts, by id: a chain title would carry words the
# pseudonymizer replaces (a chain named "Domain controller ..." came back as "USER-9 controller").
Assert-True ($prompt -match 'Attack paths complete on a host' -and $prompt -match '(?m)^- HOST-\d+ \| [a-z0-9_]+: [a-z0-9_]+ \[[a-z0-9_, ]+\] -> ') 'AI prompt carries the complete attack paths, by chain and stage id'
# The stage the tool judged cheapest to close goes with the chain: the model is asked to start from it,
# so it must be a fact of the prompt and not something the model picks on its own.
Assert-True ($prompt -match '(?m)^- HOST-\d+ \| [a-z0-9_]+: .+ \| cheapest stage to close: [a-z0-9_]+ \(\d+ check\(s\), \d+ with a fix script\)$' -and $prompt -match 'may\s+end with "cheapest stage to close"') 'AI prompt: every complete chain carries the stage the tool judged cheapest to close, and the instruction to start from it'
Assert-True ($prompt -match 'breaking any one stage breaks the chain') 'AI prompt says what a chain is before listing them'
$promptChainIds = @([regex]::Matches($prompt, '(?m)^- HOST-\d+ \| ([a-z0-9_]+): ') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
$catalogChainIds = @(@((Get-AttackPaths).paths) | ForEach-Object { "$($_.id)" })
Assert-Equal (@($promptChainIds | Where-Object { $catalogChainIds -notcontains $_ }) -join ',') '' 'the prompt names only chains of attack-paths.json'
Assert-True ($prompt -match 'Support ended') 'an account called "support" does not rewrite the word in the text'
Assert-True ($prompt -match 'os_unsupported: Windows version out of support \(' -and $prompt -notmatch 'out of USER-\d') 'an account called "support" does not rewrite a check title'
Assert-True ($prompt -match 'powershell\.exe') 'stock Windows tools stay readable'
$userPart = $prompt.Substring($prompt.IndexOf('=== USER ==='))
Assert-True ($userPart -match 'CIS Windows 10 18\.10\.7\.3' -and $userPart -match 'CIS Windows 10 5\.31' -and $userPart -match 'CIS Windows 10 2\.3\.7\.5, 2\.3\.7\.6' -and $userPart -match 'CIS Server 2019 2\.3\.5\.2' -and $userPart -notmatch 'CIS [^\r\n]{0,60}\bIP-\d') 'CIS rule numbers and lists of them are not taken for IP addresses, with the server benchmark name too'
Assert-True ($prompt -match 'Microsoft Windows 10 Pro') 'a task authored by Microsoft does not rewrite the OS name'
Assert-True (@(Test-AiLeak -Pz $pzProbe -Text 'Listening on 10.20.30.40 by x').Count -ge 1 -and @(Test-AiLeak -Pz $pzProbe -Text 'CIS 18.10.7.3 expects 255, build 22631.6199').Count -eq 0) 'leak check: a real address is caught, rule and build numbers are not'
$pzProbe = New-HostPseudonymizer -Snapshots @() -Findings @()
Assert-True (@(Test-AiLeak -Pz $pzProbe -Text 'CIS Server 2022 2.3.11.9 expects 1; CIS Windows 11 2.3.10.2').Count -eq 0 -and (Protect-AiText -Pz $pzProbe -Text 'host at 10.1.2.3 (CIS Server 2019 2.3.5.4)') -match '^host at IP-\d+ \(CIS Server 2019 2\.3\.5\.4\)$') 'AI: a server rule number is not an address, a real address still is'
$pzSnaps = @(Get-ChildItem $fleet -Filter *.json | ForEach-Object { Import-HostSnapshot $_.FullName })
$pzFind = @($all)
$pzTest = New-HostPseudonymizer -Snapshots $pzSnaps -Findings $pzFind
Assert-True (@(Test-AiLeak -Pz $pzTest -Text 'the account jsmith on WKS-ACCT-017').Count -ge 2) 'leak check flags names that survive'
# The order the names are replaced in has to be total: a Hashtable hands its keys over in a different
# order in every process (string hashing is randomized) and Sort-Object is not a stable sort, so with
# the length as the only key the tokens came out numbered differently at every run. Two runs of the
# same analysis then wrote two different prompts, and the prompt kept next to a report was not the
# text that had been sent. Longest first (a name that contains a shorter one goes first), then ordinal.
$pzOrd = @($pzTest.Ordered)
$pzOrdBad = @()
for ($pzI = 1; $pzI -lt $pzOrd.Count; $pzI++) {
    $pzA = "$($pzOrd[$pzI - 1])"; $pzB = "$($pzOrd[$pzI])"
    if ($pzB.Length -gt $pzA.Length) { $pzOrdBad += "$pzA before the longer $pzB" }
    elseif ($pzB.Length -eq $pzA.Length -and [System.String]::CompareOrdinal($pzA, $pzB) -ge 0) { $pzOrdBad += "$pzA before $pzB" }
}
Assert-Equal (@($pzOrdBad | Select-Object -First 3) -join '; ') '' 'AI: the names are replaced longest first and then in ordinal order, so the same analysis numbers the tokens the same way at every run'
Assert-Equal $pzOrd.Count @($pzTest.Candidates.Keys).Count 'AI: every candidate name is in that order, none dropped'
# The per-user AlwaysInstallElevated policy names a profile, and the finding prints it: a name that is
# nowhere else in the snapshot must still be tokenized before anything is sent.
$pzAie = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
$pzAie.uac.alwaysInstallElevatedUsers = @([PSCustomObject]@{ user = 'rtorrini'; value = 1 })
$pzAieFind = @((Invoke-HostChecks -Snapshot $pzAie -Config $config).Findings)
Assert-True (@($pzAieFind | Where-Object { $_.Type -eq 'always_install_elevated' -and $_.Detail -match 'rtorrini' }).Count -eq 1) 'AlwaysInstallElevated: the finding names the user whose policy is set'
$pzAiePz = New-HostPseudonymizer -Snapshots @($pzAie) -Findings $pzAieFind
Assert-True ((Protect-AiText -Pz $pzAiePz -Text 'the user policy of rtorrini') -match 'USER-\d' -and @(Test-AiLeak -Pz $pzAiePz -Text 'the user policy of rtorrini').Count -ge 1) 'AI: the user whose own policy sets AlwaysInstallElevated is tokenized'
Assert-True (@(Test-AiLeak -Pz $pzTest -Text 'os_unsupported: Windows version out of support').Count -eq 0 -and @(Test-AiLeak -Pz $pzTest -Text 'Windows version out of support for support').Count -ge 1) 'leak check: a check title is not a leak, the same word outside it still is'
Assert-True (@(Test-AiLeak -Pz $pzTest -Text 'S-1-5-21-1111111111-2222222222-3333333333-1342 and C:\Users\bob\x.exe').Count -ge 2) 'leak check flags SIDs and drive paths'
Assert-Equal @(Test-AiLeak -Pz $pzTest -Text 'HOST-1 | account: USER-2 | PATH-3 and C:\Windows\System32\cmd.exe').Count 0 'leak check accepts tokens and stock tools'

# Round trip against a local mock endpoint (the base URL override is the test hook).
$port = Get-Random -Minimum 20000 -Maximum 40000
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:$port/")
$listener.Start()
$cap = [hashtable]::Synchronized(@{})
$aiJson = @{
    executive_summary = 'HOST-1 is the weakest host.'
    remediation_plan  = @(
        @{ title = 'Turn UAC back on'; checks = @('uac_disabled', 'made_up_check'); objects = @('HOST-1'); rationale = 'Admin without prompt.'; effort = 'low'; caveats = 'Reboot needed.' },
        @{ title = 'Invented work package'; checks = @('made_up_check'); objects = @('HOST-1'); rationale = 'x'; effort = 'low'; caveats = '' })
    quick_wins        = @('Disable SMBv1 on HOST-1.')
    monitoring        = @()
    host_priorities   = @(@{ rank = 1; hosts = @('HOST-1', 'HOST-99'); rationale = 'Most findings.' })
    remediation_scripts = @(); triage = @()
} | ConvertTo-Json -Depth 8
$reply = @{ candidates = @(@{ content = @{ parts = @(@{ text = $aiJson }) } }) } | ConvertTo-Json -Depth 8
$ps = [powershell]::Create()
[void]$ps.AddScript({
        param($l, $resp, $c)
        $ctx = $l.GetContext()
        $c.Body = (New-Object System.IO.StreamReader($ctx.Request.InputStream)).ReadToEnd()
        $c.Key = $ctx.Request.Headers['x-goog-api-key']; $c.Url = $ctx.Request.RawUrl
        $bytes = [Text.Encoding]::UTF8.GetBytes($resp)
        $ctx.Response.ContentType = 'application/json'
        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); $ctx.Response.Close()
    }).AddArgument($listener).AddArgument($reply).AddArgument($cap)
$async = $ps.BeginInvoke()
$env:HOSTBADGER_GEMINI_BASEURL = "http://localhost:$port"
try {
    & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $aiOut 'r.html') -SendToAI -ApiKey 'test-key' -Model 'mock-model' -AiMaxAttempts 1 *>&1 | Out-Null
    [void]$async.AsyncWaitHandle.WaitOne(5000)
}
finally { $env:HOSTBADGER_GEMINI_BASEURL = $script:NoGemini; try { $listener.Stop() } catch { }; $ps.Dispose() }
Assert-Equal $cap.Key 'test-key' 'API key travels in a header'
Assert-True ($cap.Url -match '/v1beta/models/mock-model:generateContent') 'request goes to the model endpoint'
$sentLeaks = @($realNames | Where-Object { "$($cap.Body)".IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Assert-Equal ($sentLeaks -join ', ') '' 'the request body carries no real name'
Assert-True ((Test-Path (Join-Path $aiOut 'r_ai_prompt.txt')) -and (Test-Path (Join-Path $aiOut 'r_ai_response.json'))) 'prompt and reply kept next to the report'
$aiHtml = [System.IO.File]::ReadAllText((Join-Path $aiOut 'r.html'))
Assert-True ($aiHtml -match 'AI summary and remediation plan' -and $aiHtml -match 'mock-model') 'report gets the AI section'
Assert-True ($aiHtml -match '<div class="meta">[^<]*analysis [\d.,]+s &middot; AI mock-model [\d.,]+s</div>') 'the line under the title names the AI model and the time of the Gemini call'
Assert-True ($aiHtml -match '(?s)Hosts to work on first.*WKS-ACCT-017') 'tokens in the reply are turned back into host names'
Assert-True ($aiHtml -match 'Turn UAC back on' -and $aiHtml -notmatch 'Invented work package') 'items about checks that did not fire are dropped'
Assert-True ($aiHtml -notmatch 'HOST-99') 'unknown host tokens are dropped'

# -AiReport: the AI step on a report already written. The findings and the scores are read back from it,
# nothing is analyzed: the prompt is the one the analysis itself writes, comparison included.
$arDir = Join-Path $aiOut 'report'; New-Item -ItemType Directory -Path $arDir -Force | Out-Null
$arRows = @(Import-Csv -LiteralPath (Join-Path $aiOut 'dry.csv'))
$arPrev = Join-Path $arDir 'previous.csv'
$arGone = $arRows[1].PSObject.Copy(); $arGone.Object = 'something fixed since'
@(@($arRows | Select-Object -Skip 3) + @($arGone)) | Export-Csv -LiteralPath $arPrev -NoTypeInformation -Encoding UTF8
$arHtml = Join-Path $arDir 'a.html'; $arDirect = Join-Path $arDir 'direct.txt'; $arRead = Join-Path $arDir 'read.txt'
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml $arHtml -CompareTo $arPrev -AiDryRun $arDirect *>&1 | Out-Null
$arBefore = [System.IO.File]::ReadAllText($arHtml)
$arOut = @(& (Join-Path $root 'HostBadger.ps1') -AiReport $arHtml -Snapshot $fleet, $fleet -AiDryRun $arRead *>&1 | ForEach-Object { "$_" })
Assert-Equal ([System.IO.File]::ReadAllText($arRead)) ([System.IO.File]::ReadAllText($arDirect)) '-AiReport: the prompt read back from a report is the prompt of its analysis'
Assert-True ([System.IO.File]::ReadAllText($arDirect) -match 'Comparison with the previous run' -and @($arOut | Where-Object { $_ -like 'Hosts analyzed:*' }).Count -eq 0 -and [System.IO.File]::ReadAllText($arHtml) -ceq $arBefore) '-AiReport: nothing analyzed, and a dry run leaves the report as it is'
# An older encrypted snapshot of a host of the report must not make the step ask for its password: the
# step needs the snapshot of that very collection, and in a window (a runspace with no host) a question
# cannot be answered, so the whole step would fail.
$arHbxDir = Join-Path $arDir 'withhbx'; New-Item -ItemType Directory -Path $arHbxDir -Force | Out-Null
Copy-Item -Path (Join-Path $fleet '*.json') -Destination $arHbxDir -Force
[System.IO.File]::WriteAllBytes((Join-Path $arHbxDir 'hostsnapshot_WKS-ACCT-017_20250101090000.hbx'), ([byte[]](0x48, 0x42, 0x58, 0x31, 1) + (New-Object byte[] 32)))
$arHbxOut = Join-Path $arDir 'withhbx.txt'
$arNoHost = [powershell]::Create()
[void]$arNoHost.AddScript('param($hb, $rep, $snap, $out) & $hb -AiReport $rep -Snapshot $snap -AiDryRun $out *>&1 | Out-Null').AddArgument((Join-Path $root 'HostBadger.ps1')).AddArgument($arHtml).AddArgument($arHbxDir).AddArgument($arHbxOut)
$arNoHostErr = ''
try { [void]$arNoHost.Invoke() } catch { $arNoHostErr = "$($_.Exception.Message)" }
$arNoHostErr = (@($arNoHostErr) + @($arNoHost.Streams.Error | ForEach-Object { "$_" })) -join ' '
$arNoHost.Dispose()
Assert-True ((Test-Path -LiteralPath $arHbxOut) -and (Get-Item -LiteralPath $arHbxOut).Length -gt 0 -and $arNoHostErr -notmatch 'prompt|interact') "-AiReport: an older encrypted snapshot of the same host asks for no password, so the step runs where nothing can ask ($arNoHostErr)"
$arNoSnap = Join-Path $arDir 'nosnap.txt'; $arEmpty = Join-Path $arDir 'empty'; New-Item -ItemType Directory -Path $arEmpty -Force | Out-Null
$arMissing = @(& (Join-Path $root 'HostBadger.ps1') -AiReport $arHtml -Snapshot $arEmpty -AiDryRun $arNoSnap *>&1 | ForEach-Object { "$_" })
$arOld = Join-Path $arDir 'old.html'; [System.IO.File]::WriteAllText($arOld, '<html></html>'); [System.IO.File]::WriteAllText((Join-Path $arDir 'old.csv'), 'Severity,Type')
$arNoSum = @(& (Join-Path $root 'HostBadger.ps1') -AiReport $arOld -Snapshot $fleet -AiDryRun $arNoSnap *>&1 | ForEach-Object { "$_" })
Assert-True (@($arMissing | Where-Object { $_ -like 'AI report: the snapshot of this report was not found*Nothing written or sent.' }).Count -eq 1 -and @($arNoSum | Where-Object { $_ -like 'AI report: old.html cannot be used*' }).Count -eq 1 -and -not (Test-Path -LiteralPath $arNoSnap)) '-AiReport: without the snapshot of the report (the names to hide) or its summary nothing is written or sent'
# A send goes through the same pseudonymizer and adds the section to the report, replacing an earlier one.
$arListener = New-Object System.Net.HttpListener; $arListener.Prefixes.Add("http://localhost:$port/"); $arListener.Start()
$arCap = [hashtable]::Synchronized(@{})
$arPs = [powershell]::Create()
[void]$arPs.AddScript({
        param($l, $resp, $c)
        $ctx = $l.GetContext()
        $c.Body = (New-Object System.IO.StreamReader($ctx.Request.InputStream)).ReadToEnd()
        $bytes = [Text.Encoding]::UTF8.GetBytes($resp)
        $ctx.Response.ContentType = 'application/json'
        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); $ctx.Response.Close()
    }).AddArgument($arListener).AddArgument($reply).AddArgument($arCap)
$arAsync = $arPs.BeginInvoke()
$env:HOSTBADGER_GEMINI_BASEURL = "http://localhost:$port"
try {
    & (Join-Path $root 'HostBadger.ps1') -AiReport (Join-Path $aiOut 'r.html') -Snapshot $fleet -SendToAI -ApiKey 'test-key' -Model 'second-model' -AiMaxAttempts 1 *>&1 | Out-Null
    [void]$arAsync.AsyncWaitHandle.WaitOne(5000)
}
finally { $env:HOSTBADGER_GEMINI_BASEURL = $script:NoGemini; try { $arListener.Stop() } catch { }; $arPs.Dispose() }
Assert-Equal (@($realNames | Where-Object { "$($arCap.Body)".IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) -join ', ') '' '-AiReport: the request body carries no real name'
$arSent = [System.IO.File]::ReadAllText((Join-Path $aiOut 'r.html'))
$arMark = '<script type="application/json" id="hostbadger-summary">'
$arJs = $arSent.Substring($arSent.LastIndexOf($arMark) + $arMark.Length); $arSum = $arJs.Substring(0, $arJs.IndexOf('</script>')) | ConvertFrom-Json
Assert-True ([regex]::Matches($arSent, "<div class='ai-section'>").Count -eq 1 -and $arSent -match '<div class="meta">[^<]*analysis [\d.,]+s &middot; AI second-model [\d.,]+s</div>' -and $arSent -notmatch 'AI mock-model' -and "$($arSum.ai.model)" -eq 'second-model' -and @($arSum.ai.plan).Count -eq 1 -and @($arSum.hosts).Count -eq 5) '-AiReport: the section, the line under the title and the summary of the report are replaced'
# The launcher, driven with typed answers (menu 2, then the offer that follows the report): "d"
# writes the prompt and sends nothing, "n" leaves it alone.
$psExe = (Get-Process -Id $PID).Path
$wizDir = Join-Path $work 'wizard'; New-Item -ItemType Directory -Path $wizDir -Force | Out-Null
$launcher = Join-Path $root 'Start-HostBadger.ps1'
# The remediation question follows JSON Lines: "y" and Enter on the folder (next to the report) when the
# offer is "n", plain Enter (no) otherwise.
$wizAnswers = { param($offer) (@('2', $fleet, (Join-Path $wizDir 'w.html'), '', '', '', '', '', '', 'n', '', '', '', '', '', '') + $(if ($offer -eq 'n') { @('y', '') } else { @('') }) + @('', '', '', '', '', '', $offer) + $(if ($offer -eq 'd') { @('', (Join-Path $wizDir 'w_prompt.txt')) } else { @() }) + @('q')) -join "`n" }
# Run from the test folder: the launcher offers catalogs kept in .\output, and the project's own output
# folder may hold real ones.
Push-Location $wizDir
try {
    $wizNo = (& $wizAnswers 'n') | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    $wizNoPrompt = Test-Path (Join-Path $wizDir 'w_prompt.txt')
    $wizDry = (& $wizAnswers 'd') | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    # Before the run every answer is listed and can be changed: 4 flips "DISA STIG rules", Enter runs.
    $wizEdit = (@('2', $fleet, (Join-Path $wizDir 'e.html'), '', '', '', '', '', '', 'n', '', '', '', '', '', '', '', '', '', '', '', '', '4', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
}
finally { Pop-Location }
Assert-True ($wizNo -match 'Not running as administrator|Running as administrator' -and $wizNo -notmatch 'Restart this menu as administrator') 'launcher: says up front whether it runs as administrator (the restart is offered only at an interactive console)'
Assert-True ($wizNo -match 'Report ready:' -and -not $wizNoPrompt -and [regex]::Matches($wizNo, 'Hosts analyzed').Count -eq 1) 'launcher: after the report it offers the AI summary, and "n" does nothing more'
Assert-True ($wizNo -match 'remediate_<host>\.ps1' -and @(Get-ChildItem (Join-Path $wizDir 'w_remediation') -Filter 'remediate_*.ps1' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object) -join ',' -eq 'remediate_DC01.ps1,remediate_LT-SALES-112.ps1,remediate_WKS-ACCT-017.ps1') 'launcher: asks about per-host remediation scripts and writes them next to the report (the hosts with a fix)'
Assert-True ($wizEdit -match 'Settings for this run:' -and $wizEdit -match '\[ 4\] DISA STIG rules\s+no' -and (Test-Path (Join-Path $wizDir 'e.csv')) -and @(Import-Csv (Join-Path $wizDir 'e.csv') | Where-Object { $_.Type -like 'stig_*' }).Count -eq 0 -and @(Import-Csv (Join-Path $wizDir 'e.csv')).Count -gt 0) 'launcher: the answers are listed before the run and one can be changed (DISA STIG turned off)'
Assert-True ((Test-Path (Join-Path $wizDir 'w_prompt.txt')) -and $wizDry -match 'Nothing sent') 'launcher: "d" after the report writes the prompt and sends nothing'
# Logs: each menu session writes output\hostbadger-menu_<time>.log and each analysis a .log next to its
# report: the settings, then what the run printed; the Gemini key never, the progress cursor never.
$menuLogs = @(Get-ChildItem (Join-Path $wizDir 'output') -Filter 'hostbadger-menu_*.log' -ErrorAction SilentlyContinue)
$menuText = ($menuLogs | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
Assert-True ($menuLogs.Count -ge 1 -and $menuText -match 'HostBadger guided menu session log' -and $menuText -match 'Hosts analyzed: 5' -and $menuText -match 'Settings for this run:' -and $wizNo -match 'Session log: ') 'logs: the menu session is logged in .\output, with the analysis it ran'
$runLog = Join-Path $wizDir 'w.log'
$runText = if (Test-Path $runLog) { [System.IO.File]::ReadAllText($runLog) } else { '' }
Assert-True ($runText -match 'HostBadger v[\d.]+ run log' -and $runText -match 'Settings given:' -and $runText -match '-Snapshot ' -and $runText -match 'Hosts analyzed: 5' -and $runText -match 'Gemini key: set \(not written here\)') 'logs: the analysis writes its run log next to the report, settings first, then what it printed'
Assert-True ($menuText -notmatch 'regression-fake-key' -and $runText -notmatch 'regression-fake-key' -and $runText -notmatch 'Analyzing host \d+ of \d+ [|/\\-]') 'logs: the Gemini key and the progress cursor stay out of the logs'
# The launcher looks for snapshots by itself: it lists what it finds in a "snapshots" folder, marks an older
# snapshot of the same host, takes the whole folder on Enter, or just the one you pick by number.
$scanDir = Join-Path $work 'scan'; New-Item -ItemType Directory -Path (Join-Path $scanDir 'snapshots') -Force | Out-Null
Copy-Item (Join-Path $fleet 'hostsnapshot_weak.json') (Join-Path $scanDir 'snapshots\hostsnapshot_WKS-ACCT-017_20261001080000.json')
Copy-Item (Join-Path $fleet 'hostsnapshot_weak.json') (Join-Path $scanDir 'snapshots\hostsnapshot_WKS-ACCT-017_20260901080000.json')
Copy-Item (Join-Path $fleet 'hostsnapshot_hardened.json') (Join-Path $scanDir 'snapshots\hostsnapshot_SRV-APP-02_20261001080000.json')
Push-Location $scanDir
try {
    $scanAll = (@('2', '', '', '', '', '', '', '', '', 'n', '', '', '', '', '', '', '', '', '', '', '', '', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    $scanOne = (@('2', '2', '', '', '', '', '', '', 'n', '', '', '', '', '', '', '', '', '', '', '', '', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    # Remediation: never applied in a test. Option 7 with no backup says so; option 6 stops for a
    # standard user, or is declined at "Continue?" when the tests run elevated.
    $rem7 = (@('7', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    $rem6 = (@('6', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
}
finally { Pop-Location }
Assert-True ($scanAll -match 'Snapshots found in .*snapshots: 3 for 2 host\(s\)' -and $scanAll -match 'WKS-ACCT-017' -and $scanAll -match 'SRV-APP-02' -and $scanAll -match 'older: a folder run ignores it') 'launcher: it lists the snapshots it finds and marks the older one of a host'
Assert-True ($scanAll -match 'Hosts analyzed: 2') 'launcher: Enter takes the whole folder (newest snapshot per host)'
Assert-True ($scanAll -match '2 hosts found: HostBadger can also write one report per host' -and $scanOne -notmatch 'one report per host') 'launcher: asks about per-host reports only for a folder with several hosts'
Assert-True (@(Get-ChildItem $scanDir -Filter 'hostbadger_*_*-*.html' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '_(WKS-ACCT-017|SRV-APP-02)\.html$' }).Count -eq 2) 'launcher: Enter on the per-host question writes one report per host (in .\output by default)'
Assert-True ($scanOne -match 'Hosts analyzed: 1') 'launcher: a number picks one snapshot'
# Saved progress: an analysis that stopped halfway is offered at the next start and resumes with the
# answers it had (the rest is asked); a remediation that stopped is explained, never resumed.
$resDir = Join-Path $work 'resume'; New-Item -ItemType Directory -Path (Join-Path $resDir 'output') -Force | Out-Null
$resState = Join-Path $resDir 'output\hostbadger-wizard-state.json'; $resHtml = Join-Path $resDir 'r.html'
$writeState = { param($o) [System.IO.File]::WriteAllText($resState, ($o | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false))) }
& $writeState ([ordered]@{ version = 1; flow = 'analyze'; stage = 'running'; savedUtc = '2026-10-15 10:00 UTC'; answers = [ordered]@{ 'Snapshot' = $fleet; 'Report HTML path' = $resHtml; 'One report per host? (Y/n)' = 'n'; 'Include the DISA STIG rules? (Y/n)' = ''; 'Show the CIS-based findings in the report? (Y/n)' = ''; 'Show the DISA STIG findings in the report? (Y/n)' = ''; 'CISA KEV catalog: [N]one, [O]nline download, or a [F]ile you already have (N/o/f)' = 'N' } })
Push-Location $resDir; $env:HOSTBADGER_NO_RESUME = ''
try {
    $resOut = (@('y', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    $resOk = (Test-Path $resHtml) -and -not (Test-Path $resState)
    & $writeState ([ordered]@{ version = 1; flow = 'remediate'; stage = 'applying'; savedUtc = '2026-10-15 10:00 UTC'; answers = [ordered]@{ run = 'C:\x\output\remediation\20261015_100000' } })
    $resRem = (@('q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
}
finally { $env:HOSTBADGER_NO_RESUME = '1'; Pop-Location }
Assert-True ($resOut -match 'Unfinished run, saved 2026-10-15 10:00 UTC: Analyze snapshots' -and $resOut -match 'Report HTML path -> .*\(resumed\)' -and $resOut -match 'Hosts analyzed: 5' -and $resOk) 'launcher: an interrupted analysis resumes with its saved answers, finishes, and forgets the saved state'
Assert-True ($resRem -match 'stopped while applying fixes' -and $resRem -match 'option 7 puts them back' -and -not (Test-Path $resState)) 'launcher: an interrupted remediation is explained (restore offered), never resumed'
Assert-True ($rem7 -match 'No remediation backup found' -and ($rem6 -match 'start an elevated PowerShell' -or $rem6 -match 'Nothing changes until you type YES') -and -not (Test-Path (Join-Path $scanDir 'output\remediation'))) 'launcher: remediation needs an administrator and a yes, and restore says when there is nothing to restore'
$noKey = Join-Path $aiOut 'nokey'
New-Item -ItemType Directory -Path $noKey -Force | Out-Null
$savedKey = $env:GEMINI_API_KEY; $env:GEMINI_API_KEY = ''
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $noKey 'r.html') -SendToAI -ApiKey '' *>&1 | Out-Null } finally { $env:GEMINI_API_KEY = $savedKey }
Assert-True (-not (Test-Path (Join-Path $noKey 'r_ai_response.json'))) 'no key: nothing is sent'
# -NoLog writes no run log; -OutLog puts it elsewhere; a password given for encrypted snapshots is not written.
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $noKey 'nolog.html') -NoLog *>&1 | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $noKey 'pw.html') -OutLog (Join-Path $noKey 'custom.log') -SnapshotPassword (ConvertTo-SecureString 'Log-Secret-123' -AsPlainText -Force) *>&1 | Out-Null
$pwLog = if (Test-Path (Join-Path $noKey 'custom.log')) { [System.IO.File]::ReadAllText((Join-Path $noKey 'custom.log')) } else { '' }
Assert-True (-not (Test-Path (Join-Path $noKey 'nolog.log')) -and $pwLog -match '-SnapshotPassword \(given, not written here\)' -and $pwLog -notmatch 'Log-Secret-123' -and -not (Test-Path (Join-Path $noKey 'pw.log'))) 'logs: -NoLog writes none, -OutLog moves it, a snapshot password is not written'
# ------------------------------------------------------------------ local security policy
# The collector's INF parser, cut out of the collector (which can't be dot-sourced) and fed a policy
# export written the way secedit writes it, in UTF-16.
$collectorAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Collect-HostSnapshot.ps1'), [ref]$null, [ref]$null)
$parseFn = $collectorAst.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'ConvertFrom-SecEditInf' }, $true)[0]
. ([scriptblock]::Create($parseFn.Extent.Text))
$infFile = Join-Path $work 'secpol_sample.inf'
$infText = "[Unicode]`r`nUnicode=yes`r`n[System Access]`r`nMinimumPasswordAge = 0`r`nMaximumPasswordAge = -1`r`nMinimumPasswordLength = 8`r`nPasswordComplexity = 1`r`nLockoutBadCount = 0`r`nNewAdministratorName = ""Administrator""`r`n[Privilege Rights]`r`nSeDebugPrivilege = *S-1-5-32-544`r`nSeTcbPrivilege = `r`nSeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544,CORP\jsmith`r`n"
[System.IO.File]::WriteAllText($infFile, $infText, [System.Text.Encoding]::Unicode)
$pol = ConvertFrom-SecEditInf ([System.IO.File]::ReadAllLines($infFile, [System.Text.Encoding]::Unicode))
Assert-Equal $pol.systemAccess.MaximumPasswordAge -1 'secedit INF: negative value (never expires) parsed'
# Windows Update history: definition updates must not hide an unpatched Windows.
$defFn = $collectorAst.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Test-DefinitionUpdateTitle' }, $true)[0]
. ([scriptblock]::Create($defFn.Extent.Text))
Assert-True ((Test-DefinitionUpdateTitle 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.449.1.0)') -and (Test-DefinitionUpdateTitle 'Windows Malicious Software Removal Tool x64 - v5.131 (KB890830)') -and (Test-DefinitionUpdateTitle 'Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.2)')) 'update history: definition, platform and MSRT updates do not count as patching'
Assert-True ((Test-DefinitionUpdateTitle "Aggiornamento dell'intelligence sulla sicurezza per Microsoft Defender Antivirus -2267602 KB (versione 1.459.5.0)") -and (Test-DefinitionUpdateTitle 'Aggiornamento per Microsoft Defender Antivirus piattaforma antimalware - 4052623 KB (versione 4.18.26080.4)')) 'update history: localized titles are recognized by their KB number'
Assert-True (-not (Test-DefinitionUpdateTitle '2025-11 Aggiornamento cumulativo per Windows 11 Version 23H2 per sistemi basati su x64 (KB5068865)')) 'update history: a localized cumulative update still counts'
Assert-True (-not (Test-DefinitionUpdateTitle '2025-11 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5068865)') -and -not (Test-DefinitionUpdateTitle 'Windows 11, version 24H2 feature update')) 'update history: cumulative and feature updates count'
Assert-Equal $pol.systemAccess.MinimumPasswordLength 8 'secedit INF: account policy value parsed'
Assert-True (-not $pol.systemAccess.Contains('NewAdministratorName')) 'secedit INF: only the wanted account settings are kept'
Assert-Equal @($pol.privilegeRights.SeTcbPrivilege).Count 0 'secedit INF: a right nobody holds is an empty list'
Assert-Equal ($pol.privilegeRights.SeNetworkLogonRight -join '|') 'S-1-1-0|S-1-5-32-544|CORP\jsmith' 'secedit INF: SIDs and names kept, leading * removed'
# Get-RegValueRaw (the collector's own, taken from its source): a REG_EXPAND_SZ comes back as it is
# stored, so %USERPROFILE% in the transcription policy never turns into an account name in the
# snapshot. Written and read in a private HKCU key, removed afterwards.
$rawFn = $collectorAst.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-RegValueRaw' }, $true)[0]
. ([scriptblock]::Create($rawFn.Extent.Text))
$rawKey = "HKCU:\Software\HostBadgerRegression_$([guid]::NewGuid().ToString('N').Substring(0, 8))"
New-Item -Path $rawKey -Force | Out-Null
Set-ItemProperty -LiteralPath $rawKey -Name 'Dir' -Value '%USERPROFILE%\Documents\PSTranscripts' -Type ExpandString
Set-ItemProperty -LiteralPath $rawKey -Name 'Plain' -Value 'C:\Logs' -Type String
Assert-Equal (Get-RegValueRaw $rawKey 'Dir') '%USERPROFILE%\Documents\PSTranscripts' 'collector: a REG_EXPAND_SZ is read unexpanded (no account name reaches the snapshot)'
Assert-True ((Get-ItemProperty -LiteralPath $rawKey -Name 'Dir').Dir -ne '%USERPROFILE%\Documents\PSTranscripts') 'collector: an ordinary read would have expanded it, which is why the raw read exists'
Assert-Equal (Get-RegValueRaw $rawKey 'Plain') 'C:\Logs' 'collector: a plain string value is read as it is'
Assert-True ($null -eq (Get-RegValueRaw $rawKey 'Missing') -and $null -eq (Get-RegValueRaw "$rawKey\NoSuchKey" 'Dir')) 'collector: a missing value or key is $null, not an error'
Remove-Item -LiteralPath $rawKey -Recurse -Force
Assert-Equal @($weak.Findings | Where-Object { $_.Type -in 'password_policy_weak', 'account_lockout_weak' }).Count 9 'weak: 6 password policy and 3 lockout findings'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'user_rights_excessive' -and $_.Object -eq 'right: SeDebugPrivilege' -and $_.Severity -eq 'High' -and $_.Detail -match 'Users' }).Count -eq 1) 'debug right held by Users is High'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'user_rights_excessive' -and $_.Object -eq 'right: SeBackupPrivilege' -and $_.Severity -eq 'Medium' }).Count -eq 1) 'Backup Operators holding the backup right is Medium'
Assert-Equal @($hard.Findings | Where-Object { $_.Type -match 'password_policy|account_lockout|user_rights|deny_logon' }).Count 0 'hardened server: compliant policy, no finding'
Assert-Equal @($dc.Findings | Where-Object { $_.Type -match 'password_policy|account_lockout|deny_logon' }).Count 0 'domain controller: no local password policy, deny rights judged on the DC list'
# User rights on servers: the DC and member server lists of the CIS Server benchmarks, not the
# workstation one. The DC scenario keeps the Windows default for adding workstations to the domain.
$ur = @($dc.Findings | Where-Object { $_.Type -eq 'user_rights_excessive' })
Assert-Equal (($ur | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Cis)|$($_.CisBenchmark)" }) -join ';') 'right: SeMachineAccountPrivilege|Medium|2.2.5 (L1)|CIS Microsoft Windows Server 2019 Benchmark v4.0.0' 'DC: only Administrators may add workstations (server-only rule, quoted with its Server number)'
Assert-True ($ur[0].Detail -match 'Authenticated Users \(CIS Server 2019 2\.2\.5 expects Administrators\)') 'DC: the detail names who holds the right and the server rule'
$dcWs = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_dc.json'); $dcWs.host.os.caption = 'Microsoft Windows Server 2022 Standard'; $dcWs.host.os.build = 20348
$dcWs.securityPolicy.privilegeRights.SeRemoteInteractiveLogonRight = @('S-1-5-32-544', 'S-1-5-32-555'); $dcWs.securityPolicy.privilegeRights.SeDenyNetworkLogonRight = @()
$r = @((Invoke-HostChecks -Snapshot $dcWs -Config $config).Findings)
Assert-Equal (@($r | Where-Object { $_.Object -eq 'right: SeRemoteInteractiveLogonRight' }) | ForEach-Object { "$($_.Cis)|$($_.Detail -match 'Remote Desktop Users \(CIS Server 2022 2\.2\.9 expects Administrators\)')" }) '2.2.9 (L1)|True' 'DC: Remote Desktop Users on RDP logon is extra (DC variant 2.2.9)'
Assert-Equal (@($r | Where-Object { $_.Type -eq 'deny_logon_rights_missing' -and $_.Object -eq 'right: SeDenyNetworkLogonRight' }).Detail) 'Missing: Guests (CIS Server 2022 2.2.21).' 'DC: deny network logon needs Guests only (2.2.21)'
$ms = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $ms.securityPolicy.privilegeRights.SeInteractiveLogonRight = @('S-1-5-32-544', 'S-1-5-32-545'); $ms.securityPolicy.privilegeRights | Add-Member -NotePropertyName SeMachineAccountPrivilege -NotePropertyValue @('S-1-5-11') -Force
$r = @((Invoke-HostChecks -Snapshot $ms -Config $config).Findings | Where-Object { $_.Type -eq 'user_rights_excessive' })
Assert-Equal (($r | ForEach-Object { "$($_.Object)|$($_.Cis)" }) -join ';') 'right: SeInteractiveLogonRight|2.2.8 (L1)' 'member server: Users on local logon is extra (MS variant 2.2.8); the DC-only right is not judged'

# Server-only CIS rules. The DC scenario runs Windows Server 2019; a Server 2016 DC is built below.
$nlw = @($dc.Findings | Where-Object { $_.Type -eq 'dc_netlogon_policy_weak' } | Sort-Object Object)
Assert-Equal (($nlw | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Cis)" }) -join ';') 'Netlogon: RefusePasswordChange|Medium|2.3.5.5 (L1);Netlogon: VulnerableChannelAllowList|High|2.3.5.2 (L1);Server Operators: schedule tasks|Medium|2.3.5.1 (L1)' 'DC: Zerologon exceptions High, password change refusal and Server Operators tasks Medium'
Assert-True (@($nlw | Where-Object { $_.Detail -match 'CIS Server 2019 2\.3\.5\.2 expects it not configured' -and $_.CisBenchmark -match 'Server 2019' }).Count -eq 1) 'DC on Server 2019: a server-only rule quotes the Server 2019 benchmark'
$dc16 = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_dc.json'); $dc16.host.os.caption = 'Microsoft Windows Server 2016 Standard'; $dc16.host.os.build = 14393
$dc16Res = @((Invoke-HostChecks -Snapshot $dc16 -Config $config).Findings)
Assert-True (@($dc16Res | Where-Object { $_.Type -eq 'dc_netlogon_policy_weak' -and $_.Detail -match 'CIS Server 2016 2\.3\.5\.2' -and $_.CisBenchmark -match 'Server 2016 Benchmark v3\.0\.0' }).Count -eq 1 -and @($dc16Res | Where-Object { $_.Type -in 'stig_server2019', 'stig_server2022', 'stig_server2025' }).Count -eq 0) 'DC on Server 2016: its own CIS benchmark, and no Server 2019/2022/2025 STIG'
$ms16 = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $ms16.host.os.caption = 'Microsoft Windows Server 2016 Standard'; $ms16.host.os.build = 14393; $ms16.laps.windowsLapsPasswordExpirationProtection = 0
Assert-Equal (@((Invoke-HostChecks -Snapshot $ms16 -Config $config).Findings | Where-Object { $_.Object -like 'Windows LAPS*' }) | ForEach-Object { "$($_.CisBenchmark)|$($_.Detail -match 'CIS Server 2022 18\.9\.25\.2')" }) 'CIS Microsoft Windows Server 2022 Benchmark v4.0.0|True' 'Server 2016: the Windows LAPS rule its benchmark lacks is quoted from Server 2022'
Assert-Equal (@($dc.Findings | Where-Object { $_.Type -eq 'server_baseline_gaps' }) | ForEach-Object { "$($_.Object)|$($_.Cis)" }) 'Shutdown without logon|2.3.13.1 (L1)' 'DC: shutdown from the logon screen (2.3.13.1)'
Assert-Equal (@($dc.Findings | Where-Object { $_.Type -eq 'ldap_server_signing_off' } | ForEach-Object { $_.Cis } | Sort-Object) -join ',') '2.3.5.3 (L1),2.3.5.4 (L1)' 'DC: LDAP channel binding and signing quote their server rules'
$ms = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$ms.hardening.serverLogon.forceUnlockLogon = 0; $ms.laps.windowsLapsPasswordExpirationProtection = 0
$r = @((Invoke-HostChecks -Snapshot $ms -Config $config).Findings | Where-Object { $_.Type -eq 'server_baseline_gaps' } | Sort-Object Object)
Assert-Equal (($r | ForEach-Object { "$($_.Object)|$($_.Cis)" }) -join ';') 'Unlock without domain controller|2.3.7.8 (L1);Windows LAPS: password expiration protection|18.9.25.2 (L1)' 'member server: unlock with cached credentials and LAPS expiry protection off'
$ms.laps.windowsLapsBackupDirectory = 1
Assert-Equal @((Invoke-HostChecks -Snapshot $ms -Config $config).Findings | Where-Object { $_.Object -like 'Windows LAPS*' }).Count 0 'LAPS backing up to Entra ID: expiry protection does not apply'
Assert-Equal @($hard.Findings | Where-Object { $_.Type -match 'server_baseline_gaps|dc_netlogon' }).Count 0 'hardened member server: no server-only finding'
Assert-Equal @($part.NotEvaluated | Where-Object { $_.Type -in 'password_policy_weak', 'account_lockout_weak', 'user_rights_excessive', 'deny_logon_rights_missing' }).Count 4 'partial: policy checks not evaluated when the export failed'
# A service folder that users can write: Medium and "DLL planting"; High once non-admin users can start the service.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'service_binary_writable' -and $_.Object -eq 'service: PrintHelper' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'program itself is not writable' -and $_.Detail -match 'DLL planting' }).Count -eq 1) 'service folder writable: Medium, and the finding says the program itself is not writable (DLL planting)'
$startSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
foreach ($sv in @($startSnap.services | Where-Object { $_.name -eq 'PrintHelper' })) { Add-Member -InputObject $sv -NotePropertyName startableBy -NotePropertyValue @('S-1-1-0') -Force }
$startRes = Invoke-HostChecks -Snapshot $startSnap -Config $config
Assert-True (@($startRes.Findings | Where-Object { $_.Type -eq 'service_binary_writable' -and $_.Object -eq 'service: PrintHelper' -and $_.Severity -eq 'High' -and $_.Detail -match 'Everyone can start the service' }).Count -eq 1) 'service folder writable and startable by Everyone: High'
foreach ($sv in @($startSnap.services | Where-Object { $_.name -eq 'PrintHelper' })) { $sv.executable = 'C:\ProgramData\Contoso\svc.exe' }
Assert-True (@((Invoke-HostChecks -Snapshot $startSnap -Config $config).Findings | Where-Object { $_.Type -eq 'service_binary_writable' -and $_.Object -eq 'service: PrintHelper' -and $_.Detail -match 'lets users create files by default' }).Count -eq 1) 'service under ProgramData: the finding explains the inherited default permission'
# A folder above a service program that a non-administrator controls.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'service_path_ancestor_control' -and $_.Object -eq 'service: ContosoUpdater' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'has FullControl on the folder 1 level\(s\) above' -and $_.Detail -match 'owns the folder 2 level\(s\) above' -and $_.Detail -notmatch '[a-z]:\\' }).Count -eq 1) 'ancestor control: a standard account with control of parent folders is Medium, named by level, and the text has no drive path'
$ancSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
foreach ($sv in @($ancSnap.services | Where-Object { $_.name -eq 'ContosoUpdater' })) { $sv.ancestorControl = @([PSCustomObject]@{ level = 1; kind = 'acl'; sid = 'S-1-5-32-545'; rights = 'FullControl' }) }
Assert-True (@((Invoke-HostChecks -Snapshot $ancSnap -Config $config).Findings | Where-Object { $_.Type -eq 'service_path_ancestor_control' -and $_.Object -eq 'service: ContosoUpdater' -and $_.Severity -eq 'High' }).Count -eq 1) 'ancestor control: control given to all users on a LocalSystem service is High'
foreach ($sv in @($ancSnap.services | Where-Object { $_.name -eq 'ContosoUpdater' })) { $sv.ancestorControl = @([PSCustomObject]@{ level = 1; kind = 'acl'; sid = ($ancSnap.localAccounts.administrators | Where-Object { $_.class -eq 'User' } | Select-Object -First 1).sid; rights = 'FullControl' }) }
Assert-Equal @((Invoke-HostChecks -Snapshot $ancSnap -Config $config).Findings | Where-Object { $_.Type -eq 'service_path_ancestor_control' }).Count 0 'ancestor control: a member of the local Administrators group is not reported'
# PowerShell 2.0: a registration left behind by a removed feature (no engine assembly) is not reported;
# an older snapshot without the file field still is.
$psSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
Assert-True (Has $weak 'powershell_v2_enabled' 'PowerShell 2.0' 'Medium') 'PowerShell 2.0: registration and engine assembly present is reported'
$psSnap.powershell.v2EngineFile = $false
Assert-Equal @((Invoke-HostChecks -Snapshot $psSnap -Config $config).Findings | Where-Object { $_.Type -eq 'powershell_v2_enabled' }).Count 0 'PowerShell 2.0: a registration without the engine assembly (feature removed by Windows) is not reported'
$psSnap.powershell.PSObject.Properties.Remove('v2EngineFile')
Assert-Equal @((Invoke-HostChecks -Snapshot $psSnap -Config $config).Findings | Where-Object { $_.Type -eq 'powershell_v2_enabled' }).Count 1 'PowerShell 2.0: an older snapshot without the file field is judged on the registration'
# The downgrade also needs the .NET 2.0 CLR (v2.0.50727, the NetFx3 feature): without it the engine cannot
# start, so the finding drops to Low and says why; an older snapshot without the field keeps Medium.
$clrSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
$clrSnap.powershell.v2ClrFile = $false
Assert-True (@((Invoke-HostChecks -Snapshot $clrSnap -Config $config).Findings | Where-Object { $_.Type -eq 'powershell_v2_enabled' -and $_.Severity -eq 'Low' -and $_.Detail -match 'v2\.0\.50727' -and $_.Detail -match 'still to be removed' }).Count -eq 1) 'PowerShell 2.0: without the .NET 2.0 CLR the engine cannot start, so the finding is Low and says the feature is still installed'
$clrSnap.powershell.PSObject.Properties.Remove('v2ClrFile')
Assert-True (@((Invoke-HostChecks -Snapshot $clrSnap -Config $config).Findings | Where-Object { $_.Type -eq 'powershell_v2_enabled' -and $_.Severity -eq 'Medium' }).Count -eq 1) 'PowerShell 2.0: an older snapshot without the CLR field keeps Medium'
# AlwaysInstallElevated: Windows Installer needs the machine policy and the user's own. High only when a
# loaded profile has it too, Medium when the machine policy is alone or no profile could be read.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'always_install_elevated' -and $_.Severity -eq 'High' -and $_.Detail -match 'user policy of jsmith' -and $_.Found -eq '1 (machine and user policy)' }).Count -eq 1) 'AlwaysInstallElevated: machine and user policy set is High and names the user'
$aieSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
$aieSnap.uac.alwaysInstallElevatedUsers = @()
Assert-True (@((Invoke-HostChecks -Snapshot $aieSnap -Config $config).Findings | Where-Object { $_.Type -eq 'always_install_elevated' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'none of the 2 loaded user profile' }).Count -eq 1) 'AlwaysInstallElevated: the machine policy alone installs nothing elevated, so it is Medium'
$aieSnap.uac.alwaysInstallElevatedUserHives = 0
Assert-True (@((Invoke-HostChecks -Snapshot $aieSnap -Config $config).Findings | Where-Object { $_.Type -eq 'always_install_elevated' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'no user profile was loaded' }).Count -eq 1) 'AlwaysInstallElevated: with no loaded profile the per-user half is unconfirmed'
$aieSnap.uac.PSObject.Properties.Remove('alwaysInstallElevatedUserHives')
Assert-True (@((Invoke-HostChecks -Snapshot $aieSnap -Config $config).Findings | Where-Object { $_.Type -eq 'always_install_elevated' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'older collector' }).Count -eq 1) 'AlwaysInstallElevated: an older snapshot says the per-user policy is unconfirmed'
# Service permissions: reconfiguring is High, deleting Medium, starting alone is not reported.
Assert-True (Has $weak 'service_permissions_weak' 'service: LegacyBackup' 'High') 'service permissions: Users may change the configuration: High'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'service_permissions_weak' -and $_.Object -eq 'service: GameLauncherSvc' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'Everyone may Start, Stop, Delete' }).Count -eq 1) 'service permissions: Everyone may delete: Medium, and the rights are named'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'service_permissions_weak' -and $_.Object -eq 'service: TrayAssist' }).Count 0 'service permissions: start alone is not reported'
# Machine PATH: a missing folder Authenticated Users may create at the drive root is High (named without
# "C:\", which the AI leak check would stop), one a non-admin account may write Medium, one only an
# administrator may write is not reported.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'system_path_writable' -and $_.Object -eq 'path folder: C:\Python27' -and $_.Severity -eq 'High' -and $_.Detail -match 'does not exist and Authenticated Users \(CreateDirectories\) may create it at the root of drive C:;' }).Count -eq 1) 'PATH: a missing folder users may create is High'
Assert-True (Has $weak 'system_path_writable' 'path folder: C:\Tools\bin' 'Medium') 'PATH: a folder one non-admin account may write is Medium'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'system_path_writable' -and $_.Object -match 'Admin\\scripts|system32' }).Count 0 'PATH: a folder only an administrator may write, and the stock ones, are not reported'
# Program folders: Python at the drive root is reported; the vendor agent (a service finding already)
# and the tools folder (a PATH finding already) are not reported twice.
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'program_dir_writable' -and $_.Object -eq 'program: Python 3.9.13 (64-bit)' -and $_.Severity -eq 'Medium' -and $_.Detail -match '^C:\\Python39: Authenticated Users' -and $_.Detail -match 'root of the drive' -and $_.Detail -match 'Also installed inside it: Python 3\.9\.13 Tcl/Tk Support\.' }).Count -eq 1) 'program folder writable by users: Medium, and a program installed inside it is named in the same finding'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'program_dir_writable' }).Count 1 'program folder: one already reported as a service or PATH folder is not reported again'
$permSnap = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')
$admSid = ($permSnap.localAccounts.administrators | Where-Object { $_.class -eq 'User' } | Select-Object -First 1).sid
foreach ($sv in @($permSnap.services | Where-Object { $_.name -eq 'LegacyBackup' })) { $sv.permissions = @([PSCustomObject]@{ sid = $admSid; rights = 'GenericAll' }) }
Assert-Equal @((Invoke-HostChecks -Snapshot $permSnap -Config $config).Findings | Where-Object { $_.Type -eq 'service_permissions_weak' -and $_.Object -eq 'service: LegacyBackup' }).Count 0 'service permissions: a member of the local Administrators group is not reported'
foreach ($sv in @($permSnap.services)) { $sv.PSObject.Properties.Remove('permissionsRead') }
$permRes = Invoke-HostChecks -Snapshot $permSnap -Config $config
Assert-True (@($permRes.Findings | Where-Object { $_.Type -eq 'service_permissions_weak' }).Count -eq 0 -and @($permRes.NotEvaluated | Where-Object { $_.Type -eq 'service_permissions_weak' -and $_.Reason -match 'older collector' }).Count -eq 1) 'service permissions: a snapshot from an older collector lists the check as not evaluated'
# The AI leak check must accept the text of a service finding under ProgramData (no drive path in the prose).
$pdRes = Invoke-HostChecks -Snapshot $startSnap -Config $config
$pdFindings = @($pdRes.Findings | Where-Object { $_.Category -ne 'DISA STIG' })
$pdPz = New-HostPseudonymizer -Snapshots @($startSnap) -Findings $pdFindings -HostOrder @(Get-SnapshotHostName $startSnap)
$pdPrompt = New-AiPrompt -Findings $pdFindings -Hosts @([PSCustomObject]@{ Name = (Get-SnapshotHostName $startSnap); Role = 'workstation'; Score = [PSCustomObject]@{ Score = 10; Grade = 'F'; Penalty = 100; ChecksTriggered = 1 }; NotEvaluated = @($pdRes.NotEvaluated); Edr = @(); EdrKnown = $true; CollectedUtc = (ConvertTo-UtcDate $startSnap.meta.collectedAtUtc); Os = 'x'; AsSystem = $true; AsAdmin = $true; Synthetic = $true; Findings = $pdFindings }) -Pz $pdPz -Comparison $null
Assert-True (@(Test-AiLeak -Pz $pdPz -Text $pdPrompt).Count -eq 0 -and $pdPrompt -match 'lets users create files by default') 'AI: a service finding under ProgramData passes the leak check'
$sdKey = New-Object System.Security.AccessControl.RawSecurityDescriptor 'D:(A;;CCRPWPSDRC;;;WD)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;IU)'
Assert-True (@($sdKey.DiscretionaryAcl | Where-Object { $_.AccessMask -band 0x10 } | ForEach-Object { $_.SecurityIdentifier.Value }) -contains 'S-1-1-0') 'service security descriptor: the start right is bit 0x10'
# ------------------------------------------------------------------ DISA STIG registry rules
Assert-True (@(Get-StigCatalog).Count -ge 450) 'STIG catalog loads (450+ registry rules)'
$stigE = @{ x = @{ op = 'eq'; v = '1' }; t = 'D' }; $stigI = @{ x = @{ op = 'in'; v = @('2', '3'); absentOk = $true }; t = 'D' }
$stigR = @{ x = @{ op = 'range'; min = 16384; max = $null; absentOk = $false }; t = 'D' }; $stigA = @{ x = @{ op = 'absent' }; t = 'N' }
Assert-True ($null -eq (Test-StigValue $stigE $true 1) -and (Test-StigValue $stigE $true 0) -match 'expected 1' -and (Test-StigValue $stigE $false $null) -eq 'not configured') 'STIG value: exact value, wrong value, not configured'
Assert-True ($null -eq (Test-StigValue $stigI $false $null) -and $null -eq (Test-StigValue $stigI $true 3) -and (Test-StigValue $stigI $true 1) -match 'expected 2 or 3') 'STIG value: list of values, absent allowed when the rule says so'
Assert-True ($null -eq (Test-StigValue $stigR $true 32768) -and (Test-StigValue $stigR $true 4096) -match 'expected 16384 or more' -and (Test-StigValue $stigR $false $null) -eq 'not configured') 'STIG value: minimum'
Assert-True ($null -eq (Test-StigValue $stigA $false $null) -and (Test-StigValue $stigA $true 5) -match 'not set') 'STIG value: must be absent'
Assert-Equal (@($hard.Findings | Where-Object { $_.Type -like 'stig_*' }) | ForEach-Object { "$($_.Type)|$($_.Object -match '^WN22-MS V-')|$($_.Detail -match 'not configured')" }) 'stig_server2022|True|True' 'STIG: the compliant host has only the rule left unconfigured, its other Server 2022 member server rules pass'
Assert-True (@($dc.Findings | Where-Object { $_.Type -eq 'stig_server2019' -and $_.Object -match '^WN19-DC V-' }).Count -eq 2 -and @($dc.Findings | Where-Object { $_.Type -eq 'stig_server2022' -or $_.Object -match '^WN19-MS' }).Count -eq 0) 'STIG: a Server 2019 domain controller gets the 2019 DC rules only'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'stig_windows11' }).Count -eq 0 -and @($weak.Findings | Where-Object { $_.Type -eq 'stig_windows10' -and $_.Object -like 'WN10 V-*' }).Count -eq 3 -and @($lap.Findings | Where-Object { $_.Type -eq 'stig_windows10' }).Count -eq 0) 'STIG: Windows 10 is judged against its own STIG and not the Windows 11 one, and the other way round'
Assert-Equal ((@('stig_defender', 'stig_firewall', 'stig_edge', 'stig_chrome', 'stig_firefox', 'stig_office') | ForEach-Object { $ty = $_; @($weak.Findings | Where-Object { $_.Type -eq $ty }).Count }) -join '/') '3/3/3/3/3/3' 'STIG: three unconfigured rules per product on the weak host'
Assert-True (@($lap.Findings | Where-Object { $_.Type -eq 'stig_chrome' -or $_.Type -eq 'stig_office' }).Count -eq 0) 'STIG: a browser or Office that is not installed is not judged'
Assert-True (@($lap.Findings | Where-Object { $_.Type -eq 'stig_windows11' -and $_.Detail -match 'set to Allow, expected Deny' }).Count -eq 1) 'STIG: a wrong value says what it is and what is expected'
Assert-True (@($lap.Findings | Where-Object { $_.Type -eq 'stig_windows11' -and $_.Detail -match 'not configured' }).Count -eq 2) 'STIG: a value that is not configured is a finding'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'stig_office' -and $_.Detail -match 'user policy; 1 of 1 loaded user' }).Count -eq 3) 'STIG: a per-user policy is judged on the loaded user profiles'
Assert-True (@($part.NotEvaluated | Where-Object { $_.Type -eq 'stig_defender' -and $_.Reason -match 'Passive Mode' }).Count -eq 1) 'STIG: Defender in passive mode: its rules are not evaluated'
$noStig = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$noStig.PSObject.Properties.Remove('stig'); $noStig.meta.sectionsCollected = @($noStig.meta.sectionsCollected | Where-Object { $_ -ne 'stig' })
$noStigRes = Invoke-HostChecks -Snapshot $noStig -Config $config
Assert-True (@($noStigRes.NotEvaluated | Where-Object { $_.Type -like 'stig_*' -and $_.Reason -match "section 'stig' not in the snapshot" }).Count -eq 11 -and @($noStigRes.Findings | Where-Object { $_.Type -like 'stig_*' }).Count -eq 0) 'STIG: a snapshot without the stig section lists the rules as not evaluated, never as clean'
$skipOut = Join-Path $work 'skipstig'; New-Item -ItemType Directory -Path $skipOut -Force | Out-Null
$skipRun = & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $skipOut 'r.html') -SkipStig *>&1 | Out-String
Assert-True (@(Import-Csv (Join-Path $skipOut 'r.csv') | Where-Object { $_.Type -like 'stig_*' }).Count -eq 0 -and @(Import-Csv (Join-Path $skipOut 'r.csv')).Count -eq 379) 'STIG: -SkipStig leaves the STIG findings out and nothing else'
# The progress cursor draws only on an interactive console, moves its frame, and clears its line.
$script:SpinEnabled = $null; $script:SpinWidth = 0; Step-Spinner 'x' 6>&1 | Out-Null
Assert-True ($script:SpinEnabled -eq $false -or [Console]::IsOutputRedirected -eq $false) 'spinner: off when output is redirected'
# The cursor is written straight to the console (so a run log, a transcript of the host, never keeps it).
$spOut = New-Object System.IO.StringWriter; $spOld = [Console]::Out
try {
    [Console]::SetOut($spOut)
    $script:SpinEnabled = $true; $script:SpinWidth = 0; $script:SpinLast = 0; $spA = (Step-Spinner 'Reading' 6>&1 | Out-String); $spTxtA = $spOut.ToString()
    Start-Sleep -Milliseconds 120; $null = Step-Spinner 'Reading' 6>&1; $spTxtB = $spOut.ToString(); $spC = (Stop-Spinner 6>&1 | Out-String); $spTxtC = $spOut.ToString()
}
finally { [Console]::SetOut($spOld) }
Assert-True ($spTxtA -match 'Reading \|' -and $spTxtB -match 'Reading /' -and $spTxtC -match ' {5,}\r$' -and $script:SpinWidth -eq 0) 'spinner: frames advance and the line is cleared'
# The window shows the current step from $global:HostBadgerStatus (a download says Downloading, not
# Analyzing), with or without a console; the collector's own copy does the same.
$global:HostBadgerStatus = [hashtable]::Synchronized(@{ Text = '' })
try {
    $script:SpinEnabled = $false; Step-Spinner 'Downloading the CISA KEV catalog'; $stA = $global:HostBadgerStatus['Text']
    $colAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Collect-HostSnapshot.ps1'), [ref]$null, [ref]$null)
    $colSpin = $colAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Step-Spinner' }, $true)
    $script:SpinEnabled = $false; & ([scriptblock]::Create($colSpin.Body.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))) 'Collecting services'
    $stB = $global:HostBadgerStatus['Text']
}
finally { Remove-Variable -Name HostBadgerStatus -Scope Global -ErrorAction SilentlyContinue; $script:SpinEnabled = $null }
Assert-True ($stA -eq 'Downloading the CISA KEV catalog' -and $stB -eq 'Collecting services') 'spinner: the current step reaches the window (analyzer and collector)'
Assert-True (-not $spA.Trim() -and -not $spC.Trim()) 'spinner: nothing goes through the host, so the run log does not keep the frames'
$script:SpinEnabled = $null; $script:SpinWidth = 0
# Compliance charts on top, and the options to hide CIS / STIG from the report or keep STIG away from Gemini.
$cmp = Get-ComplianceStats -Hosts @(foreach ($sn in 'weak', 'hardened', 'laptop', 'dc', 'partial') { $rr = Invoke-One (Join-Path $fleet "hostsnapshot_$sn.json"); $sx = Import-HostSnapshot (Join-Path $fleet "hostsnapshot_$sn.json"); [PSCustomObject]@{ Name = (Get-SnapshotHostName $sx); Role = Get-SnapshotRole $sx; NotEvaluated = @($rr.NotEvaluated); StigEvaluated = $rr.StigEvaluated } }) -Findings $all
Assert-True ($cmp.StigEvaluated -gt 1500 -and $cmp.StigFailed -eq 27 -and $cmp.CisApplicable -gt 100 -and $cmp.CisFailed -gt 20 -and $cmp.CisFailed -lt $cmp.CisApplicable) 'compliance: STIG rules judged and failed, CIS-based checks applicable and failed'
$hideOut = Join-Path $work 'hide'; New-Item -ItemType Directory -Path $hideOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $hideOut 'show.html') *>&1 | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $hideOut 'hide.html') -HideCis -HideStig *>&1 | Out-Null
$showHtml = [System.IO.File]::ReadAllText((Join-Path $hideOut 'show.html')); $hideHtml = [System.IO.File]::ReadAllText((Join-Path $hideOut 'hide.html'))
Assert-True ($showHtml -match 'DISA STIG compliance: \d+% of \d+ rules' -and $showHtml -match 'CIS-based compliance: \d+% of \d+ checks' -and $showHtml -match 'WN11 V-253260') 'report: compliance charts on top, STIG findings listed'
Assert-True ($showHtml.IndexOf('Score per host') -lt $showHtml.IndexOf('DISA STIG compliance') -and $showHtml.IndexOf('DISA STIG compliance') -lt $showHtml.IndexOf('Findings by severity')) 'report: the compliance charts sit under the score'
Assert-True ($showHtml -match 'Summary by framework' -and $showHtml -match 'E8: Restrict administrative privileges' -and $showHtml -match "<details class='dash-more'><summary>Restrict administrative privileges <span class='meta'>\(\d+ requirement\(s\) judged\)" -and $showHtml -match "<span class='e8-ml'>ML1</span> Privileged users are assigned a dedicated privileged user account" -and $showHtml -match 'Checks not clean \(\d+\)' -and $showHtml -match '<b>ACSC Essential Eight\.</b> Restrict administrative privileges, ML3: Credential Guard functionality is enabled\.') 'report: CIS, STIG and Essential Eight have a summary row each, the dashboard lists the requirements not met in the ASD wording, and each check names its requirement'
Assert-True ([regex]::Match($showHtml, '(?s)Summary by category</h2>.*?</table>').Value -notmatch '<td>DISA STIG</td>' -and [regex]::Match($showHtml, '(?s)Summary by framework</h2>.*?</table>').Value -match '<td>DISA STIG') 'report: DISA STIG is in the summary by framework, not in the summary by category'
Assert-True ((Get-DashboardHtml -Hosts @([PSCustomObject]@{ Name = 'h'; Role = 'workstation'; Score = [PSCustomObject]@{ Score = 48; Grade = 'D' }; StigByType = @{}; NotEvaluated = @(); OptionalOff = @(); StigEvaluated = 0 }) -All @() -Shown @() -Title 't') -match 'Partial protection') 'dashboard: the verdict follows the grades (48, grade D, is partial protection)'
Assert-True ($hideHtml -match 'DISA STIG compliance' -and $hideHtml -match 'Hidden from this report: \d+ CIS-based and 27 DISA STIG' -and $hideHtml -notmatch 'WN11 V-253260' -and $hideHtml -notmatch 'CIS 18\.10\.7\.3' -and $hideHtml.Length -lt $showHtml.Length) 'report: -HideCis -HideStig leave the findings out and keep the charts'
Assert-Equal @(Import-Csv (Join-Path $hideOut 'hide.csv')).Count 406 'report: hidden findings stay in the CSV'
$aiNo = Join-Path $hideOut 'ai_no.txt'; $aiYes = Join-Path $hideOut 'ai_yes.txt'
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $hideOut 'a.html') -AiDryRun $aiNo *>&1 | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $hideOut 'b.html') -AiDryRun $aiYes -AiIncludeStig *>&1 | Out-Null
$aiNoTxt = [System.IO.File]::ReadAllText($aiNo); $aiYesTxt = [System.IO.File]::ReadAllText($aiYes)
Assert-True ($aiNoTxt -notmatch '## \[\w+\] stig_' -and $aiYesTxt -match '## \[\w+\] stig_windows11' -and $aiYesTxt.Length -gt $aiNoTxt.Length) 'AI: STIG findings stay out of the prompt unless -AiIncludeStig'
# ConvertTo-ReadableFileRights (collector): a FileSystemRights value whose bits don't match any named
# enum member (seen on real installer-written inherit-only ACEs using raw GENERIC_* bits) must not come
# out as a bare, unreadable number in the snapshot. [Type]$value throws for such values even though
# FileSystemRights is a [Flags] enum; this specifically guards against reintroducing that cast.
$rfrSrc = [System.IO.File]::ReadAllText((Join-Path $root 'Collect-HostSnapshot.ps1'))
$rfrFn = [regex]::Match($rfrSrc, '(?s)function ConvertTo-ReadableFileRights \{.*?\r?\n\}\r?\n').Value
Assert-True ([bool]$rfrFn) 'ConvertTo-ReadableFileRights is defined in the collector'
. ([scriptblock]::Create($rfrFn))
Assert-Equal (ConvertTo-ReadableFileRights -536805376) 'GenericRead, GenericWrite, GenericExecute, Delete' 'readable rights: a real-world raw GENERIC_* mask (seen on an Authenticated Users inherit-only ACE) is decomposed into names'
Assert-Equal (ConvertTo-ReadableFileRights ([int64][System.Security.AccessControl.FileSystemRights]::Modify)) 'Modify' 'readable rights: a normally-named value is unchanged'
Assert-Equal (ConvertTo-ReadableFileRights 0x10000000) 'GenericAll' 'readable rights: GENERIC_ALL alone is named, not left as a raw number'
# The collector reads exactly the values the catalog judges.
$collSrc = [System.IO.File]::ReadAllText((Join-Path $root 'Collect-HostSnapshot.ps1'))
$collList = @([regex]::Matches($collSrc, "(?m)^    '([MU])\|([^|]*)\|([^']*)'") | ForEach-Object { "$($_.Groups[1].Value)|$($_.Groups[2].Value)|$($_.Groups[3].Value -replace "''", "'")".ToLower() })
$catList = @(Get-StigCatalog | ForEach-Object { "$($_.h)|$($_.k)|$($_.n)".ToLower() } | Select-Object -Unique)
Assert-Equal (@($catList | Where-Object { $collList -notcontains $_ }).Count) 0 'STIG: the collector reads every value the catalog judges'
# ------------------------------------------------------------------ pending updates and software against the CISA KEV catalog
$kevSample = Join-Path $work 'kev_sample.json'
[System.IO.File]::WriteAllText($kevSample, (@{
            title = 'CISA Catalog of Known Exploited Vulnerabilities'; catalogVersion = '2026.10.01'
            vulnerabilities = @(
                @{ cveID = 'CVE-2026-1001'; vendorProject = 'Contoso'; product = 'CAD Viewer'; vulnerabilityName = 'Contoso CAD Viewer file parsing flaw'; dateAdded = '2026-03-02'; knownRansomwareCampaignUse = 'Unknown' },
                @{ cveID = 'CVE-2026-2002'; vendorProject = 'Contoso'; product = 'CAD Viewer'; vulnerabilityName = 'Contoso CAD Viewer RCE'; dateAdded = '2026-08-20'; knownRansomwareCampaignUse = 'Known' },
                @{ cveID = 'CVE-2026-3003'; vendorProject = 'Mozilla'; product = 'Firefox'; vulnerabilityName = 'Firefox use after free'; dateAdded = '2026-05-11'; knownRansomwareCampaignUse = 'Unknown' },
                @{ cveID = 'CVE-2026-4004'; vendorProject = 'Microsoft'; product = 'Windows SMB'; vulnerabilityName = 'SMB flaw'; dateAdded = '2026-06-01'; knownRansomwareCampaignUse = 'Known' },
                @{ cveID = 'CVE-2026-5005'; vendorProject = 'Fabrikam'; product = 'Reporting Suite'; vulnerabilityName = 'Not installed anywhere'; dateAdded = '2026-07-01'; knownRansomwareCampaignUse = 'Unknown' })
        } | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
# An entry whose product is only the vendor's name matches its own product, not all of that vendor.
$kevGeneric = @([PSCustomObject]@{ Cve = 'CVE-2026-6006'; Vendor = 'Microsoft'; Product = 'Microsoft'; Name = 'Microsoft Exchange Server Cross-Site Scripting Vulnerability'; DateAdded = '2026-05-15'; Ransomware = $false }, [PSCustomObject]@{ Cve = 'CVE-2026-6007'; Vendor = 'ImageMagick'; Product = 'ImageMagick'; Name = 'ImageMagick Flaw'; DateAdded = '2026-05-15'; Ransomware = $false })
Assert-Equal (@(Get-KevIndex $kevGeneric | ForEach-Object { "$($_.Vendor)|$($_.Product)" } | Sort-Object) -join ', ') 'ImageMagick|ImageMagick, Microsoft|Exchange Server' 'KEV: a product that is only the name of a vendor with many products comes from the title'
$kevParsed = @(ConvertFrom-KevCatalog ([System.IO.File]::ReadAllText($kevSample)))
Assert-True ($kevParsed.Count -eq 5 -and @($kevParsed | Where-Object { $_.Ransomware }).Count -eq 2) 'KEV: the catalog is parsed (cve, vendor, product, date, ransomware use)'
$cfgKev = $config.Clone(); $cfgKev['Kev'] = $kevParsed
$weakKev = Invoke-One (Join-Path $fleet 'hostsnapshot_weak.json') $cfgKev
$hardKev = Invoke-One (Join-Path $fleet 'hostsnapshot_hardened.json') $cfgKev
Assert-True (Has $weakKev 'kev_software_match' 'software: Contoso CAD Viewer' 'Medium') 'KEV: installed software matching a product with ransomware use is Medium'
Assert-True (Has $weakKev 'kev_software_match' 'software: Mozilla Firefox' 'Low') 'KEV: a plain match is Low'
Assert-Equal @($weakKev.Findings | Where-Object { $_.Type -eq 'kev_software_match' }).Count 2 'KEV: Windows components and products that are not installed do not match'
Assert-True (@($weakKev.Findings | Where-Object { $_.Type -eq 'kev_software_match' -and $_.Detail -match '^Installed as Contoso CAD Viewer \(version 5\.1\.0\)\. CISA KEV lists 2 exploited vulnerabilities' -and $_.Detail -match 'CVE-2026-2002' -and $_.Detail -match 'no version ranges' }).Count -eq 1) 'KEV: the finding names the installed program, the CVEs and says the version is not checked'
Assert-Equal @($hardKev.Findings | Where-Object { $_.Type -eq 'kev_software_match' }).Count 0 'KEV: software without a match gives no finding'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'kev_software_match' }).Count 0 'KEV: without a catalog the check is off, not "not evaluated"'
Assert-Equal @($weak.NotEvaluated | Where-Object { $_.Type -in 'kev_software_match', 'updates_pending' }).Count 0 'KEV and pending updates: opt-in checks that nobody asked for are not listed as not evaluated'
# Software out of support (lifecycle table in lib\Checks.ps1)
Assert-True ((Has $weak 'software_eol' 'software: Adobe Flash Player' 'High') -and (Has $weak 'software_eol' 'software: Python 2' 'Medium') -and (Has $weak 'software_eol' 'software: Node.js 16' 'Medium') -and (Has $weak 'software_eol' 'software: Microsoft Visual C++ 2010 Redistributable' 'Low')) 'software EOL: Flash High, Python 2 and Node.js 16 Medium, Visual C++ 2010 Low'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'software_eol' }).Count 4 'software EOL: supported programs (Firefox, Visual C++ 2022, Notepad++) give no finding'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'software_eol' -and $_.Detail -match '^Installed as Python 2\.7\.18 \(64-bit\) \(version 2\.7\.18150\)\. Support for Python 2 ended 2020-01-01, \d+ days before collection\.$' -and $_.Found -eq 'Python 2, end of life 2020-01-01' -and $_.Expected -eq 'a supported release' }).Count -eq 1) 'software EOL: detail, found and expected'
Assert-Equal @($hard.Findings | Where-Object { $_.Type -eq 'software_eol' }).Count 0 'software EOL: hardened host clean'
$eolCase = { param($n, $v) $r = Get-SoftwareLifecycle ([PSCustomObject]@{ name = $n; version = $v }); if ($r) { $r.Product } else { '-' } }
Assert-Equal ((@(
            @('Microsoft .NET Runtime - 6.0.36 (x64)', '48.144.23186'), @('Microsoft ASP.NET Core 3.1.32 - Shared Framework (x64)', '3.1.32.0'), @('Microsoft Windows Desktop Runtime - 8.0.11 (x64)', '64.44.29411'),
            @('Microsoft .NET Framework 4.8.1 Targeting Pack', '4.8.09032'), @('Node.js', '22.11.0'), @('Node.js', '8.17.0'), @('Java 8 Update 431 (64-bit)', '8.0.4310.11'), @('Java 7 Update 80', '7.0.800'),
            @('Microsoft Office Professional Plus 2016', '16.0.4266.1001'), @('Microsoft 365 Apps for enterprise - en-us', '16.0.18129.20158'), @('Microsoft Visual Studio 2010 Tools for Office Runtime (x64)', '10.0.60917'),
            @('Microsoft SQL Server 2014 (64-bit)', ''), @('Microsoft SQL Server 2014 Management Objects', '12.0.2000.8'), @('Adobe Reader XI (11.0.23)', '11.0.23'), @('Adobe Acrobat Reader DC', '24.004.20220'), @('Python 3.12.7 (64-bit)', '3.12.7150.0')
        ) | ForEach-Object { & $eolCase $_[0] $_[1] }) -join '|') 'Microsoft .NET 6|Microsoft .NET Core 3.1|-|-|-|Node.js 9 and older|-|Java 7|Microsoft Office 2016|-|-|Microsoft SQL Server 2014|-|Adobe Reader/Acrobat XI and older|-|-' 'software EOL: names and versions matched to the right release, supported and unrelated programs left alone'
$eolSoon = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $eolSoon.software = @([ordered]@{ name = 'Microsoft .NET Runtime - 8.0.11 (x64)'; version = '8.0.11'; publisher = 'Microsoft Corporation' }, [ordered]@{ name = 'Microsoft SQL Server 2016 (64-bit)'; version = ''; publisher = 'Microsoft Corporation' })
$eolSoon.meta.collectedAtUtc = '2026-07-14T08:00:00Z'
Assert-Equal @((Invoke-HostChecks -Snapshot $eolSoon -Config $config).Findings | Where-Object { $_.Type -eq 'software_eol' }).Count 0 'software EOL: judged at collection time (SQL Server 2016 on its last day of support is not yet a finding)'
# endoflife.date data (API v1 shape, -EolFile / -EolOnline): current dates for software_eol, and
# software_outdated for a program behind the latest release of its line. Collected 2026-10-01.
$eolSample = Join-Path $work 'eol_sample.json'
$eolRel = { param($n, $isEol, $eol, $latest, $date, $eoes) [ordered]@{ name = $n; isEol = $isEol; eolFrom = $eol; eoesFrom = $eoes; latest = $(if ($latest) { [ordered]@{ name = $latest; date = $date } } else { $null }) } }
# SQL Server: one line per service pack, with its label and the latest GDR build.
$sqlRel = { param($n, $label, $isEol, $eol, $latest, $date, $eoes, $gdr) $r = & $eolRel $n $isEol $eol $latest $date $eoes; $r['label'] = $label; $r['custom'] = [ordered]@{ latestGdr = $gdr }; $r }
[System.IO.File]::WriteAllText($eolSample, ([ordered]@{ schema_version = '1.2.1'; total = 9; result = @(
                [ordered]@{ name = 'mssqlserver'; releases = @((& $sqlRel '16.0' "2022 'Dallas'" $false '2033-01-11' '16.0.4295.3 CU27' '2026-09-15' $null '16.0.1200.5'), (& $sqlRel '15.0' "2019 'Aris/Seattle'" $false '2030-01-08' '15.0.4490.9 CU32+GDR' '2026-04-08' $null '15.0.2190.7'),
                        (& $sqlRel '13.0-sp3-acp' '2016 SP3 Azure Connect Pack' $true '2026-07-14' '13.0.7095.1 Azure Connect pack+GDR' '2026-07-14' '2029-07-17' '13.0.7095.1'), (& $sqlRel '13.0-sp3' '2016 SP3' $true '2026-07-14' '13.0.6500.1 GDR' '2026-07-14' '2029-07-17' '13.0.6500.1'),
                        (& $sqlRel '13.0-sp2' '2016 SP2' $true '2022-10-11' '13.0.5893.48 CU17+GDR' '2022-06-14' $null '13.0.5108.50'), (& $sqlRel '12.0-sp3' "2014 'Hekaton' SP3" $true '2024-07-09' '12.0.6449.1 CU4+GDR' '2023-10-10' '2027-07-12' '12.0.6179.1'),
                        (& $sqlRel '10.50-sp3' "2008 R2 'Kilimanjaro' SP3" $true '2019-07-09' '10.50.6785.2 GDR' '2023-02-14' '2022-07-12' '10.50.6785.2')) },
                [ordered]@{ name = 'python'; releases = @((& $eolRel '3.12' $false '2028-10-31' '3.12.9' '2026-06-01'), (& $eolRel '2.7' $true '2020-01-01' '2.7.18' '2020-04-19')) },
                [ordered]@{ name = 'nodejs'; releases = @((& $eolRel '22' $false '2027-04-30' '22.9.0' '2026-09-21'), (& $eolRel '16' $true '2023-09-11' '16.20.2' '2023-08-08')) },
                [ordered]@{ name = 'firefox'; releases = @((& $eolRel '157' $false '2026-10-13' '157.0' '2026-09-15'), (& $eolRel '118' $true '2023-10-24' '118.0.2' '2023-10-10')) },
                [ordered]@{ name = 'oracle-jdk'; releases = @((& $eolRel '8' $true '2022-03-31' '8u503' '2026-07-21' '2030-12-31')) },
                [ordered]@{ name = 'powershell'; releases = @((& $eolRel '7.4' $false '2026-11-10' '7.4.20' '2026-10-06')) },
                [ordered]@{ name = 'notepad-plus-plus'; releases = @((& $eolRel '8.9' $false $null '8.9.8.1' '2026-09-24')) },
                [ordered]@{ name = 'eclipse-temurin'; releases = @((& $eolRel '25' $false '2031-09-30' '25.0.4.1+1' '2026-08-19')) },
                [ordered]@{ name = 'adonisjs'; releases = @((& $eolRel '7' $false $null '7.0.0' '2026-01-01')) })
        } | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
$eolCat = ConvertFrom-EolCatalog ([System.IO.File]::ReadAllText($eolSample))
Assert-True ($eolCat.Count -eq 8 -and -not $eolCat.ContainsKey('adonisjs') -and @($eolCat['oracle-jdk'])[0].EoesFrom -eq '2030-12-31' -and @($eolCat['python'] | Where-Object { $_.Name -eq '3.12' })[0].Latest -eq '3.12.9') 'endoflife.date: the products HostBadger maps are read, with end of support, extended support and latest release'
Assert-Equal (@((ConvertFrom-EolCatalog (ConvertTo-EolCatalogJson $eolCat 'test'))['oracle-jdk']) | ConvertTo-Json -Compress) (@($eolCat['oracle-jdk']) | ConvertTo-Json -Compress) 'endoflife.date: the copy kept next to the report reads back the same'
Assert-True ((Compare-SoftwareVersion '8 Update 431' '8u503') -lt 0 -and (Compare-SoftwareVersion '157.0' '157.0.1') -lt 0 -and (Compare-SoftwareVersion '3.12.9' '3.12.9') -eq 0 -and (Compare-SoftwareVersion '21.0.12' '21.0.5') -gt 0 -and (Compare-SoftwareVersion '25.0.4.1+1' '25.0.4.1+7') -eq 0) 'versions compared number by number, build metadata ignored'
Assert-Equal ((@(@('8.9.1', '8.9.8.1'), @('7.4.20', '7.4.21'), @('157.0', '157.0.1'), @('22.1.0', '23.0.0'), @('3.12.9', '3.12.9')) | ForEach-Object { Get-SoftwareVersionGap $_[0] $_[1] }) -join ',') '7,1,1,0,0' 'version gap: how far behind inside the release line'
$eolHost = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $eolHost.meta.collectedAtUtc = '2026-10-01T08:00:00Z'
$eolHost.software = @(
    [ordered]@{ name = 'Python 3.12.1 (64-bit)'; version = '3.12.1150.0'; publisher = 'Python Software Foundation' },
    [ordered]@{ name = 'Python 2.7.18 (64-bit)'; version = '2.7.18150'; publisher = 'Python Software Foundation' },
    [ordered]@{ name = 'Node.js'; version = '22.8.0'; publisher = 'Node.js Foundation' },
    [ordered]@{ name = 'Mozilla Firefox (x64 en-US)'; version = '118.0'; publisher = 'Mozilla' },
    [ordered]@{ name = 'Java 8 Update 431 (64-bit)'; version = '8.0.4310.11'; publisher = 'Oracle Corporation' },
    [ordered]@{ name = 'PowerShell 7-x64'; version = '7.4.6.0'; publisher = 'Microsoft Corporation' },
    [ordered]@{ name = 'Adobe Flash Player 32 NPAPI'; version = '32.0.0.465'; publisher = 'Adobe' },
    [ordered]@{ name = 'Notepad++ (64-bit x64)'; version = '8.9.1'; publisher = 'Notepad++ Team' },
    [ordered]@{ name = 'Eclipse Temurin JDK with Hotspot 25.0.2+10 (x64)'; version = '25.0.2.10'; publisher = 'Eclipse Adoptium' })
$cfgEol = $config.Clone(); $cfgEol['Eol'] = $eolCat
$eolRes = @((Invoke-HostChecks -Snapshot $eolHost -Config $cfgEol).Findings | Where-Object { $_.Type -like 'software_*' })
Assert-Equal (($eolRes | Sort-Object Type, Object | ForEach-Object { "$($_.Type)|$($_.Object)|$($_.Severity)" }) -join ';') 'software_eol|software: Adobe Flash Player|High;software_eol|software: Java 8|Low;software_eol|software: Python 2|Medium;software_outdated|software: Eclipse Temurin|Low;software_outdated|software: Mozilla Firefox|Medium;software_outdated|software: Notepad++|Low;software_outdated|software: Python|Low' 'endoflife.date: what is judged and how (Node.js one release behind inside the grace period, PowerShell 7.4.20 released after collection)'
Assert-True (@($eolRes | Where-Object { $_.Object -eq 'software: Python' -and $_.Detail -match 'Python 3\.12 is still supported, but 3\.12\.9 came out 2026-06-01, 122 days before collection' -and $_.Found -eq '3.12.1' -and $_.Expected -eq '3.12.9 or later' }).Count -eq 1) 'software outdated: names the release line, the missing release and its date'
Assert-True (@($eolRes | Where-Object { $_.Object -eq 'software: Notepad++' -and $_.Detail -match 'several releases behind 8\.9\.8\.1 \(out 2026-09-24\)' }).Count -eq 1) 'software outdated: several releases behind a recent one is flagged inside the grace period'
Assert-True (@($eolRes | Where-Object { $_.Object -eq 'software: Java 8' -and $_.Detail -match 'Support for Java 8 ended 2022-03-31' -and $_.Detail -match 'Paid extended support runs until 2030-12-31' }).Count -eq 1) 'software EOL: paid extended support still running is Low and says until when'
Assert-True (@($eolRes | Where-Object { $_.Object -eq 'software: Mozilla Firefox' -and $_.Detail -match 'Release line 118 stopped receiving fixes 2023-10-24' }).Count -eq 1 -and @($eolRes | Where-Object { $_.Type -eq 'software_eol' -and $_.Object -match 'Firefox' }).Count -eq 0) 'software outdated: a rapid-release browser on an ended line is behind, not out of support'
Assert-True (@($eolRes | Where-Object { $_.Object -eq 'software: Python 2' -and $_.Detail -match '\(endoflife\.date\)' }).Count -eq 1 -and @($eolRes | Where-Object { $_.Object -eq 'software: Adobe Flash Player' -and $_.Detail -notmatch 'endoflife' }).Count -eq 1) 'software EOL: the downloaded data wins, the table keeps the Object and covers what the data lacks'
$cfgEol['SoftwareGraceDays'] = 5
Assert-True (@((Invoke-HostChecks -Snapshot $eolHost -Config $cfgEol).Findings | Where-Object { $_.Type -eq 'software_outdated' -and $_.Object -eq 'software: Node.js' }).Count -eq 1) 'software outdated: -SoftwareGraceDays sets how long a host may take to update'
Assert-Equal @($weak.NotEvaluated | Where-Object { $_.Type -eq 'software_outdated' }).Count 0 'software outdated: without endoflife.date data the check is off, not "not evaluated"'
# SQL Server instances (collector sqlServer section) against the endoflife.date service pack lines.
Assert-True ((@($eolCat['mssqlserver'] | Where-Object { $_.Name -eq '16.0' }))[0].LatestGdr -eq '16.0.1200.5' -and (@((ConvertFrom-EolCatalog (ConvertTo-EolCatalogJson $eolCat 'test'))['mssqlserver']) | ConvertTo-Json -Compress) -eq (@($eolCat['mssqlserver']) | ConvertTo-Json -Compress)) 'SQL Server: label and latest GDR read, and kept in the copy next to the report'
$sqlRels = @($eolCat['mssqlserver'])
Assert-Equal ((@('13.0.6300.2', '13.0.7050.2', '13.0.5026.0', '12.0.6024.0', '10.50.6000.34', '16.0.1135.2', '16.0.4135.4', '11.0.7001.0') | ForEach-Object { $r = Find-SqlRelease $_ $sqlRels; if ($r) { $r.Name } else { '-' } }) -join ',') '13.0-sp3,13.0-sp3-acp,13.0-sp2,12.0-sp3,10.50-sp3,16.0,16.0,-' 'SQL Server: a build finds its service pack line (SP3, its Azure Connect Pack, SP2, 2008 R2), an unknown version none'
Assert-Equal ((@([PSCustomObject]@{ fileVersion = '13.0.6300.2'; patchLevel = '13.2.5026.0' }, [PSCustomObject]@{ fileVersion = ''; patchLevel = '10.53.6000.34' }, [PSCustomObject]@{ fileVersion = '2015.0131.6300.02'; patchLevel = '13.3.6300.2' }, [PSCustomObject]@{ fileVersion = ''; patchLevel = ''; version = '' }) | ForEach-Object { Get-SqlInstanceVersion $_ }) -join ',') '13.0.6300.2,10.50.6000.34,13.0.6300.2,' 'SQL Server: the engine file version first, else the registry PatchLevel without its service pack number'
$sqlHost = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json'); $sqlHost.meta.collectedAtUtc = '2026-12-01T08:00:00Z'
$sqlHost.software = @([ordered]@{ name = 'Microsoft SQL Server 2016 (64-bit)'; version = ''; publisher = 'Microsoft Corporation' }, [ordered]@{ name = 'Microsoft SQL Server 2014 (64-bit)'; version = ''; publisher = 'Microsoft Corporation' }, [ordered]@{ name = 'Microsoft SQL Server 2022 (64-bit)'; version = ''; publisher = 'Microsoft Corporation' })
$sqlHost.sqlServer = @(
    [PSCustomObject]@{ name = 'A'; id = 'MSSQL13.A'; fileVersion = '13.0.6300.2'; patchLevel = '13.3.6300.2' }, [PSCustomObject]@{ name = 'B'; id = 'MSSQL13.B'; fileVersion = ''; patchLevel = '13.2.5026.0' },
    [PSCustomObject]@{ name = 'C'; id = 'MSSQL12.C'; fileVersion = '12.0.6449.1' }, [PSCustomObject]@{ name = 'D'; id = 'MSSQL16.D'; fileVersion = '16.0.4135.4' },
    [PSCustomObject]@{ name = 'E'; id = 'MSSQL16.E'; fileVersion = '16.0.1000.6' }, [PSCustomObject]@{ name = 'F'; id = 'MSSQL15.F'; fileVersion = '15.0.2190.7' })
$sqlRes = @((Invoke-HostChecks -Snapshot $sqlHost -Config $cfgEol).Findings | Where-Object { $_.Type -like 'software_*' })
Assert-Equal (($sqlRes | Sort-Object Type, Object | ForEach-Object { "$($_.Type)|$($_.Object)|$($_.Severity)|$($_.Found)|$($_.Expected)" }) -join ';') 'software_eol|software: Microsoft SQL Server 2014|Low|Microsoft SQL Server 2014 SP3, end of life 2024-07-09|a supported release or service pack;software_eol|software: Microsoft SQL Server 2016|Medium|Microsoft SQL Server 2016 SP2, end of life 2022-10-11|a supported release or service pack;software_outdated|software: Microsoft SQL Server 2022|Low|16.0.1000.6|16.0.1200.5 or later' 'SQL Server: judged per instance (2016 SP2 out of support, 2014 SP3 under ESU, 2022 behind on both branches, 2019 on its latest GDR), the Programs and Features rows left to it'
Assert-True (@($sqlRes | Where-Object { $_.Object -eq 'software: Microsoft SQL Server 2016' -and $_.Detail -eq 'SQL Server: 2 of 2 instances, the oldest at build 13.0.5026.0 (Microsoft SQL Server 2016 SP2). Support for Microsoft SQL Server 2016 SP2 ended 2022-10-11, 1512 days before collection (endoflife.date).' }).Count -eq 1 -and @($sqlRes | Where-Object { $_.Object -eq 'software: Microsoft SQL Server 2022' -and $_.Detail -match '^SQL Server: 2 of 2 instances, the oldest at build 16\.0\.1000\.6 .*security-only \(GDR\) build is 16\.0\.1200\.5' }).Count -eq 1 -and @($sqlRes | Where-Object { $_.Detail -match 'ESU\) runs until 2027-07-12' }).Count -eq 1) 'SQL Server: the finding names the instances, the service pack line and the branch'
$sqlHost.sqlServer = @([PSCustomObject]@{ name = 'A'; id = 'MSSQL13.A'; fileVersion = '13.0.6300.2' }, [PSCustomObject]@{ name = 'X'; id = 'MSSQL11.X'; fileVersion = '11.0.7001.0' })
Assert-Equal ((@((Invoke-HostChecks -Snapshot $sqlHost -Config $cfgEol).Findings | Where-Object { $_.Type -like 'software_*' }) | Sort-Object Object | ForEach-Object { "$($_.Object)|$($_.Found)" }) -join ';') 'software: Microsoft SQL Server 2014|Microsoft SQL Server 2014, end of life 2024-07-09;software: Microsoft SQL Server 2016|Microsoft SQL Server 2016 SP3, end of life 2026-07-14' 'SQL Server: an instance whose line is unknown leaves the Programs and Features rows to the table'
# Chocolatey package versions (-ChocoFile / -ChocoOnline) for programs endoflife.date lacks: every
# version with its publication date. A feed page as the OData API writes it (typed properties are
# elements with an m:type attribute), with a pre-release, a package fix version (24.9.0.20241201 is
# 24.9.0, first published 2024-11-30) and a release after collection (2026-10-01).
$chocoEntry = { param($v, $d, $pre) "<entry><id>x</id><m:properties><d:Version>$v</d:Version><d:IsPrerelease m:type=`"Edm.Boolean`">$pre</d:IsPrerelease><d:Published m:type=`"Edm.DateTime`">${d}T12:00:00.123</d:Published></m:properties></entry>" }
$chocoFeed = { param($entries) "<?xml version=`"1.0`" encoding=`"utf-8`"?><feed xml:base=`"https://community.chocolatey.org/api/v2/`" xmlns:d=`"http://schemas.microsoft.com/ado/2007/08/dataservices`" xmlns:m=`"http://schemas.microsoft.com/ado/2007/08/dataservices/metadata`" xmlns=`"http://www.w3.org/2005/Atom`"><title type=`"text`">FindPackagesById</title>$($entries -join '')</feed>" }
$chocoPage = & $chocoFeed @((& $chocoEntry '26.4.0' '2026-10-06' 'false'), (& $chocoEntry '24.9.0.20241201' '2024-12-01' 'false'), (& $chocoEntry '24.5.0' '2024-05-15' 'false'), (& $chocoEntry '25.0.0-beta' '2025-01-10' 'true'), (& $chocoEntry '24.9.0' '2024-11-30' 'false'), (& $chocoEntry '24.8.0' '2024-08-20' 'false'), (& $chocoEntry '23.1.0' '2023-06-21' 'false'))
$chocoParsed = ConvertFrom-ChocoFeed $chocoPage
$chocoVers = @(Merge-ChocoVersions $chocoParsed.Versions)
Assert-Equal "$($chocoParsed.Entries)|$((($chocoVers | ForEach-Object { "$($_.Version)@$($_.Published)" }) -join ','))" '7|23.1.0@2023-06-21,24.5.0@2024-05-15,24.8.0@2024-08-20,24.9.0@2024-11-30,26.4.0@2026-10-06' 'Chocolatey feed: versions with their first publication date, pre-releases dropped, a package fix is the program version'
Assert-True ($null -eq (ConvertFrom-ChocoFeed '<!DOCTYPE html><html><body>Error</body></html>') -and (ConvertFrom-ChocoFeed (& $chocoFeed @())).Entries -eq 0) 'Chocolatey feed: an error page is no feed, an empty page ends the paging'
$chocoCat = @{ '7zip' = $chocoVers; 'winscp' = @([PSCustomObject]@{ Version = '6.5.7'; Published = '2026-09-20' }) }
Assert-Equal ((@(ConvertFrom-ChocoCatalog (ConvertTo-ChocoCatalogJson $chocoCat 'test'))[0]['7zip'] | ForEach-Object { $_.Version }) -join ',') '23.1.0,24.5.0,24.8.0,24.9.0,26.4.0' 'Chocolatey: the copy kept next to the report reads back the same'
$chocoHost = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$chocoHost.software = @([ordered]@{ name = '7-Zip 24.01 (x64)'; version = '24.01'; publisher = 'Igor Pavlov' }, [ordered]@{ name = 'WinSCP 6.5.6'; version = '6.5.6'; publisher = 'Martin Prikryl' }, [ordered]@{ name = 'VLC media player'; version = '3.0.21'; publisher = 'VideoLAN' })
$cfgChoco = $config.Clone(); $cfgChoco['Choco'] = $chocoCat
$chocoRes = @((Invoke-HostChecks -Snapshot $chocoHost -Config $cfgChoco).Findings | Where-Object { $_.Type -eq 'software_outdated' })
Assert-Equal (($chocoRes | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Found)|$($_.Expected)" }) -join ';') 'software: 7-Zip|Medium|24.01|24.9.0 or later' 'Chocolatey: 7-Zip behind its releases (26.4.0 came out after collection), WinSCP one release behind inside the grace period, VLC without data not judged'
Assert-True ($chocoRes[0].Detail -match '^Installed as 7-Zip 24\.01 \(x64\) \(version 24\.01\)\. 3 newer releases came out before collection: the first, 24\.5\.0, on 2024-05-15 \(869 days before collection\), the newest 24\.9\.0 on 2024-11-30 \(Chocolatey community repository\)\.$') 'Chocolatey: the finding names the first and the newest release it missed, with their dates'
Assert-Equal @((Invoke-HostChecks -Snapshot $chocoHost -Config $config).Findings | Where-Object { $_.Type -eq 'software_outdated' }).Count 0 'Chocolatey: without the data nothing is judged'
# Known vulnerabilities (-CveFile / -CveOnline): NVD CVE API 2.0 pages, judged on version ranges here,
# and EPSS scores. A page with ranges, an exact version, a platform (AND) node, a rejected CVE, another
# product's CVE, a CVE in KEV and one published after collection (2026-10-01).
$nvdCve = { param($id, $pub, $score, $nodes, $kev, $status)
    $c = [ordered]@{ id = $id; published = "${pub}T10:15:00.000"; vulnStatus = $(if ($status) { $status } else { 'Analyzed' }); metrics = [ordered]@{ cvssMetricV31 = @([ordered]@{ source = 'nvd@nist.gov'; type = 'Primary'; cvssData = [ordered]@{ version = '3.1'; baseScore = $score } }) }; configurations = @([ordered]@{ nodes = @($nodes) }) }
    if ($kev) { $c['cisaExploitAdd'] = $kev }
    [ordered]@{ cve = $c } }
$nvdRange = { param($crit, $ee, $ei) $m = [ordered]@{ vulnerable = $true; criteria = $crit }; if ($ee) { $m['versionEndExcluding'] = $ee }; if ($ei) { $m['versionEndIncluding'] = $ei }; [ordered]@{ operator = 'OR'; negate = $false; cpeMatch = @($m) } }
$sevenAll = 'cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*'
$nvdVulns = @(
    (& $nvdCve 'CVE-2024-11477' '2024-11-22' 7.8 @(& $nvdRange $sevenAll '24.07')),
    (& $nvdCve 'CVE-2025-0411' '2025-01-25' 7.0 @(& $nvdRange $sevenAll '24.09') '2025-02-06'),
    (& $nvdCve 'CVE-2026-9999' '2026-10-05' 9.8 @(& $nvdRange $sevenAll '26.04')),
    (& $nvdCve 'CVE-2020-1111' '2020-01-01' 9.8 @(& $nvdRange $sevenAll '30.00') $null 'Rejected'),
    (& $nvdCve 'CVE-2019-2222' '2019-03-01' 5.5 @(& $nvdRange 'cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*')),
    (& $nvdCve 'CVE-2018-3333' '2018-05-01' 8.8 @([ordered]@{ operator = 'AND'; negate = $false; children = @((& $nvdRange $sevenAll $null '9.20'), [ordered]@{ operator = 'OR'; negate = $false; cpeMatch = @([ordered]@{ vulnerable = $false; criteria = 'cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*' }) }) })),
    (& $nvdCve 'CVE-2021-4444' '2021-01-01' 9.0 @(& $nvdRange 'cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*' '2.0')))
$nvdPage = [ordered]@{ resultsPerPage = $nvdVulns.Count; startIndex = 0; totalResults = $nvdVulns.Count; format = 'NVD_CVE'; version = '2.0'; vulnerabilities = $nvdVulns } | ConvertTo-Json -Depth 12
$nvdParsed = ConvertFrom-NvdPage $nvdPage @('7-zip:7-zip')
Assert-Equal "$($nvdParsed.Total)|$((@($nvdParsed.Cves | ForEach-Object { $_.id })) -join ',')" '7|CVE-2024-11477,CVE-2025-0411,CVE-2026-9999,CVE-2019-2222,CVE-2018-3333' 'NVD: CVEs of the product kept (rejected ones and other products dropped), ranges found in nested platform nodes'
Assert-Equal ((@($nvdParsed.Cves | ForEach-Object { "$($_.id)=$(Test-CveAffects $_.ranges '23.01')" })) -join ',') 'CVE-2024-11477=True,CVE-2025-0411=True,CVE-2026-9999=True,CVE-2019-2222=True,CVE-2018-3333=False' 'NVD: version ranges and exact versions judged against 23.01'
Assert-True (-not (Test-CveAffects @([ordered]@{ version = ''; si = '2.0'; se = ''; ei = ''; ee = '2.5' }) '2.5') -and (Test-CveAffects @([ordered]@{ version = ''; si = '2.0'; se = ''; ei = ''; ee = '2.5' }) '2.0') -and -not (Test-CveAffects @([ordered]@{ version = ''; si = ''; se = '2.0'; ei = ''; ee = '' }) '2.0')) 'NVD: start and end bounds, including and excluding'
$epssText = "#model_version:v2026.06.15,score_date:2026-10-14T12:00:24Z`ncve,epss,percentile`nCVE-1999-0001,0.04753,0.91738`nCVE-2025-0411,0.67071,0.99293`nCVE-2024-11477,0.02130,0.85000`n"
$wantedCves = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($c in $nvdParsed.Cves) { [void]$wantedCves.Add($c.id) }
$epssParsed = ConvertFrom-EpssCsv $epssText $wantedCves
Assert-Equal "$($epssParsed.Date)|$($epssParsed.Scores.Count)|$($epssParsed.Scores['CVE-2025-0411'])" '2026-10-14|2|0.67071' 'EPSS: the score date and the scores of the CVEs asked for'
$cveCat = @{ Products = @{ '7-Zip' = $nvdParsed.Cves }; Epss = $epssParsed.Scores; EpssDate = $epssParsed.Date }
$cveBack = ConvertFrom-CveCatalog (ConvertTo-CveCatalogJson $cveCat 'test')
Assert-True (@($cveBack.Products['7-Zip']).Count -eq 5 -and $cveBack.Epss['CVE-2024-11477'] -eq 0.0213 -and $cveBack.EpssDate -eq '2026-10-14' -and (Test-CveAffects @($cveBack.Products['7-Zip'])[0].ranges '23.01')) 'NVD: the copy kept next to the report reads back the same'
$cveHost = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_hardened.json')
$cveHost.software = @([ordered]@{ name = '7-Zip 23.01 (x64)'; version = '23.01'; publisher = 'Igor Pavlov' }, [ordered]@{ name = '7-Zip 26.04 (x64)'; version = '26.04'; publisher = 'Igor Pavlov' })
$cfgCve = $config.Clone(); $cfgCve['Cve'] = $cveBack
$cveRes = @((Invoke-HostChecks -Snapshot $cveHost -Config $cfgCve).Findings | Where-Object { $_.Type -eq 'software_cve' })
Assert-Equal (($cveRes | ForEach-Object { "$($_.Object)|$($_.Severity)|$($_.Found)|$($_.Expected)" }) -join ';') 'software: 7-Zip|High|23.01: 3 CVE|24.09 or later' 'software CVE: one finding per program, High with a CVE in KEV, the release that fixes them all'
Assert-True ($cveRes[0].Detail -eq 'Installed as 7-Zip 23.01 (x64) (version 23.01). 3 known vulnerabilities published before collection affect 7-Zip 23.01 (NVD): highest CVSS 7.8 (CVE-2024-11477); 1 in the CISA KEV catalog of exploited vulnerabilities (CVE-2025-0411); highest EPSS 0.671 (CVE-2025-0411, scores of 2026-10-14). Worst: CVE-2024-11477, CVE-2025-0411, CVE-2019-2222.') 'software CVE: count, CVSS, KEV, EPSS and the worst CVEs (the one published after collection is left out)'
$cveNoKev = $cveBack.Clone(); $cveNoKev.Products = @{ '7-Zip' = @($cveBack.Products['7-Zip'] | Where-Object { $_.id -ne 'CVE-2025-0411' }) }; $cveNoKev.Epss = @{}
$cfgCve['Cve'] = $cveNoKev
Assert-Equal @((Invoke-HostChecks -Snapshot $cveHost -Config $cfgCve).Findings | Where-Object { $_.Type -eq 'software_cve' } | ForEach-Object { $_.Severity }) 'Medium' 'software CVE: CVSS 7.8 without KEV or EPSS is Medium'
Assert-Equal @($weak.NotEvaluated | Where-Object { $_.Type -eq 'software_cve' }).Count 0 'software CVE: without NVD data the check is off, not "not evaluated"'
# Public-exploit references (-ExploitFile / -ExploitsOnline): a prioritization signal on software_cve, not a
# check of its own. Only module names and Exploit-DB ids are kept; a ready Metasploit exploit module raises
# the CVE finding to High, an auxiliary-only module is named but does not.
$msfJson = [ordered]@{
    'exploit/windows/test/one'   = [ordered]@{ fullname = 'exploit/windows/test/one'; type = 'exploit'; references = @('CVE-2024-11477', 'URL-https://example', 'OSVDB-1') }
    'auxiliary/scanner/test/two' = [ordered]@{ fullname = 'auxiliary/scanner/test/two'; type = 'auxiliary'; references = @('CVE-2030-0001') }
} | ConvertTo-Json -Depth 6
$msfParsed = ConvertFrom-MsfMetadata $msfJson
Assert-Equal ((@($msfParsed | ForEach-Object { "$($_.Cve)|$($_.Module)|$($_.Type)" }) | Sort-Object) -join ';') 'CVE-2024-11477|exploit/windows/test/one|exploit;CVE-2030-0001|auxiliary/scanner/test/two|auxiliary' 'exploits: Metasploit metadata to CVE references (URL and OSVDB references dropped)'
$edbCsv = "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url`n50001,exploits/windows/x.rb,""x"",2024-01-01,A,remote,windows,,2024-01-01,2024-01-01,1,CVE-2024-11477;OSVDB-1,,,,,`n50002,exploits/windows/y.txt,""y"",2024-01-01,B,local,windows,,2024-01-01,2024-01-01,0,CVE-1999-0001,,,,,`n"
$edbParsed = ConvertFrom-ExploitDbCsv $edbCsv
Assert-Equal ((@($edbParsed | ForEach-Object { "$($_.Cve)|$($_.Id)|$($_.Verified)" }) | Sort-Object) -join ';') 'CVE-1999-0001|50002|False;CVE-2024-11477|50001|True' 'exploits: Exploit-DB CSV to CVE references (the codes column)'
$exBack = ConvertFrom-ExploitCatalog (ConvertTo-ExploitCatalogJson (ConvertTo-ExploitIndex $msfParsed $edbParsed) 'test')
Assert-True (@($exBack['CVE-2024-11477'].msf).Count -eq 1 -and "$($exBack['CVE-2024-11477'].msf[0].module)" -eq 'exploit/windows/test/one' -and (@($exBack['CVE-2024-11477'].edb) -contains '50001') -and @($exBack['CVE-2030-0001'].edb).Count -eq 0) 'exploits: the CVE index reads back from the kept copy (a CVE with only a module keeps an empty Exploit-DB list)'
$cfgEx = $config.Clone(); $cfgEx['Cve'] = $cveNoKev; $cfgEx['Exploits'] = $exBack
$exRes = @((Invoke-HostChecks -Snapshot $cveHost -Config $cfgEx).Findings | Where-Object { $_.Type -eq 'software_cve' })
Assert-True ($exRes.Count -eq 1 -and $exRes[0].Severity -eq 'High' -and $exRes[0].Detail -match 'public exploit published \(Metasploit module exploit/windows/test/one; Exploit-DB EDB-50001\)') 'exploits: software_cve names the references and a ready Metasploit exploit module raises Medium to High'
$cfgEx['Exploits'] = ConvertFrom-ExploitCatalog (ConvertTo-ExploitCatalogJson (ConvertTo-ExploitIndex @([pscustomobject]@{ Cve = 'CVE-2024-11477'; Module = 'auxiliary/scanner/test/two'; Type = 'auxiliary' }) @()) 'test')
$exRes2 = @((Invoke-HostChecks -Snapshot $cveHost -Config $cfgEx).Findings | Where-Object { $_.Type -eq 'software_cve' })
Assert-Equal ("$($exRes2[0].Severity)|" + [bool]($exRes2[0].Detail -match 'public exploit published \(Metasploit module auxiliary/scanner/test/two\)')) 'Medium|True' 'exploits: an auxiliary-only module is named but does not raise the severity'
Assert-Equal @($weak.NotEvaluated | Where-Object { $_.Type -eq 'software_cve' }).Count 0 'exploits: without the catalog software_cve is unchanged (exploits only enrich it)'
# Pending updates (collected with -CheckUpdates)
Assert-True (Has $weak 'updates_pending' 'update: KB5099999' 'High') 'updates: a Critical missing update is High'
Assert-True (Has $weak 'updates_pending' 'update: KB5088888' 'Medium') 'updates: an Important missing update is Medium'
Assert-True (Has $weak 'updates_pending' 'update: KB5077777' 'Low') 'updates: an update without a Microsoft rating is Low'
Assert-Equal @($weak.Findings | Where-Object { $_.Type -eq 'updates_pending' }).Count 3 'updates: definition updates are not listed'
Assert-True (@($weak.Findings | Where-Object { $_.Type -eq 'updates_pending' -and $_.Object -eq 'update: KB5099999' -and $_.Detail -match 'Reported by WSUS' -and $_.Detail -match 'needs a restart' }).Count -eq 1) 'updates: the finding says who reported it and whether it needs a restart'
Assert-Equal @($lap.Findings | Where-Object { $_.Type -eq 'updates_pending' }).Count 0 'updates: a search that found nothing gives no finding'
$searchFailed = Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_laptop.json')
$searchFailed.updatesPending = $null; $searchFailed.meta.sectionsCollected = @($searchFailed.meta.sectionsCollected | Where-Object { $_ -ne 'updatesPending' })
$searchFailed.meta.collectionErrors = @([PSCustomObject]@{ section = 'updatesPending'; message = 'The search failed: 0x8024402C' })
Assert-True (@((Invoke-HostChecks -Snapshot $searchFailed -Config $config).NotEvaluated | Where-Object { $_.Type -eq 'updates_pending' -and $_.Reason -match '0x8024402C' }).Count -eq 1) 'updates: a search that was asked for and failed is "not evaluated" with the reason'
# The download: one GET to the catalog address, through a local listener
$kevListener = $null
foreach ($try in 1..8) { $kevPort = Get-Random -Minimum 20000 -Maximum 60000; $kevListener = New-Object System.Net.HttpListener; $kevListener.Prefixes.Add("http://127.0.0.1:$kevPort/"); try { $kevListener.Start(); break } catch { $kevListener.Close() } }
$kevPs = [powershell]::Create(); $kevCap = [hashtable]::Synchronized(@{ Url = ''; Method = '' })
$kevPs.Runspace.SessionStateProxy.SetVariable('l', $kevListener); $kevPs.Runspace.SessionStateProxy.SetVariable('cap', $kevCap); $kevPs.Runspace.SessionStateProxy.SetVariable('body', [System.IO.File]::ReadAllText($kevSample))
[void]$kevPs.AddScript({ $ctx = $l.GetContext(); $cap.Url = $ctx.Request.Url.AbsolutePath; $cap.Method = $ctx.Request.HttpMethod; $buf = [System.Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.ContentType = 'application/json'; $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close() })
$kevAsync = $kevPs.BeginInvoke()
$env:HOSTBADGER_KEV_URL = "http://127.0.0.1:$kevPort/feeds/kev.json"
$kevDl = Join-Path $work 'kevdl'; New-Item -ItemType Directory -Path $kevDl -Force | Out-Null
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $kevDl 'r.html') -KevOnline *>&1 | Out-Null; [void]$kevAsync.AsyncWaitHandle.WaitOne(5000) }
finally { Remove-Item Env:\HOSTBADGER_KEV_URL -ErrorAction SilentlyContinue; try { $kevListener.Stop() } catch { }; $kevPs.Dispose() }
Assert-True ($kevCap.Method -eq 'GET' -and $kevCap.Url -eq '/feeds/kev.json') 'KEV online: a single GET of the catalog'
Assert-True ((Test-Path (Join-Path $kevDl 'r_kev.json')) -and @(Import-Csv (Join-Path $kevDl 'r.csv') | Where-Object { $_.Type -eq 'kev_software_match' }).Count -eq 2) 'KEV online: the catalog is kept next to the report and the findings use it'
$kevHtml = [System.IO.File]::ReadAllText((Join-Path $kevDl 'r.html'))
Assert-True ($kevHtml -match 'Installed software by publisher' -and $kevHtml -match 'Software and the CISA KEV catalog' -and $kevHtml -match 'Missing Windows updates by severity' -and $kevHtml -match '<h2>Installed software</h2>' -and $kevHtml -match 'Contoso CAD Viewer') 'report: software list and the software and update charts'
$kevFileRun = Join-Path $work 'kevfile'; New-Item -ItemType Directory -Path $kevFileRun -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $kevFileRun 'r.html') -KevFile $kevSample *>&1 | Out-Null
Assert-Equal @(Import-Csv (Join-Path $kevFileRun 'r.csv') | Where-Object { $_.Type -eq 'kev_software_match' }).Count 2 'KEV file: -KevFile gives the same findings and needs no network'
# endoflife.date download: one GET, the reduced copy kept next to the report, -EolFile reads it back.
foreach ($try in 1..8) { $eolPort = Get-Random -Minimum 20000 -Maximum 60000; $eolListener = New-Object System.Net.HttpListener; $eolListener.Prefixes.Add("http://127.0.0.1:$eolPort/"); try { $eolListener.Start(); break } catch { $eolListener.Close() } }
$eolPs = [powershell]::Create(); $eolCap = [hashtable]::Synchronized(@{ Url = ''; Method = '' })
$eolPs.Runspace.SessionStateProxy.SetVariable('l', $eolListener); $eolPs.Runspace.SessionStateProxy.SetVariable('cap', $eolCap); $eolPs.Runspace.SessionStateProxy.SetVariable('body', [System.IO.File]::ReadAllText($eolSample))
[void]$eolPs.AddScript({ $ctx = $l.GetContext(); $cap.Url = $ctx.Request.Url.AbsolutePath; $cap.Method = $ctx.Request.HttpMethod; $buf = [System.Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.ContentType = 'application/json'; $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close() })
$eolAsync = $eolPs.BeginInvoke()
$env:HOSTBADGER_EOL_URL = "http://127.0.0.1:$eolPort/api/v1/products/full"
$eolDl = Join-Path $work 'eoldl'; New-Item -ItemType Directory -Path $eolDl -Force | Out-Null
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $eolDl 'r.html') -EolOnline *>&1 | Out-Null; [void]$eolAsync.AsyncWaitHandle.WaitOne(5000) }
finally { Remove-Item Env:\HOSTBADGER_EOL_URL -ErrorAction SilentlyContinue; try { $eolListener.Stop() } catch { }; $eolPs.Dispose() }
Assert-True ($eolCap.Method -eq 'GET' -and $eolCap.Url -eq '/api/v1/products/full') 'endoflife.date online: a single GET of the data'
$eolRows = @(Import-Csv (Join-Path $eolDl 'r.csv') | Where-Object { $_.Type -like 'software_*' })
Assert-True ((Test-Path (Join-Path $eolDl 'r_eol.json')) -and (([System.IO.File]::ReadAllText((Join-Path $eolDl 'r_eol.json'))) -match 'endoflife\.date .*MIT License') -and @($eolRows | Where-Object { $_.Type -eq 'software_outdated' -and $_.Object -eq 'software: Mozilla Firefox' }).Count -eq 1 -and @($eolRows | Where-Object { $_.Type -eq 'software_eol' -and $_.Object -eq 'software: Node.js 16' -and $_.Detail -match 'endoflife\.date' }).Count -eq 1) 'endoflife.date online: the copy is kept next to the report (with its source) and the findings use it'
$eolFileOut = Join-Path $work 'eolfile'; New-Item -ItemType Directory -Path $eolFileOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $eolFileOut 'r.html') -EolFile (Join-Path $eolDl 'r_eol.json') *>&1 | Out-Null
Assert-Equal ((@(Import-Csv (Join-Path $eolFileOut 'r.csv') | Where-Object { $_.Type -like 'software_*' }) | ForEach-Object { "$($_.Type)|$($_.Host)|$($_.Object)|$($_.Severity)" }) -join ';') (($eolRows | ForEach-Object { "$($_.Type)|$($_.Host)|$($_.Object)|$($_.Severity)" }) -join ';') 'endoflife.date file: -EolFile on the kept copy gives the same findings, no network'
# Chocolatey download: every package of the map is asked for, whatever the hosts have, page by page
# until an empty page; a busy answer (503) is tried again.
foreach ($try in 1..8) { $chPort = Get-Random -Minimum 20000 -Maximum 60000; $chListener = New-Object System.Net.HttpListener; $chListener.Prefixes.Add("http://127.0.0.1:$chPort/"); try { $chListener.Start(); break } catch { $chListener.Close() } }
$chPs = [powershell]::Create(); $chCap = [hashtable]::Synchronized(@{ Ids = (New-Object System.Collections.ArrayList); Methods = (New-Object System.Collections.ArrayList); Busy = 0 })
$chPs.Runspace.SessionStateProxy.SetVariable('l', $chListener); $chPs.Runspace.SessionStateProxy.SetVariable('cap', $chCap)
$chPs.Runspace.SessionStateProxy.SetVariable('page', $chocoPage); $chPs.Runspace.SessionStateProxy.SetVariable('empty', (& $chocoFeed @()))
[void]$chPs.AddScript({
        while ($l.IsListening) {
            try { $ctx = $l.GetContext() } catch { break }
            $q = [System.Uri]::UnescapeDataString($ctx.Request.Url.Query)
            $id = if ($q -match "id='([^']+)'") { $Matches[1] } else { '' }
            [void]$cap.Methods.Add($ctx.Request.HttpMethod)
            if ($q -notmatch 'skip=') { [void]$cap.Ids.Add($id) }
            if ($id -eq 'vlc' -and $cap.Busy -eq 0) { $cap.Busy = 1; $ctx.Response.StatusCode = 503; $ctx.Response.Close(); continue }
            $body = if ($id -eq '7zip' -and $q -notmatch 'skip=') { $page } else { $empty }
            $buf = [System.Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.ContentType = 'application/atom+xml'; $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close()
        }
    })
$chAsync = $chPs.BeginInvoke()
$env:HOSTBADGER_CHOCO_URL = "http://127.0.0.1:$chPort/api/v2/"
$chDl = Join-Path $work 'chocodl'; New-Item -ItemType Directory -Path $chDl -Force | Out-Null
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $chDl 'r.html') -ChocoOnline *>&1 | Out-Null }
finally { Remove-Item Env:\HOSTBADGER_CHOCO_URL -ErrorAction SilentlyContinue; try { $chListener.Stop() } catch { }; $chPs.Dispose() }
Assert-True ((($chCap.Ids | Sort-Object -Unique) -join ',') -eq (($script:ChocoProductMap | ForEach-Object { $_.Id } | Sort-Object -Unique) -join ',') -and @($chCap.Methods | Where-Object { $_ -ne 'GET' }).Count -eq 0 -and $chCap.Busy -eq 1) 'Chocolatey online: only GETs, every package of the list (not just what the hosts have), a busy answer tried again'
$chRows = @(Import-Csv (Join-Path $chDl 'r.csv') | Where-Object { $_.Type -eq 'software_outdated' })
Assert-True ((Test-Path (Join-Path $chDl 'r_choco.json')) -and $chRows.Count -eq 1 -and $chRows[0].Object -eq 'software: 7-Zip' -and $chRows[0].Host -eq 'WKS-ACCT-017' -and $chRows[0].Detail -match '3 newer releases') 'Chocolatey online: the copy is kept next to the report and 7-Zip 23.01 is behind'
$chFileOut = Join-Path $work 'chocofile'; New-Item -ItemType Directory -Path $chFileOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $chFileOut 'r.html') -ChocoFile (Join-Path $chDl 'r_choco.json') *>&1 | Out-Null
Assert-Equal @(Import-Csv (Join-Path $chFileOut 'r.csv') | Where-Object { $_.Type -eq 'software_outdated' -and $_.Object -eq 'software: 7-Zip' }).Count 1 'Chocolatey file: -ChocoFile on the kept copy gives the same finding, no network'
# NVD and EPSS download: every CPE of the map, by product (never a version), page by page, the API key
# as a header and never in the kept copy, then the EPSS file (gzip).
foreach ($try in 1..8) { $nvPort = Get-Random -Minimum 20000 -Maximum 60000; $nvListener = New-Object System.Net.HttpListener; $nvListener.Prefixes.Add("http://127.0.0.1:$nvPort/"); try { $nvListener.Start(); break } catch { $nvListener.Close() } }
$epssMs = New-Object System.IO.MemoryStream; $gzw = New-Object System.IO.Compression.GZipStream($epssMs, [System.IO.Compression.CompressionMode]::Compress, $true); $eb = [System.Text.Encoding]::UTF8.GetBytes($epssText); $gzw.Write($eb, 0, $eb.Length); $gzw.Dispose()
$vlcVuln = & $nvdCve 'CVE-2025-5555' '2025-02-01' 6.5 @(& $nvdRange 'cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*' '3.0.22')
$nvPs = [powershell]::Create(); $nvCap = [hashtable]::Synchronized(@{ Cpes = (New-Object System.Collections.ArrayList); Queries = (New-Object System.Collections.ArrayList); Keys = (New-Object System.Collections.ArrayList); Epss = 0 })
foreach ($kv in @(@('l', $nvListener), @('cap', $nvCap), @('page', $nvdPage), @('vlcA', ([ordered]@{ resultsPerPage = 1; startIndex = 0; totalResults = 2; vulnerabilities = @($vlcVuln) } | ConvertTo-Json -Depth 12)), @('vlcB', ([ordered]@{ resultsPerPage = 1; startIndex = 1; totalResults = 2; vulnerabilities = @($vlcVuln) } | ConvertTo-Json -Depth 12)), @('empty', '{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}'), @('gz', $epssMs.ToArray()))) { $nvPs.Runspace.SessionStateProxy.SetVariable($kv[0], $kv[1]) }
[void]$nvPs.AddScript({
        while ($l.IsListening) {
            try { $ctx = $l.GetContext() } catch { break }
            $q = [System.Uri]::UnescapeDataString($ctx.Request.Url.Query)
            [void]$cap.Queries.Add($q); [void]$cap.Keys.Add("$($ctx.Request.Headers['apiKey'])")
            if ($ctx.Request.Url.AbsolutePath -like '*epss*') { $cap.Epss++; $buf = $gz; $ctx.Response.ContentType = 'application/gzip' }
            else {
                $cpe = if ($q -match 'cpe:2\.3:a:([^&]+)') { $Matches[1] } else { '' }
                [void]$cap.Cpes.Add($cpe)
                $body = if ($cpe -eq '7-zip:7-zip') { $page } elseif ($cpe -eq 'videolan:vlc_media_player') { if ($q -match 'startIndex=1') { $vlcB } else { $vlcA } } else { $empty }
                $buf = [System.Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.ContentType = 'application/json'
            }
            $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close()
        }
    })
$nvAsync = $nvPs.BeginInvoke()
$savedNvdKey = $env:NVD_API_KEY
$env:HOSTBADGER_NVD_URL = "http://127.0.0.1:$nvPort/rest/json/cves/2.0"; $env:HOSTBADGER_EPSS_URL = "http://127.0.0.1:$nvPort/epss_scores-current.csv.gz"; $env:HOSTBADGER_NVD_PAUSE_MS = '0'; $env:NVD_API_KEY = 'regression-fake-nvd-key'
$cvDl = Join-Path $work 'cvedl'; New-Item -ItemType Directory -Path $cvDl -Force | Out-Null
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $cvDl 'r.html') -CveOnline *>&1 | Out-Null }
finally {
    Remove-Item Env:\HOSTBADGER_NVD_URL, Env:\HOSTBADGER_EPSS_URL, Env:\HOSTBADGER_NVD_PAUSE_MS -ErrorAction SilentlyContinue
    if ($savedNvdKey) { $env:NVD_API_KEY = $savedNvdKey } else { Remove-Item Env:\NVD_API_KEY -ErrorAction SilentlyContinue }
    try { $nvListener.Stop() } catch { }; $nvPs.Dispose()
}
$allCpes = @($script:CveCpeMap.Values | ForEach-Object { $_ } | ForEach-Object { $_ -replace '\\', '' } | Sort-Object -Unique)
Assert-True ((((@($nvCap.Cpes | ForEach-Object { $_ -replace '\\', '' }) | Sort-Object -Unique)) -join ',') -eq ($allCpes -join ',') -and @($nvCap.Queries | Where-Object { $_ -match 'cpe:2\.3:a:[^:&]+:[^:&]+:\d' }).Count -eq 0 -and @($nvCap.Cpes | Where-Object { $_ -eq 'videolan:vlc_media_player' }).Count -eq 2 -and $nvCap.Epss -eq 1) 'NVD online: every CPE of the list, by product and never by version, a second page when there is one, one EPSS file'
Assert-True (@($nvCap.Keys | Where-Object { $_ -eq 'regression-fake-nvd-key' }).Count -ge $allCpes.Count -and ([System.IO.File]::ReadAllText((Join-Path $cvDl 'r_cve.json'))) -notmatch 'regression-fake-nvd-key') 'NVD online: the API key goes as a header, never into the kept copy'
$cvRows = @(Import-Csv (Join-Path $cvDl 'r.csv') | Where-Object { $_.Type -eq 'software_cve' })
Assert-True ($cvRows.Count -eq 1 -and $cvRows[0].Host -eq 'WKS-ACCT-017' -and $cvRows[0].Object -eq 'software: 7-Zip' -and $cvRows[0].Severity -eq 'High' -and $cvRows[0].Detail -match 'highest EPSS 0\.671') 'NVD online: 7-Zip 23.01 on the weak host, with KEV and EPSS'
$cvFileOut = Join-Path $work 'cvefile'; New-Item -ItemType Directory -Path $cvFileOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $cvFileOut 'r.html') -CveFile (Join-Path $cvDl 'r_cve.json') *>&1 | Out-Null
Assert-Equal (@(Import-Csv (Join-Path $cvFileOut 'r.csv') | Where-Object { $_.Type -eq 'software_cve' }) | ForEach-Object { "$($_.Host)|$($_.Object)|$($_.Severity)|$($_.Detail)" }) (@($cvRows) | ForEach-Object { "$($_.Host)|$($_.Object)|$($_.Severity)|$($_.Detail)" }) 'NVD file: -CveFile on the kept copy gives the same finding, no network'
# Public-exploit download: one GET to each source (Metasploit metadata, the Exploit-DB index), the CVE
# references kept next to the report, and software_cve enriched with them (reusing the kept CVE copy above).
foreach ($try in 1..8) { $exPort = Get-Random -Minimum 20000 -Maximum 60000; $exListener = New-Object System.Net.HttpListener; $exListener.Prefixes.Add("http://127.0.0.1:$exPort/"); try { $exListener.Start(); break } catch { $exListener.Close() } }
$exMsfBody = [ordered]@{ 'exploit/windows/fileformat/sevenzip' = [ordered]@{ fullname = 'exploit/windows/fileformat/sevenzip'; type = 'exploit'; references = @('CVE-2024-11477') } } | ConvertTo-Json -Depth 6
$exEdbBody = "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url`n60001,exploits/windows/z.rb,""z"",2024-02-01,A,remote,windows,,2024-02-01,2024-02-01,1,CVE-2024-11477,,,,,`n"
$exPs = [powershell]::Create(); $exCap = [hashtable]::Synchronized(@{ Paths = (New-Object System.Collections.ArrayList) })
foreach ($kv in @(@('l', $exListener), @('cap', $exCap), @('msf', $exMsfBody), @('edb', $exEdbBody))) { $exPs.Runspace.SessionStateProxy.SetVariable($kv[0], $kv[1]) }
[void]$exPs.AddScript({
        while ($l.IsListening) {
            try { $ctx = $l.GetContext() } catch { break }
            [void]$cap.Paths.Add($ctx.Request.Url.AbsolutePath)
            $body = if ($ctx.Request.Url.AbsolutePath -like '*modules_metadata*') { $msf } else { $edb }
            $buf = [System.Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close()
        }
    })
$exAsync = $exPs.BeginInvoke()
$env:HOSTBADGER_MSF_URL = "http://127.0.0.1:$exPort/rapid7/metasploit-framework/master/db/modules_metadata_base.json"; $env:HOSTBADGER_EXPLOITDB_URL = "http://127.0.0.1:$exPort/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
$exDl = Join-Path $work 'exploitdl'; New-Item -ItemType Directory -Path $exDl -Force | Out-Null
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $exDl 'r.html') -CveFile (Join-Path $cvDl 'r_cve.json') -ExploitsOnline *>&1 | Out-Null }
finally { Remove-Item Env:\HOSTBADGER_MSF_URL, Env:\HOSTBADGER_EXPLOITDB_URL -ErrorAction SilentlyContinue; try { $exListener.Stop() } catch { }; $exPs.Dispose() }
$exDlRows = @(Import-Csv (Join-Path $exDl 'r.csv') | Where-Object { $_.Type -eq 'software_cve' })
Assert-True ((Test-Path (Join-Path $exDl 'r_exploits.json')) -and @($exCap.Paths | Where-Object { $_ -like '*modules_metadata*' }).Count -eq 1 -and @($exCap.Paths | Where-Object { $_ -like '*files_exploits*' }).Count -eq 1) 'exploits online: one GET of the Metasploit metadata and one of the Exploit-DB index, kept next to the report'
Assert-True ($exDlRows.Count -eq 1 -and $exDlRows[0].Object -eq 'software: 7-Zip' -and $exDlRows[0].Detail -match 'public exploit published \(Metasploit module exploit/windows/fileformat/sevenzip; Exploit-DB EDB-60001\)') 'exploits online: the CVE finding names the Metasploit module and the Exploit-DB entry'
$exFileOut = Join-Path $work 'exploitfile'; New-Item -ItemType Directory -Path $exFileOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $exFileOut 'r.html') -CveFile (Join-Path $cvDl 'r_cve.json') -ExploitFile (Join-Path $exDl 'r_exploits.json') *>&1 | Out-Null
Assert-True (@(Import-Csv (Join-Path $exFileOut 'r.csv') | Where-Object { $_.Type -eq 'software_cve' })[0].Detail -match 'public exploit published \(Metasploit module exploit/windows/fileformat/sevenzip; Exploit-DB EDB-60001\)') 'exploits file: -ExploitFile on the kept copy gives the same enrichment, no network'

# Vulnerable drivers (LOLDrivers, by SHA-256): a malicious driver is Critical, a loaded vulnerable one
# High; the blocklist off is Medium; the hardened host has none. The shipped catalog is used unless
# -DriversOnline downloads a fresh one, which replaces it.
$drv = @($weak.Findings | Where-Object { $_.Type -eq 'vulnerable_driver_present' } | Sort-Object Object)
Assert-Equal (($drv | ForEach-Object { "$($_.Object)|$($_.Severity)" }) -join ';') 'driver: kbdhelper|Critical;driver: RTCore64|High' 'drivers: a known malicious driver is Critical, a loaded vulnerable one High'
Assert-True ($drv[1].Detail -match 'is a known vulnerable driver \(RTCore64\.sys, LOLDrivers [0-9a-f-]+\); state Running, start Auto\.$') 'drivers: the detail names the catalog entry and the driver state'
Assert-Equal (@($weak.Findings | Where-Object { $_.Type -eq 'driver_blocklist_off' }) | ForEach-Object { "$($_.Severity)|$($_.Found)|$($_.Expected)" }) 'Medium|0|1' 'drivers: the Microsoft blocklist turned off'
Assert-Equal @($hard.Findings | Where-Object { $_.Type -like '*driver*' }).Count 0 'drivers: a host with stock drivers has no finding'
Assert-True (@($part.NotEvaluated | Where-Object { $_.Type -eq 'vulnerable_driver_present' }).Count -eq 1) 'drivers: a snapshot without the drivers section lists the check as not evaluated'
# A mini catalog in the LOLDrivers format, with keys that differ only by case (the real one has them):
# RTCore64's hash, here as a malicious driver, so the result shows which catalog was used.
$rtHash = (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json')).drivers.list | Where-Object { $_.name -eq 'RTCore64' } | ForEach-Object { $_.sha256 }
$lolSample = Join-Path $work 'lol_sample.json'
[System.IO.File]::WriteAllText($lolSample, "[{`"Id`":`"test-0001`",`"Category`":`"malicious`",`"Verified`":`"TRUE`",`"CVE`":[`"CVE-2019-16098`"],`"Commands`":{`"Description`":`"x`"},`"Resources`":[],`"KnownVulnerableSamples`":[{`"Filename`":`"RTCore64.sys`",`"OriginalFilename`":`"RTCore64.sys`",`"SHA256`":`"$rtHash`",`"LoadsDespiteHVCI`":`"FALSE`",`"Imports`":{`"init`":1,`"INIT`":2}}]}]")
foreach ($try in 1..8) { $lolPort = Get-Random -Minimum 20000 -Maximum 60000; $lolListener = New-Object System.Net.HttpListener; $lolListener.Prefixes.Add("http://127.0.0.1:$lolPort/"); try { $lolListener.Start(); break } catch { $lolListener.Close() } }
$lolPs = [powershell]::Create(); $lolCap = [hashtable]::Synchronized(@{ Url = ''; Method = '' })
$lolPs.Runspace.SessionStateProxy.SetVariable('l', $lolListener); $lolPs.Runspace.SessionStateProxy.SetVariable('cap', $lolCap); $lolPs.Runspace.SessionStateProxy.SetVariable('body', [System.IO.File]::ReadAllText($lolSample))
[void]$lolPs.AddScript({ $ctx = $l.GetContext(); $cap.Url = $ctx.Request.Url.AbsolutePath; $cap.Method = $ctx.Request.HttpMethod; $buf = [System.Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.ContentType = 'application/json'; $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close() })
$lolAsync = $lolPs.BeginInvoke()
$env:HOSTBADGER_DRIVERS_URL = "http://127.0.0.1:$lolPort/api/drivers.json"
$lolDl = Join-Path $work 'loldl'; New-Item -ItemType Directory -Path $lolDl -Force | Out-Null
try { & (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $lolDl 'r.html') -DriversOnline *>&1 | Out-Null; [void]$lolAsync.AsyncWaitHandle.WaitOne(5000) }
finally { Remove-Item Env:\HOSTBADGER_DRIVERS_URL -ErrorAction SilentlyContinue; try { $lolListener.Stop() } catch { }; $lolPs.Dispose() }
Assert-True ($lolCap.Method -eq 'GET' -and $lolCap.Url -eq '/api/drivers.json') 'drivers online: a single GET of the catalog'
$lolRows = @(Import-Csv (Join-Path $lolDl 'r.csv') | Where-Object { $_.Type -eq 'vulnerable_driver_present' })
Assert-True ((Test-Path (Join-Path $lolDl 'r_drivers.json')) -and $lolRows.Count -eq 1 -and $lolRows[0].Object -eq 'driver: RTCore64' -and $lolRows[0].Severity -eq 'Critical' -and $lolRows[0].Detail -match 'CVE-2019-16098') 'drivers online: the downloaded catalog replaces the shipped one and is kept next to the report'

# Encrypted snapshots (.hbx): the collector's own Protect-SnapshotBytes (taken from its source; the
# collector is not run) seals a snapshot zip with a password or to a certificate, and HostBadger.ps1
# opens it with -SnapshotPassword or -SnapshotPfx. A wrong password skips the host with a warning.
# The AI offer after a report does not analyze again: the analysis ran with -AiLater and stays in this
# session's memory, and -AiContinue runs only the AI step on it. The launcher's own Invoke-AiOffer /
# Add-AiOffer are taken from its source, with the questions stubbed.
$lnAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Start-HostBadger.ps1'), [ref]$null, [ref]$null)
foreach ($fn in 'Invoke-AiOffer', 'Add-AiOffer') { . ([scriptblock]::Create($lnAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn }, $true).Extent.Text)) }
$offerDir = Join-Path $work 'offer'; New-Item -ItemType Directory -Path $offerDir -Force | Out-Null
function Read-AiMode { param($Prompt, $Default) 'D' }
function Add-AiParams { param($Params, $Mode) $Params['AiDryRun'] = (Join-Path $offerDir 'p.txt') }
function Invoke-Sub { param($Script, $P) $script:aiCont = $P; $script:aiContOut = @(& (Join-Path $root $Script) @P *>&1 | ForEach-Object { "$_" }) }
$script:RunAi = ''; $script:aiCont = $null; $script:aiContOut = @()
$offerParams = @{ Snapshot = $fleet; OutHtml = (Join-Path $offerDir 'r.html') }
Add-AiOffer $offerParams
$offerOut = @(& (Join-Path $root 'HostBadger.ps1') @offerParams *>&1 | ForEach-Object { "$_" })
$offerKept = $null -ne $global:HostBadgerAiPending
Invoke-AiOffer $offerParams 6>&1 | Out-Null
Assert-True ($offerParams['AiLater'] -and $offerKept -and @($offerOut | Where-Object { $_ -like 'AI dry run*' }).Count -eq 0 -and $script:aiCont['AiContinue'] -and -not $script:aiCont.ContainsKey('Snapshot') -and @($script:aiContOut | Where-Object { $_ -like 'Hosts analyzed:*' }).Count -eq 0 -and @($script:aiContOut | Where-Object { $_ -like 'AI dry run: prompt written to*' }).Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $offerDir 'p.txt')) -and $null -eq $global:HostBadgerAiPending) 'AI offer: the analysis is kept in memory, the AI step runs alone on it (not analyzed again) and the memory is cleared'
$script:RunAi = 'N'; $offNo = @{ OutHtml = 'x.html' }; Add-AiOffer $offNo
$offSaved = @{ OutHtml = 'x.html'; SendToAI = $true }; $script:RunAi = ''; Add-AiOffer $offSaved
$contNone = @(& (Join-Path $root 'HostBadger.ps1') -AiContinue -AiDryRun (Join-Path $offerDir 'none.txt') *>&1 | ForEach-Object { "$_" })
Assert-True (-not $offNo.ContainsKey('AiLater') -and -not $offSaved.ContainsKey('AiLater') -and @($contNone | Where-Object { $_ -like 'No analysis kept for the AI step*' }).Count -eq 1 -and -not (Test-Path -LiteralPath (Join-Path $offerDir 'none.txt'))) 'AI offer: not offered when the global settings turn it off or the run has an AI mode; -AiContinue without a kept analysis does nothing'
& (Join-Path $root 'HostBadger.ps1') @offerParams *>&1 | Out-Null
$contFirst = @(& (Join-Path $root 'HostBadger.ps1') -AiContinue -SendToAI -ApiKey '' *>&1 | ForEach-Object { "$_" })
$contSecond = @(& (Join-Path $root 'HostBadger.ps1') -AiContinue -AiDryRun (Join-Path $offerDir 'again.txt') *>&1 | ForEach-Object { "$_" })
$global:HostBadgerAiPending = $null
Assert-True (@($contFirst | Where-Object { $_ -like 'ERROR: no API key*' }).Count -eq 1 -and @($contSecond | Where-Object { $_ -like 'No analysis kept*' }).Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $offerDir 'again.txt'))) 'a send that failed leaves the analysis in memory: the next AI step does not analyze again'
Remove-Item Function:\Read-AiMode, Function:\Add-AiParams, Function:\Invoke-Sub, Function:\Invoke-AiOffer, Function:\Add-AiOffer
# -DriversFile reads the copy kept by -DriversOnline (and the original drivers.json, through the same converter).
$dfOut = Join-Path $work 'driversfile'; New-Item -ItemType Directory -Path $dfOut -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $dfOut 'r.html') -DriversFile (Join-Path $lolDl 'r_drivers.json') *>&1 | Out-Null
$dfRows = @(Import-Csv (Join-Path $dfOut 'r.csv') | Where-Object { $_.Type -eq 'vulnerable_driver_present' })
Assert-True ($dfRows.Count -eq 1 -and $dfRows[0].Severity -eq 'Critical') 'drivers file: -DriversFile uses a kept catalog, no network'
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $dfOut 'raw.html') -DriversFile $lolSample *>&1 | Out-Null
Assert-Equal @(Import-Csv (Join-Path $dfOut 'raw.csv') | Where-Object { $_.Type -eq 'vulnerable_driver_present' }).Count 1 'drivers file: the original LOLDrivers drivers.json works too'
# The launcher offers a catalog kept by an earlier run (here a converted LOLDrivers copy in .\output) as
# the default: Enter uses it, and the review screen names the file. Nothing is downloaded.
$keptDir = Join-Path $work 'kept'; New-Item -ItemType Directory -Path (Join-Path $keptDir 'output') -Force | Out-Null
Copy-Item (Join-Path $lolDl 'r_drivers.json') (Join-Path $keptDir 'output\old_drivers.json')
Push-Location $keptDir
try { $keptOut = (@('2', $fleet, (Join-Path $keptDir 'k.html'), 'n', '', '', '','', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String }
finally { Pop-Location }
$keptRows = @(Import-Csv (Join-Path $keptDir 'k.csv') -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'vulnerable_driver_present' })
Assert-True ($keptOut -match 'Kept from an earlier run: .*old_drivers\.json' -and $keptOut -match 'LOLDrivers catalog\s+file .*old_drivers\.json' -and $keptOut -match 'driver files from .*old_drivers\.json' -and $keptRows.Count -eq 1 -and $keptRows[0].Severity -eq 'Critical') 'launcher: a catalog kept by an earlier run is offered, Enter uses it (no download)'
# A kept copy over a week old: Enter downloads a fresh one (here from a dead local address, so the run
# falls back to the shipped copy).
(Get-Item -LiteralPath (Join-Path $keptDir 'output\old_drivers.json')).LastWriteTime = (Get-Date).AddDays(-10)
$env:HOSTBADGER_DRIVERS_URL = 'http://127.0.0.1:9/api/drivers.json'
Push-Location $keptDir
try { $staleOut = (@('2', $fleet, (Join-Path $keptDir 's.html'), 'n', '', '', '','', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String }
finally { Pop-Location; Remove-Item Env:\HOSTBADGER_DRIVERS_URL -ErrorAction SilentlyContinue }
Assert-True ($staleOut -match 'over a week old: Enter downloads a fresh one' -and $staleOut -match 'LOLDrivers catalog\s+download \(www\.loldrivers\.io\)' -and $staleOut -match 'LOLDrivers download failed') 'launcher: a kept catalog over a week old is downloaded again on Enter'
# Global settings (menu 8): saved through the menu, then an analysis uses them without asking its questions.
# The review screen lists the saved answers, "auto" takes a kept catalog under a week old, JSON Lines and the
# AI dry run (next to the report) follow them. "n" at the question asks everything as before. Only a folder
# with the file gets the question, so the other launcher tests are not shifted.
$gsDir = Join-Path $work 'global'; New-Item -ItemType Directory -Path (Join-Path $gsDir 'output') -Force | Out-Null
Copy-Item (Join-Path $lolDl 'r_drivers.json') (Join-Path $gsDir 'output\old_drivers.json')
Push-Location $gsDir
try {
    # 7 = DISA STIG rules off, 12 = LOLDrivers auto (the default), the other catalogs (11, 13-17) kept
    # whatever their age (auto would download them: there is no kept copy), 18 = JSON Lines on, 28 = AI
    # dry run, Enter saves.
    $gsMenu = (@('8', '7', '11', 'k', '12', 'a', '13', 'k', '14', 'k', '15', 'k', '16', 'k', '17', 'k', '18', '28', 'd', '', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    $gsSaved = $null; try { $gsSaved = [System.IO.File]::ReadAllText((Join-Path $gsDir 'output\hostbadger-settings.json')) | ConvertFrom-Json } catch { }
    # Snapshot, Enter = use the global settings, Enter = no comparison, Enter = run.
    $gsRun = (@('2', $fleet, '', '', '', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
    $gsAsk = (@('2', $fleet, 'n', (Join-Path $gsDir 'n.html'), 'n', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', 'n', 'q') -join "`n") | & $psExe -NoProfile -ExecutionPolicy Bypass -File $launcher 2>&1 | Out-String
}
finally { Pop-Location }
$gsHtml = @(Get-ChildItem (Join-Path $gsDir 'output') -Filter 'hostbadger_*.html' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^hostbadger_\d{8}_\d{6}\.html$' })
$gsStem = if ($gsHtml.Count -eq 1) { $gsHtml[0].FullName -replace '\.html$', '' } else { Join-Path $gsDir 'missing' }
Assert-True ($gsMenu -match 'Saved: .*hostbadger-settings\.json' -and $gsSaved -and $gsSaved.SkipStig -eq $true -and $gsSaved.Drivers -eq 'auto' -and $gsSaved.Kev -eq 'kept' -and $gsSaved.version -eq 2 -and $gsSaved.Jsonl -eq $true -and $gsSaved.Ai -eq 'D' -and $gsSaved.PerHost -eq $true) 'global settings: menu 8 lists the answers, changes them and saves them in .\output'
Assert-True ($gsRun -match 'Settings for this run \(from the global settings\)' -and $gsRun -match 'DISA STIG rules\s+no' -and $gsRun -match 'LOLDrivers catalog\s+file .*old_drivers\.json' -and $gsRun -match 'AI summary \(Gemini\)\s+dry run' -and $gsRun -match 'Nothing sent') 'global settings: an analysis that uses them skips the questions and lists the saved answers before it runs'
Assert-True ($gsHtml.Count -eq 1 -and (Test-Path "$gsStem.jsonl") -and (Test-Path "${gsStem}_ai_prompt.txt") -and @(Import-Csv "$gsStem.csv" | Where-Object { $_.Type -like 'stig_*' }).Count -eq 0 -and @(Import-Csv "$gsStem.csv" | Where-Object { $_.Type -eq 'vulnerable_driver_present' }).Count -eq 1) 'global settings: the run follows them (report folder, no STIG, kept catalog, JSON Lines, AI prompt next to the report)'
Assert-True ($gsAsk -match 'Settings for this run:' -and $gsAsk -notmatch 'from the global settings' -and (Test-Path (Join-Path $gsDir 'n.csv')) -and @(Import-Csv (Join-Path $gsDir 'n.csv') | Where-Object { $_.Type -like 'stig_*' }).Count -gt 0) 'global settings: "n" asks every question as before'

# The lib files are dot-sourced into HostBadger.ps1's own scope: a variable they set at the top level
# with the name of a parameter silently replaces what the user passed (it once wiped -SnapshotPassword).
$hbParams = @(([System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'HostBadger.ps1'), [ref]$null, [ref]$null)).ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath.ToLower() })
$clash = foreach ($lf in Get-ChildItem (Join-Path $root 'lib') -Filter *.ps1) {
    $la = [System.Management.Automation.Language.Parser]::ParseFile($lf.FullName, [ref]$null, [ref]$null)
    foreach ($as in $la.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $false)) {
        $v = $as.Left -as [System.Management.Automation.Language.VariableExpressionAst]
        if ($v -and $hbParams -contains ($v.VariablePath.UserPath -replace '^script:', '').ToLower()) { "$($lf.Name): $($v.Extent.Text)" }
    }
}
Assert-Equal (@($clash) -join ', ') '' 'lib files set no top-level variable named like a HostBadger.ps1 parameter'
$collAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Collect-HostSnapshot.ps1'), [ref]$null, [ref]$null)
foreach ($fn in 'Protect-SnapshotBytes', 'Get-EncryptionCertificate') { . ([scriptblock]::Create($collAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn }, $true).Extent.Text)) }
$encDir = Join-Path $work 'enc'; New-Item -ItemType Directory -Path $encDir -Force | Out-Null
$weakZip = Join-Path $encDir 'w.zip'; Compress-Archive -LiteralPath (Join-Path $fleet 'hostsnapshot_weak.json') -DestinationPath $weakZip -Force
$zipBytes = [System.IO.File]::ReadAllBytes($weakZip); Remove-Item -LiteralPath $weakZip
$pwSnap = Join-Path $encDir 'pw'; New-Item -ItemType Directory -Path $pwSnap -Force | Out-Null
[System.IO.File]::WriteAllBytes((Join-Path $pwSnap 'hostsnapshot_WKS-ACCT-017_20261001080000.hbx'), (Protect-SnapshotBytes -Data $zipBytes -Password 'Corr3ct-h0rse'))
$encPw = & (Join-Path $root 'HostBadger.ps1') -Snapshot $pwSnap -OutHtml (Join-Path $encDir 'pw.html') -SnapshotPassword (ConvertTo-SecureString 'Corr3ct-h0rse' -AsPlainText -Force) *>&1 | Out-String
Assert-Equal @(Import-Csv (Join-Path $encDir 'pw.csv')).Count 341 'encryption: a password snapshot opens with -SnapshotPassword and gives the same findings'
$encBad = & (Join-Path $root 'HostBadger.ps1') -Snapshot $pwSnap -OutHtml (Join-Path $encDir 'bad.html') -SnapshotPassword (ConvertTo-SecureString 'wrong' -AsPlainText -Force) *>&1 | Out-String
Assert-True ($encBad -match 'wrong password, or the file is damaged' -and $encBad -match 'No readable snapshot') 'encryption: a wrong password is reported and the host is skipped'
$hbxBytes = [System.IO.File]::ReadAllBytes((Join-Path $pwSnap 'hostsnapshot_WKS-ACCT-017_20261001080000.hbx'))
Assert-True ([Text.Encoding]::ASCII.GetString($hbxBytes, 0, 4) -eq 'HBX1' -and $hbxBytes[4] -eq 1 -and [Text.Encoding]::UTF8.GetString($hbxBytes) -notmatch 'WKS-ACCT-017|HostBadger') 'encryption: the .hbx holds no clear text'
# Certificate: a key made in memory (nothing goes to the certificate store), its .cer for the
# collector and a .pfx for the analyzer.
$encRsa = [System.Security.Cryptography.RSA]::Create(2048)
$encReq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest -ArgumentList 'CN=HostBadger regression', $encRsa, ([System.Security.Cryptography.HashAlgorithmName]::SHA256), ([System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$encCert = $encReq.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
$cerFile = Join-Path $encDir 't.cer'; [System.IO.File]::WriteAllBytes($cerFile, $encCert.Export('Cert'))
$pfxFile = Join-Path $encDir 't.pfx'; [System.IO.File]::WriteAllBytes($pfxFile, $encCert.Export('Pfx', 'pfx-pw'))
$certSnap = Join-Path $encDir 'cert'; New-Item -ItemType Directory -Path $certSnap -Force | Out-Null
[System.IO.File]::WriteAllBytes((Join-Path $certSnap 'hostsnapshot_WKS-ACCT-017_20261001080000.hbx'), (Protect-SnapshotBytes -Data $zipBytes -Certificate (Get-EncryptionCertificate $cerFile)))
& (Join-Path $root 'HostBadger.ps1') -Snapshot $certSnap -OutHtml (Join-Path $encDir 'cert.html') -SnapshotPfx $pfxFile -SnapshotPfxPassword (ConvertTo-SecureString 'pfx-pw' -AsPlainText -Force) *>&1 | Out-Null
Assert-Equal @(Import-Csv (Join-Path $encDir 'cert.csv')).Count 341 'encryption: a certificate snapshot opens with the private key in -SnapshotPfx'
$encNoKey = & (Join-Path $root 'HostBadger.ps1') -Snapshot $certSnap -OutHtml (Join-Path $encDir 'nokey.html') *>&1 | Out-String
Assert-True ($encNoKey -match 'private key is not available here') 'encryption: without the private key the snapshot is not read, and says why'
$noKevHtml = [System.IO.File]::ReadAllText((Join-Path $hideOut 'show.html'))
Assert-True ($noKevHtml -notmatch 'Software and the CISA KEV catalog' -and $noKevHtml -match 'Installed software by publisher') 'report: no KEV chart without a catalog'
# Local accounts chart: weak 2 admins + 2 standard (helper$ included), hardened 1 admin + 1 disabled, laptop 2 disabled;
# the domain controller (no local accounts) and the partial host (Administrators not readable) are
# left out.
Assert-True ($noKevHtml -match 'Local accounts: administrators vs standard users \(3 host\(s\)\)' -and $noKevHtml -match 'Administrators \(enabled\) \(3,' -and $noKevHtml -match 'Standard users \(enabled\) \(2,' -and $noKevHtml -match 'Disabled \(3,') 'report: local accounts chart, administrators vs standard users'
$mixDc = Get-LocalAccountMix (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_dc.json')); $mixWeak = Get-LocalAccountMix (Import-HostSnapshot (Join-Path $fleet 'hostsnapshot_weak.json'))
Assert-True ($null -eq $mixDc -and "$($mixWeak.Admin)/$($mixWeak.Standard)/$($mixWeak.Disabled)" -eq '2/2/0') 'local accounts: no mix for a domain controller, members matched by SID'

# The AI prompt: the installed program behind a KEV finding is replaced by a token, the CVE ids stay.
$aiKev = Join-Path $kevFileRun 'ai_kev.txt'
& (Join-Path $root 'HostBadger.ps1') -Snapshot $fleet -OutHtml (Join-Path $kevFileRun 'k.html') -KevFile $kevSample -AiDryRun $aiKev *>&1 | Out-Null
$aiKevTxt = [System.IO.File]::ReadAllText($aiKev)
Assert-True ($aiKevTxt -match 'kev_software_match' -and $aiKevTxt -match 'CVE-2026-2002' -and $aiKevTxt -notmatch 'Installed as Contoso CAD Viewer' -and $aiKevTxt -match 'Installed as SOFTWARE-\d+') 'AI: the installed program name of a KEV finding is tokenized, the CVE ids are not'
Assert-True ($aiKevTxt -match 'software_eol' -and $aiKevTxt -notmatch 'Installed as Python 2\.7\.18' -and $aiKevTxt -match 'software: Python 2' -and $aiKevTxt -match '\(version 32\.0\.0\.465\)' -and $aiKevTxt -match 'no longer supported by its vendor') 'AI: the installed program name of a software EOL finding is tokenized, the lifecycle product and a four-part version are not'
# ------------------------------------------------------------------ real collector run: array-shape smoke test
# Runs the real collector on this machine (whatever it finds) and checks that every array field the
# privilege-escalation checks read (writableBy, ancestorControl, startableBy) came through the
# collector -> JSON -> analyzer round trip with real values, not blank ones. This is the generic
# regression test for the "return , $array" trap: a leading comma on an
# already-built array wraps it as a single element, and a caller iterating that element reads blank
# .kind/.sid/.rights off it instead of the real data. Hand-written synthetic snapshots never exercise
# this collector-internal plumbing, so only a real run catches it.
$realOut = Join-Path $work 'realcollect'; New-Item -ItemType Directory -Path $realOut -Force | Out-Null
& (Join-Path $root 'Collect-HostSnapshot.ps1') -OutDir $realOut -NoZip *>&1 | Out-Null
$realFile = Get-ChildItem $realOut -Filter 'hostsnapshot_*.json' | Select-Object -First 1
Assert-True ([bool]$realFile) 'real collector run: a snapshot was written'
if ($realFile) {
    $realJson = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($realFile.FullName))
    $realServices = @($realJson.services | Where-Object { $_ })
    # Every ancestorControl / writableBy entry must have all three fields populated: a blank one is
    # exactly the symptom of the nesting bug (kind/sid/rights empty while level is still there).
    $badAncestor = @($realServices | ForEach-Object { $_.ancestorControl } | Where-Object { $_ } | Where-Object { -not $_.kind -or -not $_.sid -or -not $_.rights })
    $badWritable = @($realServices | ForEach-Object { $_.writableBy } | Where-Object { $_ } | Where-Object { -not $_.scope -or -not $_.sid -or -not $_.rights })
    Assert-Equal $badAncestor.Count 0 'real collector run: no service has a blank ancestorControl entry'
    Assert-Equal $badWritable.Count 0 'real collector run: no service has a blank writableBy entry'
    # A folder with only trusted owners (SYSTEM, Administrators, TrustedInstaller...) must come back as
    # a true empty array, not a 1-element array wrapping an empty one (the same bug, the all-trusted case).
    # @($x).Count is 1 for $null, not 0: filter nulls first.
    $trustedOnly = @($realServices | Where-Object { "$($_.executable)" -match '(?i)^[a-z]:\\windows\\' }) | Select-Object -First 1
    if ($trustedOnly) { Assert-Equal @($trustedOnly.ancestorControl | Where-Object { $_ }).Count 0 'real collector run: a Windows-owned service folder has no ancestor control entries' }
    # writableBy and ancestorControl must read as [] in the raw JSON, never a bare null (startableBy is
    # allowed to be null: there it means "could not be determined", not "empty").
    $rawJson = [System.IO.File]::ReadAllText($realFile.FullName)
    Assert-Equal ([regex]::Matches($rawJson, '"writableBy":\s*null').Count) 0 'real collector run: writableBy is never a bare null in the JSON'
    Assert-Equal ([regex]::Matches($rawJson, '"ancestorControl":\s*null').Count) 0 'real collector run: ancestorControl is never a bare null in the JSON'
    $realRes = Invoke-HostChecks -Snapshot (Import-HostSnapshot $realFile.FullName) -Config $config
    $privescFindings = @($realRes.Findings | Where-Object { $_.Type -in 'service_path_ancestor_control', 'service_binary_writable', 'task_binary_writable', 'autorun_writable' })
    $blankText = @($privescFindings | Where-Object { [string]::IsNullOrWhiteSpace($_.Detail) -or $_.Detail -match '  (has|owns)  ' -or $_.Detail -match '\[\]' })
    Assert-Equal $blankText.Count 0 'real collector run: no privilege-escalation finding has blank text'
}
# ------------------------------------------------------------------ documentation
# COVERAGE.md is generated from the catalog and the README states the count, so both must follow the
# catalog.
$coverage = [System.IO.File]::ReadAllText((Join-Path $root 'COVERAGE.md'))
$missingDoc = @($script:CheckCatalog.Keys | Where-Object { $coverage -notmatch [regex]::Escape("``$_``") })
Assert-Equal ($missingDoc -join ',') '' 'COVERAGE.md lists every check'
Assert-True ([System.IO.File]::ReadAllText((Join-Path $root 'README.md')) -match "\*\*$($script:CheckCatalog.Count) checks\*\*") 'README states the check count'
# The recent-attacks mapping is documentation, but it names checks: a renamed or removed check must
# not leave a table pointing at nothing, in COVERAGE.md or in the README.
$recent = Get-RecentAttacks
Assert-True ($null -ne $recent -and @($recent.attacks).Count -gt 0 -and @($recent.notCovered).Count -gt 0) 'data\recent-attacks.json holds the covered and the not-covered vectors'
$recentChecks = @(@($recent.attacks) | ForEach-Object { @($_.checks) } | Where-Object { $_ } | Select-Object -Unique)
Assert-Equal (@($recentChecks | Where-Object { -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'every check named in recent-attacks.json is in the catalog'
Assert-Equal (@(@($recent.attacks) | Where-Object { -not $_.name -or -not $_.years -or -not $_.needs -or @($_.checks).Count -eq 0 }).Count) 0 'every recent-attacks row has a name, years, what it needs and at least one check'
Assert-True ($coverage -match '## Recent attacks 2022-2026' -and $coverage -match '### What these checks do not cover') 'COVERAGE.md carries the recent-attacks tables'
# The attack-path chains are documentation too, and they name checks: the same rule applies.
Assert-True ($coverage -match '## Attack paths') 'COVERAGE.md carries the attack-paths section'
$coverPathPart = @((($coverage -split '## Attack paths')[1] -split '## DISA STIG rules'))[0]
$coverPathChecks = @([regex]::Matches($coverPathPart, '`([a-z0-9_]+)`') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
Assert-True ($coverPathChecks.Count -gt 0 -and (@($coverPathChecks | Where-Object { -not $script:CheckCatalog.Contains($_) }) -join ',') -eq '') 'the COVERAGE.md attack-paths tables name only checks in the catalog'
Assert-Equal (@(@((Get-AttackPaths).paths) | Where-Object { $coverPathPart -notmatch [regex]::Escape("### $($_.name)") }).Count) 0 'COVERAGE.md carries every chain of attack-paths.json'
$readmeText = [System.IO.File]::ReadAllText((Join-Path $root 'README.md'))
Assert-True ($readmeText -match '### Recent attacks 2022-2026') 'README carries the recent-attacks section'
Assert-True ($readmeText -match '### Attack paths') 'README carries the attack-paths section'
$readmeAttackPart = @((($readmeText -split '### Recent attacks 2022-2026')[1] -split '### Attack paths'))[0]
$readmeAttackChecks = @([regex]::Matches($readmeAttackPart, '`([a-z0-9_]+)`') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
Assert-Equal (@($readmeAttackChecks | Where-Object { -not $script:CheckCatalog.Contains($_) }) -join ',') '' 'the README recent-attacks table names only checks in the catalog'
# The STIG release lives in the catalog alone: the report, COVERAGE.md and the converter must not name
# one the shipped rules were not built from.
$stigTypes2 = @($script:CheckCatalog.Keys | Where-Object { $_ -like 'stig_*' })
Assert-Equal (@($stigTypes2 | Where-Object { -not (Get-StigRelease $_) }) -join ',') '' 'the STIG catalog carries the release of every stig_* check'
$catReleases = @($stigTypes2 | ForEach-Object { Get-StigRelease $_ } | Where-Object { $_ } | Select-Object -Unique)
$docReleases = @([regex]::Matches($coverage, '\bV\d+R\d+\b') | ForEach-Object { $_.Value } | Select-Object -Unique)
Assert-Equal (@($docReleases | Where-Object { $catReleases -notcontains $_ }) -join ',') '' 'COVERAGE.md names no STIG release the catalog was not built from'
Assert-Equal (@($catReleases | Where-Object { $docReleases -notcontains $_ }) -join ',') '' 'COVERAGE.md names the release of every product the catalog holds'
Assert-Equal (Get-StigTypeLabel 'stig_windows11') "Windows 11 $(Get-StigRelease 'stig_windows11')" 'the dashboard label is the product and the release from the catalog'
$savedStigRel = $script:StigReleases
$script:StigReleases = $null
Assert-Equal (Get-StigTypeLabel 'stig_windows11') 'Windows 11' 'a catalog from an older release (no releases in it) gives the product name alone'
$script:StigReleases = $savedStigRel
Assert-True ([System.IO.File]::ReadAllText((Join-Path $root 'examples\demo_report.html')) -match [regex]::Escape("Windows 11 $(Get-StigRelease 'stig_windows11')")) 'the report names the STIG release of the catalog'
# The catalog and tools\Convert-PowerStigData.ps1 must agree on which files HostBadger ships.
$stigConvAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'tools\Convert-PowerStigData.ps1'), [ref]$null, [ref]$null)
$stigFilesParam = @($stigConvAst.ParamBlock.Parameters | Where-Object { "$($_.Name)" -eq '$Files' })
Assert-Equal $stigFilesParam.Count 1 'the STIG converter still takes -Files'
$stigDefaults = & ([scriptblock]::Create($stigFilesParam[0].DefaultValue.Extent.Text))
$catJson = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $root 'data\stig-catalog.json')))
Assert-Equal (@($stigDefaults.Keys | Where-Object { "$($catJson.releases.$_.file)" -ne "$($stigDefaults[$_])" } | Sort-Object) -join ',') '' 'the STIG catalog was built from the files the converter defaults to'
Assert-True ("$($catJson.built)" -match '^\d{4}-\d{2}-\d{2}$' -and @($catJson.rules).Count -eq @(Get-StigCatalog).Count) 'the STIG catalog says when it was built and its rules are the ones loaded'
# The collector ships with the analyzer: both print the release they belong to.
$verOf = { param($file, $var) if ([System.IO.File]::ReadAllText((Join-Path $root $file)) -match "\`$script:$var = '([^']+)'") { $Matches[1] } }
Assert-Equal (& $verOf 'Collect-HostSnapshot.ps1' 'CollectorVersion') (& $verOf 'HostBadger.ps1' 'HostBadgerVersion') 'collector and analyzer carry the same version'
# Line endings are pinned by .gitattributes (LF in the repository, CRLF on disk): a tool that rewrites a
# file with other line endings must not turn it into a whole-file diff.
$gitAttr = Join-Path $root '.gitattributes'
Assert-True ((Test-Path -LiteralPath $gitAttr) -and ([System.IO.File]::ReadAllText($gitAttr) -match '(?m)^\* text=auto eol=crlf\s*$')) '.gitattributes pins the line endings'

# ------------------------------------------------------------------ the PowerShell Gallery module
# The module published to the Gallery is generated from these very scripts by
# tools\New-HostBadgerModule.ps1. It is read here with the parser and never imported: a wrapper
# whose parameters drifted from its script, a function the manifest does not export, or a file the
# package forgot fails the suite instead of reaching the Gallery.
$modOut = Join-Path $work 'module'
& (Join-Path $root 'tools\New-HostBadgerModule.ps1') -OutDir $modOut 6>$null | Out-Null
$modDir = Join-Path $modOut 'HostBadger'
$modManifest = Join-Path $modDir 'HostBadger.psd1'
$modRoot = Join-Path $modDir 'HostBadger.psm1'
Assert-True ((Test-Path -LiteralPath $modManifest) -and (Test-Path -LiteralPath $modRoot)) 'module: the build writes a manifest and a root module'
$modData = Test-ModuleManifest -Path $modManifest
$modVersion = & $verOf 'HostBadger.ps1' 'HostBadgerVersion'
Assert-Equal "$($modData.Version)" $modVersion 'module: the manifest carries the version of the analyzer'
Assert-True ("$($modData.PrivateData.PSData.ReleaseNotes)" -match ("(?m)^## \[" + [regex]::Escape($modVersion) + "\]")) 'module: the release notes are this version''s changelog section'

$psmTok = $null; $psmErr = $null
$psmAst = [System.Management.Automation.Language.Parser]::ParseFile($modRoot, [ref]$psmTok, [ref]$psmErr)
Assert-Equal @($psmErr).Count 0 'module: the generated root module parses'
$psmFuncs = @($psmAst.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false))
$noSpace = { param($t) ($t -replace '\s+', '') }
$drift = New-Object System.Collections.Generic.List[string]
foreach ($pair in @(@('Invoke-HostBadger', 'HostBadger.ps1'), @('New-HostSnapshot', 'Collect-HostSnapshot.ps1'),
        @('Start-HostBadger', 'Start-HostBadger.ps1'), @('Start-HostBadgerGui', 'Start-HostBadgerGui.ps1'),
        @('Test-HostBadgerSafety', 'Test-HostBadgerSafety.ps1'), @('New-SyntheticHostSnapshot', 'tests\New-SyntheticHostSnapshot.ps1'))) {
    $fn = @($psmFuncs | Where-Object { $_.Name -eq $pair[0] })
    if ($fn.Count -ne 1) { $drift.Add("$($pair[0]): not one function"); continue }
    $srcTok = $null; $srcErr = $null
    $srcAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $pair[1]), [ref]$srcTok, [ref]$srcErr)
    if ((& $noSpace $fn[0].Body.ParamBlock.Extent.Text) -cne (& $noSpace $srcAst.ParamBlock.Extent.Text)) { $drift.Add("$($pair[0]): parameters differ from $($pair[1])") }
    if ($fn[0].Body.Extent.Text -notmatch [regex]::Escape("'$($pair[1])'")) { $drift.Add("$($pair[0]): does not run $($pair[1])") }
    if (-not (Test-Path -LiteralPath (Join-Path $modDir $pair[1]))) { $drift.Add("$($pair[1]): not in the package") }
    if (-not $fn[0].GetHelpContent()) { $drift.Add("$($pair[0]): no help") }
}
Assert-Equal ($drift -join '; ') '' 'module: every function copies the parameters and the help of the script it runs'
Assert-Equal ((@($modData.ExportedFunctions.Keys) | Sort-Object) -join ',') ((@($psmFuncs | ForEach-Object { $_.Name }) | Sort-Object) -join ',') 'module: the manifest exports exactly the functions the root module defines'
Assert-Equal (@($modData.ExportedAliases.Keys) -join ',') 'Collect-HostSnapshot' 'module: the collector keeps the name it has on disk as an alias'

$pkgFiles = @(Get-ChildItem -LiteralPath $modDir -Recurse -File | ForEach-Object { $_.FullName.Substring($modDir.Length + 1) } | Where-Object { $_ -ne 'HostBadger.psd1' })
$pkgListed = @($modData.FileList | ForEach-Object { $_.Substring($modDir.Length + 1) })
$pkgOff = @($pkgFiles | Where-Object { $pkgListed -notcontains $_ }) + @($pkgListed | Where-Object { $pkgFiles -notcontains $_ })
Assert-Equal ($pkgOff -join ', ') '' 'module: the manifest lists every file of the package and no other'
$pkgNeeded = @(Get-ChildItem -LiteralPath (Join-Path $root 'lib') -File -Filter *.ps1 | ForEach-Object { "lib\$($_.Name)" }) +
@(Get-ChildItem -LiteralPath (Join-Path $root 'data') -File -Filter *.json | ForEach-Object { "data\$($_.Name)" })
Assert-Equal (@($pkgNeeded | Where-Object { $pkgFiles -notcontains $_ }) -join ', ') '' 'module: every library and every catalog is in the package'

# ------------------------------------------------------------------ the window
# It builds on both PowerShell editions (-NoShow: built, not shown), offers the catalogs of the guided
# menu with the same parameters, and "Check for updates" outside a git clone reads the version on the
# main branch with one GET (test hook HOSTBADGER_UPDATE_URL).
$guiOut = (& (Join-Path $root 'Start-HostBadgerGui.ps1') -NoShow *>&1 | ForEach-Object { "$_" }) -join "`n"
Assert-True ($guiOut -match 'GUI ready: \d+ controls, 7 catalogs, version \d+\.\d+; settings: \d+ controls, 7 catalogs, 5 fix levels') "window: builds without errors ($($guiOut -replace '\s+', ' '))"
Assert-True ($guiOut -match 'Fix button: nothing chosen False, no level False, no level with debloat True, a level True') "window: Fix this machine only when there is something to change ($($guiOut -replace '\s+', ' '))"
# The update check at every start: off without the setting, on with it, and never with -NoShow (no network here).
$auDir = Join-Path $work 'autoupdate'
[void](New-Item -ItemType Directory -Path (Join-Path $auDir 'output') -Force)
Push-Location $auDir
try {
    $auOff = (& (Join-Path $root 'Start-HostBadgerGui.ps1') -NoShow *>&1 | ForEach-Object { "$_" }) -join "`n"
    [System.IO.File]::WriteAllText((Join-Path $auDir 'output\hostbadger-settings.json'), '{"version":2,"AutoUpdateCheck":true}')
    $auOn = (& (Join-Path $root 'Start-HostBadgerGui.ps1') -NoShow *>&1 | ForEach-Object { "$_" }) -join "`n"
}
finally { Pop-Location }
Assert-True ($auOff -match 'Auto update check: setting False, box False' -and $auOn -match 'Auto update check: setting True, box True') "window: the update check at start is off by default and read from Settings ($($auOn -replace '\s+', ' '))"
$auGui = [System.IO.File]::ReadAllText((Join-Path $root 'Start-HostBadgerGui.ps1'))
$auMenu = [System.IO.File]::ReadAllText((Join-Path $root 'Start-HostBadger.ps1'))
Assert-True ($auGui -match 'Add_ContentRendered\(\{ Show-Results \$script:LastReport; if \(Test-AutoUpdateCheck\) \{ Invoke-UpdateCheck \} \}\)' -and $auGui -match 'AutoUpdateCheck = \[bool\]\$su\.SetAutoUpdate\.IsChecked' -and $auMenu -match 'AutoUpdateCheck = \$false') 'window: the update check runs once the window is shown, Settings saves it, and saving menu 8 keeps it'
Assert-True ($guiOut -match 'Fix tab: button in Fix, options in Fix, scripts option in Analyze, log repeated True') "window: the fixes have their own tab, with the log ($($guiOut -replace '\s+', ' '))"
# Fix with no fix of the findings writes the debloat and telemetry script for this machine's role at
# once, without a collection or an analysis, and loads nothing into the runspace it runs in.
$pfAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Start-HostBadgerGui.ps1'), [ref]$null, [ref]$null)
$pfDef = $pfAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -eq '$script:ProfileFixWork' }, $true)
$pfDir = Join-Path $work 'profilefix'
$pfOut = @(& ([scriptblock]::Create($pfDef.Right.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))) $root $pfDir @{ Debloat = $true; Privacy = $true })
$pfFile = @($pfOut | Where-Object { $_.Kind -eq 'profilefix' } | ForEach-Object { $_.File })
$pfErr = $null
if ($pfFile.Count) { [void][System.Management.Automation.Language.Parser]::ParseFile($pfFile[0], [ref]$null, [ref]$pfErr) }
$pfText = if ($pfFile.Count) { [System.IO.File]::ReadAllText($pfFile[0]) } else { '' }
Assert-True ($pfFile.Count -eq 1 -and @($pfErr).Count -eq 0 -and $pfText -match '# ---- privacy: privacy and telemetry' -and $pfText -notmatch '# ---- [a-z_]+: .*finding\(s\)\)') 'window: Fix with debloat and telemetry only writes its script without an analysis'
# The guided menu (6, choice D) does the same, with the apps left to its own list.
$pmAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Start-HostBadger.ps1'), [ref]$null, [ref]$null)
$pmDef = $pmAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -eq '$script:ProfileOnlyWork' }, $true)
$pmDir = Join-Path $work 'profilefix_menu'
$pmOut = @(& ([scriptblock]::Create($pmDef.Right.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))) $root $pmDir)
$pmFile = @(Get-ChildItem -LiteralPath $pmDir -Filter 'remediate_*.ps1' -ErrorAction SilentlyContinue)
$pmText = if ($pmFile.Count) { [System.IO.File]::ReadAllText($pmFile[0].FullName) } else { '' }
Assert-True ($pmOut.Count -eq 1 -and $pmFile.Count -eq 1 -and $pmText -match '# ---- privacy: privacy and telemetry' -and $pmText -notmatch 'Remove-HbAppx -Id' -and $pmText -notmatch '# ---- [a-z_]+: .*finding\(s\)\)') 'launcher: remediation with debloat and telemetry only writes its script without an analysis, apps left to the menu'
Assert-True ($guiOut -match 'Apply question: shown Visible True, withdrawn Collapsed False') "window: the apply question is a panel in the Fix tab, not a dialog ($($guiOut -replace '\s+', ' '))"
Assert-True ($guiOut -match 'AI offer: Send to Gemini / Dry run \(write the prompt only\) / Not now; send with a key True, without False') "window: the AI question after an analysis, no send without the key ($($guiOut -replace '\s+', ' '))"
$aiGui = [System.IO.File]::ReadAllText((Join-Path $root 'Start-HostBadgerGui.ps1'))
Assert-True ($aiGui -match "elseif \(\`$ok\) \{ Invoke-AiOffer; if \(\`$script:AiRunning\) \{ \`$script:ResultsAfterAi = \`$true \} else \{ \`$ui\.Tabs\.SelectedItem = \`$ui\.TabResults \} \}" -and $aiGui -match "\`$ai = @\{ AiReport = \`$target; Snapshot = \`$sources \}" -and $aiGui -match 'if \(-not \$script:Kept -and -not \(Select-AiReport\)\) \{ return \}' -and $aiGui -notmatch 'analyzed again into') 'window: the AI question follows an analysis, the findings wait for an AI step that runs, and with no analysis in memory the AI buttons ask for a report and never analyze'
# The log and the progress bar are on the Analyze tab (repeated on the Fix tab), not on Results: an AI
# step runs where it can be watched, and the findings come up when it is over, not while it sends.
Assert-True ($aiGui -match "if \(\`$ui\.Tabs\.SelectedItem -eq \`$ui\.TabResults\) \{ \`$ui\.Tabs\.SelectedItem = \`$ui\.TabRun \}" -and $aiGui -match "if \(@\(\`$t\.Lines \| Where-Object \{ \`$_ -like 'AI section added to\*' \}\)\.Count\) \{ \`$ui\.Tabs\.SelectedItem = \`$ui\.TabResults \}") 'window: an AI step runs on the tab that carries the log, and the findings follow only once its section is in the report'
Assert-True ($guiOut -match 'Fix reuse: recent True, older False, other options False, same choices elsewhere True, other choices False') "window: Fix this machine reuses only a recent collection with the same options, and its analysis only with the same choices ($($guiOut -replace '\s+', ' '))"
# Opening the report is offered when nothing will rewrite it any more: at the end of the AI question
# when no AI step runs, and from the AI task itself when one does. -NoShow never shows a dialog.
$aiOfferFn = ($aiGui -split 'function Invoke-AiOffer \{')[1] -split "`nfunction " | Select-Object -First 1
Assert-True ($aiGui -match 'function Invoke-ReportOffer \{' -and $aiGui -match 'if \(\$NoShow -or -not \$script:LastReport' -and $aiGui -match "Show-Choice -Heading 'Open the report\?'") 'window: the report offer is a function of its own, uses the same dialog as the AI question and stays quiet with -NoShow'
Assert-True ($guiOut -match 'Report offer: Open in browser / Not now') "window: the report offer is drawn by the same dialog as the AI question ($($guiOut -replace '\s+', ' '))"
Assert-True ($aiOfferFn -match "'send' \{ Invoke-Ai \`$true; return \}" -and $aiOfferFn -match 'Invoke-ReportOffer; return \}' -and $aiOfferFn -match '(?s)\}\s*\r?\n\s*Invoke-ReportOffer\s*\r?\n') 'window: after the AI question, the report offer follows unless an AI step runs'
Assert-True ($aiGui -match "(?s)'\^AI report: ', ''\)[^\r\n]*\r?\n\s*#[^\r\n]*\r?\n\s*Invoke-ReportOffer") 'window: the AI task offers the report once its section is written'
# The AI step on a report needs the snapshot of that very collection: an older encrypted snapshot of the
# same host must not stop it while the report's own snapshot lies beside it, readable.
$lockAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Start-HostBadgerGui.ps1'), [ref]$null, [ref]$null)
foreach ($fn in 'Get-LocalSnapshotFiles', 'Test-PasswordSnapshot', 'Get-LockedReportSnapshots') {
    $fnName = $fn
    $fnDef = $lockAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true)
    Assert-True ($null -ne $fnDef) "window: $fn is in the window's source"
    if ($fnDef) { . ([scriptblock]::Create($fnDef.Extent.Text)) }
}
$lockDir = Join-Path $work 'aireport'
New-Item -ItemType Directory -Path $lockDir -Force | Out-Null
# "HBX1" and mode 1: a snapshot encrypted with a password (the header is all these functions read).
[System.IO.File]::WriteAllBytes((Join-Path $lockDir 'hostsnapshot_WKS-1_20261001080000.hbx'), ([byte[]](0x48, 0x42, 0x58, 0x31, 1) + (New-Object byte[] 32)))
[System.IO.File]::WriteAllBytes((Join-Path $lockDir 'hostsnapshot_WKS-1_20261110120000.zip'), [byte[]](0x50, 0x4B, 0x03, 0x04))
Assert-Equal @(Get-LockedReportSnapshots -Sources @($lockDir) -Hosts @([PSCustomObject]@{ name = 'WKS-1'; collected = '2026-11-10 12:00 UTC' }) | Where-Object { $_ }).Count 0 'window: an older encrypted snapshot does not stop the AI step on a report whose own snapshot is readable'
$lockHit = @(Get-LockedReportSnapshots -Sources @($lockDir) -Hosts @([PSCustomObject]@{ name = 'WKS-1'; collected = '2026-10-01 08:00 UTC' }) | Where-Object { $_ })
Assert-True ($lockHit.Count -eq 1 -and $lockHit[0].Name -like '*20261001080000.hbx') 'window: a report whose own snapshot is the encrypted one asks for the password'
Assert-Equal @(Get-LockedReportSnapshots -Sources @($lockDir) -Hosts @([PSCustomObject]@{ name = 'OTHER-HOST'; collected = '2026-10-01 08:00 UTC' }) | Where-Object { $_ }).Count 0 'window: an encrypted snapshot of another host is not this report''s'
$guiSrc = [System.IO.File]::ReadAllText((Join-Path $root 'Start-HostBadgerGui.ps1'))
Assert-True ($guiSrc -notmatch "'HostBadger: apply the fixes', 'YesNo'" -and $guiSrc -match 'x:Name="ApplyNoBtn"' -and $guiSrc -notmatch 'ApplyYesBtn"[^>]*IsDefault') 'window: applying needs the Apply button of the panel, never a default answer'
Assert-True ($guiSrc -match '\$ui\.StopBtn\.Add_Click\(\{ Stop-GuiTask \}\)' -and $guiSrc -match '\$ui\.FixStopBtn\.Add_Click\(\{ Stop-GuiTask \}\)' -and $guiSrc -match 'StopBtn\.IsEnabled = \$busy' -and $guiSrc -match "-like 'Applying\*'\) \{\s+\`$warn = .*Stop anyway") 'window: Stop stops the running step, and asks first while fixes are applied'
Assert-True ($guiSrc -match "'HostBadger: not administrator', 'YesNoCancel', 'Warning'") 'window: collecting this machine without administrator rights warns first'
Assert-True ($guiSrc -match "'-StartIn'" -and $guiSrc -match 'Set-Location -LiteralPath \$StartIn') 'window: Restart as administrator keeps the folder (-StartIn), so the settings and kept catalogs are found'
# The Results tab reads the CSV of the demo report: every finding, host and category, and the description of
# every check (taken from the catalog with the parser).
$demoRows = @(Import-Csv -LiteralPath (Join-Path $root 'examples\demo_report.csv'))
$demoHosts = @($demoRows | ForEach-Object { $_.Host } | Sort-Object -Unique).Count
$demoCats = @($demoRows | ForEach-Object { $_.Category } | Sort-Object -Unique).Count
Assert-True ($guiOut -match "Results: $($demoRows.Count) findings, $demoHosts hosts, $demoCats categories, $($demoRows.Count) shown, (\d+) of \1 checks described, [1-9]\d* detail lines") "window: the Results tab shows the findings of a report by category ($($guiOut -replace '\s+', ' '))"
# Its overview comes from the JSON block the report carries: the scores (the badge shows the lowest, then the
# host chosen) and, for one host, its own details on top of the fleet's.
$demoHtml = [System.IO.File]::ReadAllText((Join-Path $root 'examples\demo_report.html'))
$demoSum = if ($demoHtml -match '(?s)<script type="application/json" id="hostbadger-summary">(.*?)</script>') { $Matches[1] | ConvertFrom-Json } else { $null }
$demoScores = @($demoSum.hosts | Sort-Object { [int]$_.score })
Assert-True ($demoSum -and $demoScores.Count -eq $demoHosts -and @($demoSum.hosts | Where-Object { $null -eq $_.score -or -not $_.grade }).Count -eq 0) 'report: the overview block has a score and a grade for every host'
Assert-True ($guiOut -match "Overview: $demoHosts hosts scored, badge $($demoScores[0].score) for all hosts and (\d+) for (\S+); (\d+) elements for all hosts, (\d+) for one \(#overview\)" -and [int]$Matches[4] -gt [int]$Matches[3] -and "$(@($demoSum.hosts | Where-Object { $_.name -eq $Matches[2] })[0].score)" -eq $Matches[1]) "window: the overview shows the scores and the details of one host ($($guiOut -replace '\s+', ' '))"
$lnAst2 = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Start-HostBadger.ps1'), [ref]$null, [ref]$null)
$catAssign = $lnAst2.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:CatalogDefs' }, $true)
$menuCats = & ([scriptblock]::Create($catAssign.Right.Extent.Text))
$guiText = [System.IO.File]::ReadAllText((Join-Path $root 'Start-HostBadgerGui.ps1'))
Assert-Equal (@($menuCats.Keys | Where-Object { $guiText -notmatch "(?m)^\s*$_\s+= @\{ Label = '[^']+'; Suffix = '$($menuCats[$_].Suffix)'; Online = '$($menuCats[$_].Online)'; File = '$($menuCats[$_].File)'" }) -join ',') '' 'window: the same catalogs as the guided menu, with the same parameters'
foreach ($try in 1..8) { $upPort = Get-Random -Minimum 20000 -Maximum 60000; $upListener = New-Object System.Net.HttpListener; $upListener.Prefixes.Add("http://127.0.0.1:$upPort/"); try { $upListener.Start(); break } catch { $upListener.Close() } }
$upPs = [powershell]::Create(); $upCap = [hashtable]::Synchronized(@{ Url = ''; Method = '' })
$upPs.Runspace.SessionStateProxy.SetVariable('l', $upListener); $upPs.Runspace.SessionStateProxy.SetVariable('cap', $upCap)
[void]$upPs.AddScript({ $ctx = $l.GetContext(); $cap.Url = $ctx.Request.Url.AbsolutePath; $cap.Method = $ctx.Request.HttpMethod; $buf = [System.Text.Encoding]::UTF8.GetBytes("param()`n`$script:HostBadgerVersion = '9.12'`n"); $ctx.Response.OutputStream.Write($buf, 0, $buf.Length); $ctx.Response.Close() })
$upAsync = $upPs.BeginInvoke()
$env:HOSTBADGER_UPDATE_URL = "http://127.0.0.1:$upPort/g4bri-3l3/HostBadger/main/HostBadger.ps1"
try { $upVer = Get-HostBadgerLatestVersion 6>$null; [void]$upAsync.AsyncWaitHandle.WaitOne(5000) }
finally { Remove-Item Env:\HOSTBADGER_UPDATE_URL -ErrorAction SilentlyContinue; try { $upListener.Stop() } catch { }; $upPs.Dispose() }
Assert-True ($upVer -eq '9.12' -and $upCap.Method -eq 'GET' -and $upCap.Url -eq '/g4bri-3l3/HostBadger/main/HostBadger.ps1') 'window: the version on GitHub is read with a single GET of HostBadger.ps1'
Assert-True ($script:HostBadgerMainUrl -eq 'https://raw.githubusercontent.com/g4bri-3l3/HostBadger/main/HostBadger.ps1') 'window: the update check asks the HostBadger repository'

# One report per host only with several hosts: with one it would be a copy of the report.
$phDir = Join-Path $work 'perhost'
New-Item -ItemType Directory -Path $phDir -Force | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot (Join-Path $root 'examples\fleet\hostsnapshot_dc.json') -OutHtml (Join-Path $phDir 'one.html') -PerHost -NoLog *>&1 | Out-Null
& (Join-Path $root 'HostBadger.ps1') -Snapshot (Join-Path $root 'examples\fleet') -OutHtml (Join-Path $phDir 'fleet.html') -PerHost -NoLog *>&1 | Out-Null
Assert-True ((Test-Path (Join-Path $phDir 'one.html')) -and @(Get-ChildItem -LiteralPath $phDir -Filter 'one_*.html').Count -eq 0) '-PerHost with one host: only the report'
Assert-Equal @(Get-ChildItem -LiteralPath $phDir -Filter 'fleet_*.html').Count 5 '-PerHost with a fleet: one report per host'

# ------------------------------------------------------------------ safety review
$safety =Join-Path $root 'Test-HostBadgerSafety.ps1'
& $safety -Quiet *>&1 | Out-Null
Assert-Equal $LASTEXITCODE 0 'safety review passes on the shipped code'
$tampered = Join-Path $work 'tampered'
New-Item -ItemType Directory -Path $tampered -Force | Out-Null
Copy-Item (Join-Path $root 'Collect-HostSnapshot.ps1'), $safety $tampered
Copy-Item (Join-Path $root 'lib') $tampered -Recurse
Add-Content -LiteralPath (Join-Path $tampered 'Collect-HostSnapshot.ps1') -Value "`nSet-MpPreference -DisableRealtimeMonitoring `$true`nSet-ItemProperty -Path 'HKLM:\SOFTWARE\x' -Name y -Value 1"
& (Join-Path $tampered 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
Assert-Equal $LASTEXITCODE 1 'safety review fails on a tampered copy'

# A script in a subfolder that HostBadger never loads (another tool copied next to it) is reported,
# not mixed into the verdict.
$strayDir = Join-Path $work 'stray'
New-Item -ItemType Directory -Path (Join-Path $strayDir 'OtherTool') -Force | Out-Null
Copy-Item (Join-Path $root 'Collect-HostSnapshot.ps1'), $safety $strayDir
Copy-Item (Join-Path $root 'lib') $strayDir -Recurse
Set-Content -LiteralPath (Join-Path $strayDir 'OtherTool\other.ps1') -Value 'Invoke-Expression "calc"; Install-Module Foo'
$strayOut = & (Join-Path $strayDir 'Test-HostBadgerSafety.ps1') *>&1 | Out-String
Assert-Equal $LASTEXITCODE 0 'safety review: a stray script in another folder does not fail the review'
Assert-True ($strayOut -match 'Not reviewed: 1 script\(s\) in OtherTool') 'safety review: a stray script in another folder is reported as not reviewed'
$tampered3 = Join-Path $work 'tampered3'
New-Item -ItemType Directory -Path $tampered3 -Force | Out-Null
Copy-Item (Join-Path $root 'Collect-HostSnapshot.ps1'), $safety $tampered3
Copy-Item (Join-Path $root 'lib') $tampered3 -Recurse
Add-Content -LiteralPath (Join-Path $tampered3 'Collect-HostSnapshot.ps1') -Value "`nsecedit.exe /configure /db C:\x.sdb /cfg C:\x.inf"
& (Join-Path $tampered3 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
Assert-Equal $LASTEXITCODE 1 'safety review fails on secedit /configure'
Copy-Item (Join-Path $root 'Collect-HostSnapshot.ps1') $tampered3 -Force
Add-Content -LiteralPath (Join-Path $tampered3 'Collect-HostSnapshot.ps1') -Value "`nsc.exe config Spooler start= disabled"
& (Join-Path $tampered3 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
Assert-Equal $LASTEXITCODE 1 'safety review fails on sc.exe other than sdshow'

$tampered2 = Join-Path $work 'tampered2'
New-Item -ItemType Directory -Path $tampered2 -Force | Out-Null
Copy-Item (Join-Path $root 'Collect-HostSnapshot.ps1'), $safety $tampered2
Copy-Item (Join-Path $root 'lib') $tampered2 -Recurse
Add-Content -LiteralPath (Join-Path $tampered2 'Collect-HostSnapshot.ps1') -Value "`n`$c = New-Object System.Net.Http.HttpClient`n`$null = `$c.GetAsync('https://generativelanguage.googleapis.com/x')"
& (Join-Path $tampered2 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
Assert-Equal $LASTEXITCODE 1 'safety review fails on network code in the collector'
# git only in the window, and only fetch / compare / pull --ff-only of HostBadger's own clone.
Copy-Item (Join-Path $root 'Start-HostBadgerGui.ps1') $tampered2 -Force
Copy-Item (Join-Path $root 'Collect-HostSnapshot.ps1') $tampered2 -Force
& (Join-Path $tampered2 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
$gitClean = $LASTEXITCODE
Add-Content -LiteralPath (Join-Path $tampered2 'Start-HostBadgerGui.ps1') -Value "`n`$Root = 'x'`ngit -C `$Root push origin main"
& (Join-Path $tampered2 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
$gitPush = $LASTEXITCODE
Copy-Item (Join-Path $root 'Start-HostBadgerGui.ps1') $tampered2 -Force
Add-Content -LiteralPath (Join-Path $tampered2 'Collect-HostSnapshot.ps1') -Value "`ngit --version"
& (Join-Path $tampered2 'Test-HostBadgerSafety.ps1') -Quiet *>&1 | Out-Null
Assert-True ($gitClean -eq 0 -and $gitPush -eq 1 -and $LASTEXITCODE -eq 1) 'safety review: git only in the window, and only to check and pull HostBadger''s own clone'
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
$rootNew = @(Get-ChildItem -LiteralPath $root -File | Where-Object { $rootFilesBefore -notcontains $_.Name } | ForEach-Object { $_.Name })
Assert-Equal ($rootNew -join ', ') '' 'the tests leave no file in the project folder'
# Put the developer's Gemini settings back (they matter only when the suite runs in an open session).
$env:GEMINI_API_KEY = $savedGeminiKey; $env:HOSTBADGER_GEMINI_BASEURL = $savedGeminiBase; $env:HOSTBADGER_NO_SPINNER = $savedNoSpinner
Write-Host "HostBadger regression ($($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)): $script:pass passed, $script:fail failed"
if ($script:fail -gt 0) { exit 1 }
exit 0
