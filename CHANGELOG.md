# Changelog

All notable changes to HostBadger are written down here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Releases are numbered major.minor: a new minor for new features and fixes, a
new major if the snapshot or the JSON Lines format ever breaks.

## [3.6] - 2026-12-04
### Added
- **Bloatware and telemetry in the report.** A "Bloatware and telemetry" panel in the
  dashboard lists, per host, the preinstalled apps and trials found (installed, provisioned
  or program) and whether Windows diagnostic data is sent beyond the required level. A host
  where the check could not run, was turned off by the policy or whose snapshot predates the
  field says "not judged", never "none found". The overview JSON of the report gains
  `privacy` per host; the JSON Lines host summary gains `bloatware_state`, `bloatware_count`,
  `telemetry_state` and `telemetry_level`.
- New check `telemetry_active` (248 checks in all, Low, category Privacy): the DiagTrack
  service is not disabled and no policy keeps `AllowTelemetry` at 0 or 1. The collector reads
  the policy value into `hardening.allowTelemetry` (read-only registry); the service comes from
  the existing `services` section. The remediation profiles already carry the setting
  (`-RemediationPrivacy`).

### Fixed
- `bloatware_installed` listed apps that were already removed. The per-user records of the
  Store (`AppxAllUserStore`) outlive the removal of an app, so the collector now leaves out a
  record whose `Path` is gone, or, when it has none, whose app is in the `Deprovisioned` list.
  An app updated since its record was written (an older version in the key) is kept.

## [3.5] - 2026-12-02
### Added
- **Eleven checks, 247 in all**, from a review of what the detections left out:
  - `secure_boot_ca_2023_missing`: Secure Boot is on but the 2023 certificates are not in
    place (`UEFICA2023Status` is not Updated). The Microsoft certificates of 2011 expire in
    2026 and the revocations against BlackLotus-class bootkits depend on the new chain.
  - `developer_secrets_on_disk`: AWS, Azure, Google Cloud, Kubernetes, Docker, Git, npm,
    PyPI, GitHub CLI and Terraform secrets, and PEM SSH keys without a passphrase, kept in
    clear in a profile. Only the kind of secret is recorded, never the content; three or
    more kinds in one profile is High.
  - `event_log_cleared`, `defender_recent_detection`, `service_install_suspicious`: a new
    `eventIndicators` section reads counts and dates from the event logs (Security 1102 and
    System 104 cleared in 90 days; Defender 1116, 1118, 1119, 5001, 5010, 5012 in 30 days; System
    7045 services whose program is on a share, in a user-writable folder or a command
    interpreter, or that carry the name of PsExec and its relatives). No message, user or
    command line is kept; a standard-user collection says the Security log was not readable.
  - `adcs_ca_weak_config`: a new `adcs` section reads the registry of a Certificate Services
    host: EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6), a missing IF_ENFORCEENCRYPTICERTREQUEST
    (ESC11), the SID extension disabled for the CA (ESC16) and the web enrollment pages (ESC8).
  - `kernel_dma_protection_off` (Win32_DeviceGuard, physical hosts only),
    `persistence_startup_hook` (cmd.exe AutoRun, screen savers, Active Setup stubs, per-user
    .NET profiler variables), `psmodulepath_writable` (a machine PSModulePath folder users
    can write), `remote_registry_running` and `restrict_remote_sam_missing`
    (`RestrictRemoteSAM`).
- Fix scripts for `remote_registry_running` and `restrict_remote_sam_missing`.
- **Risky listeners**: Docker API without TLS (2375), Ollama (11434), LM Studio (1234),
  Jupyter (8888), CouchDB, etcd, the Kubernetes API and kubelet, when they listen on an
  address other than loopback.
- **EDR and endpoint protection products**: Kaspersky, Malwarebytes, Webroot, WithSecure,
  Cisco Secure Endpoint, FortiEDR, Tanium, Check Point Harmony, WatchGuard / Panda, Rapid7,
  Avast / AVG, Norton and Deep Instinct no longer read as "no EDR" (`edr_not_found`,
  `sysmon_missing`, `log_forwarding_missing`).
- Remote access tools: ToDesk, UltraViewer, HopToDesk, Sunlogin, Pulseway, Datto RMM, Syncro,
  Tactical RMM, Level, DWService, ManageEngine and Iperius.
- Command patterns for a browser started with `--remote-debugging-port`, `wmic process call
  create` and `forfiles /c <interpreter>`.
- `data\recent-attacks.json`: four new vectors (bootkits, ADCS abuse, PsExec-style lateral
  movement, cloud keys stolen from developer profiles) and the new checks added to six
  existing ones.

### Checked and left alone
- `defender_network_blocks_off` judges `BruteForceProtectionConfiguredState` and
  `RemoteEncryptionProtectionConfiguredState` equal to 0 ("not configured"). That is what a
  host without the policy reports, and CIS counts it as not conforming, so the finding stays.

## [3.4] - 2026-11-25
### Added
- **HostBadger on the PowerShell Gallery.** `Install-Module HostBadger` installs the
  analyzer, the collector, the libraries and the catalogs, and gives each entry
  point a command: `Invoke-HostBadger`, `New-HostSnapshot` (alias
  `Collect-HostSnapshot`), `Start-HostBadger`, `Start-HostBadgerGui`,
  `Test-HostBadgerSafety`, `New-SyntheticHostSnapshot`, and `Get-HostBadgerPath`
  to reach a file of the module (the collector to copy to a host, the synthetic
  fleet to analyze). The scripts are still the product: each function runs the
  script file itself, in process, so the script keeps its own `$PSScriptRoot` and
  finds `lib\` and `data\` where it always did. A SecureString parameter is easier
  this way than from a command line: `-SnapshotPassword` no longer has to cross a
  new PowerShell.
- `tools\New-HostBadgerModule.ps1` builds that module under `output\module`,
  outside the repository's own files: anyone cloning the repository still gets a
  set of scripts with no build step and no manifest. The param block, its
  attributes and the comment based help of every function are copied from the
  script's own source with the PowerShell parser, so the 66 parameters of
  `HostBadger.ps1` are never written down twice and the module cannot drift from
  the scripts. The regression reads the generated module without running it and
  fails if a parameter, an export or the version differs from the scripts.
- The package leaves out what a run does not read (the demo report and its GIF,
  the developer tools in `tools\`) and keeps `examples\fleet`, the synthetic
  snapshots the README analyzes first.
## [3.3] - 2026-11-23
### Added
- **Two checks for logging that is switched on and logs nothing.** Both halves of
  a PowerShell logging policy have to be set, and HostBadger judged only the
  first one, so a host could be reported clean while writing no log at all:
  `powershell_module_logging_no_modules` (EnableModuleLogging is 1 but
  ModuleNames lists no module, so event 4103 is never written) and
  `powershell_transcription_no_dir` (EnableTranscripting is 1 with no
  OutputDirectory, so every transcript goes to the Documents folder of whoever
  ran PowerShell, where they can read, alter or delete it). The collector reads
  the two missing values (`powershell.moduleLoggingNames`,
  `powershell.transcriptionDir`, the latter unexpanded so no account name enters
  the snapshot); a snapshot from an older collector lists both checks as not
  evaluated instead of clean. 236 checks.
- The Strict profile now switches Windows Script Host off in the 32-bit view of
  the registry too (`wsh-off-wow`): `SysWOW64\wscript.exe` reads its own copy
  under `WOW6432Node`, so the old item left 32-bit hosts running .vbs and .js
  while promising they no longer would.
- **A fix script for the missing transcript folder.** `powershell_transcription_no_dir` carries a
  level A fix of its own: transcription is already on, so it writes the one missing value,
  `OutputDirectory` as a REG_EXPAND_SZ pointing at `%USERPROFILE%\Documents\PSTranscripts`, the same
  folder the `powershell_transcription_off` fix and the Strict profile item set. Hosts that had
  transcription switched on by hand, or by an older HostBadger, can be put right from the report
  instead of by editing the policy. 66 checks come with a fix script.

### Fixed
- **The PowerShell transcription fix now says where the transcripts go.** Turning
  transcription on without an output directory (CIS 18.10.86.2 sets both) leaves
  every PowerShell process writing its transcript into the user's Documents
  folder, next to their own files and whatever OneDrive syncs from there - and a
  transcript holds what the commands printed, so a thousand files of command
  output pile up in the most shared folder of the profile. The level A fix
  `powershell_transcription_off` and the Strict profile item now set
  `OutputDirectory` as well, to `%USERPROFILE%\Documents\PSTranscripts` as a
  REG_EXPAND_SZ: the policy value is machine-wide, so an expandable path keeps
  each user's transcripts in their own profile instead of one shared pile. Both
  halves are reversible and the rollback file already recorded the value kind, so
  `-Restore` puts them back untouched. Machines that took the old fix keep
  writing to Documents until the new one runs.
- The ASCII badger printed `v3.2` while the version was 3.3, and a backslash in the help text of
  `-RemediationPrivacy` had been turned into a carriage return by an earlier edit
  (`data<CR>emediation-profiles.json` in `Get-Help`). Both say what they mean again.

## [3.2] - 2026-11-18
### Added
- **Where to break a chain.** A chain holds only while every stage of it stays
  open, so closing one stage is enough. For every chain complete on the host it
  is drawn for, the analysis now names the stage that is cheapest to close: the
  stage whose reported checks all have a generated fix script comes first, then
  the one with the fewest checks to settle, then the earliest stage. The
  dashboard outlines that stage in the chain, says what closing it costs ("3
  setting(s), each with a fix script in this report") and names the checks; the
  stages it did not pick are listed as before, so the panel suggests where to
  start without saying the rest does not matter.
- Five chains more in `data\attack-paths.json`, fifteen in all:
  known-vulnerable software to code on the host, anonymous access to a local
  administrator account, print spooler to SYSTEM (PrintNightmare and the
  point-and-print bypasses after it), secrets left on the disk to a privileged
  account, and removable media to execution.
- Ten checks joined the stages of the chains that were already there
  (`autostart_target_missing` and `safe_dll_search_off` as places to write that
  a privileged process reads, `edr_expected_missing` as an agent that is not
  there, `defender_threat_action_allow` and `defender_protection_features_off`
  as ransomware brakes, plus `rdp_policy_gaps`, `office_addin_unsigned`,
  `ldap_client_encryption_weak`, `inactivity_lock_missing` and
  `anonymous_sam_enum`): 163 of the catalog's checks are now a stage of a chain,
  against 115 before.
- The AI step reads the same suggestion. Every chain line of the prompt ends
  with the stage the tool judged cheapest to close and what it costs, and the
  system instruction tells the model to start from it and to say why if it
  closes another stage instead. The report summary block gains `chains[].break`,
  `breakChecks` and `breakFixes` (added, nothing renamed), so `-AiReport` builds
  the prompt of the analysis it reads.
- JSON Lines, host summary: `attack_paths_break` (`<chain>:<stage>` per complete
  chain) and `attack_paths_break_checks` (the checks to settle for them).

### Fixed
- A host a chain is not judged on (its role left fewer than two stages of it)
  could still leave its name and its checks inside the stages of the hosts it
  was read with. The hosts and checks of a stage are now counted only once the
  chain is known to be judged on that host. The recent-attacks panel had the
  same hole for the context checks of a vector whose own checks do not apply to
  a role: it read them on a host the vector says nothing about.
- A stage listed the checks that reported in the order the hosts happened to be
  given in. It lists them in the order of the stage, so the same chain reads the
  same way whatever order the hosts come in.
- **The AI prompt was not reproducible.** The names to replace were ordered by
  length alone, and a Hashtable hands its keys over in a different order in every
  process (string hashing is randomized) while `Sort-Object` is not a stable
  sort: two runs of the same analysis numbered the tokens differently, so the
  prompt kept next to a report was not the text that had been sent. The order is
  now total: longest first, then ordinal.
- **The same snapshot gave a different report on 5.1 and on 7.** Two findings
  printed a timestamp of the snapshot as it came out of `ConvertFrom-Json`, which
  on PowerShell 7 is a `DateTime` and on 5.1 a string: the WinRE image date and
  the code integrity policy date read "09/28/2026 23:41:00" on one engine and
  "2026-09-28T23:41:00Z" on the other. Both go through the new
  `ConvertTo-UtcText` (`lib\Common.ps1`), and the KEV `dateAdded` and the EPSS
  date of a kept catalog through `ConvertTo-EolDateText`. The regression fails on
  any finding that quotes a date the engine formatted.
- The window no longer jumps to the Results tab before the AI step it is about
  to start: the log and the progress bar are on the Analyze tab and the Results
  tab has neither, so confirming a send to Gemini left the step running out of
  sight and its outcome (the section written, or why it was not) in a log nobody
  was looking at. The findings now come up when the section is in the report,
  and an AI step started from the Results tab brings the window back to the log.

## [3.1] - 2026-11-17
### Added
- The optional AI step now knows about the attack paths. The prompt carries, per
  host, the chains every stage of which has an enabling condition on that same
  host, stage by stage with the checks that opened each stage, and the system
  instruction tells the model what a chain is: it breaks as soon as **one** stage
  is closed, so the work package that breaks it has to say which stage it breaks
  and why that one is the cheapest or least disruptive to close. A host carrying
  a complete chain outranks a host with more findings and no chain. The model is
  told not to invent chains, and that a complete chain means the conditions are
  present, never that a host has been compromised.
- The chains are computed by the tool, as everywhere else: the model reasons
  about them, it does not build them. Nothing about them changes the report, the
  score or the deterministic panel.
- The report summary block gains `attackPaths.chains` (added, nothing renamed):
  the complete chains with their stages and the checks that opened them, which is
  what `-AiReport` reads back so that its prompt is byte for byte the prompt of
  the analysis (the regression compares the two).

### Fixed
- Chains reach the prompt by **id**, not by title. A chain named "Domain
  controller taken from the network" came back from the pseudonymizer as "USER-9
  controller taken from the network", because the title carries words that are
  also account names; worse, the two paths numbered that token differently, so
  the `-AiReport` prompt and the analysis prompt were no longer identical.

## [3.0] - 2026-11-17
### Added
- **Attack paths**: the findings read as chains instead of one weakness at a
  time. `data\attack-paths.json` holds ten chains (hand-written, documentation
  grade like `data\recent-attacks.json`), each a list of stages - initial
  access, execution, privilege escalation, defence evasion, credential access,
  lateral movement, persistence, impact - tied to the checks that look for the
  condition that stage needs: paste-and-run to credential theft, macro document
  to persistence, standard user to SYSTEM, vulnerable driver to the kernel and
  the security agent, name resolution relay to lateral movement, exposed remote
  service to session takeover, stolen laptop to the data on the disk, browser
  extension to the session cookies, ransomware with the brakes off, and a
  domain controller taken from the network.
- `Get-AttackPaths`, `Get-AttackPathStatus` and `Get-AttackPathNamesByCheck`
  (`lib\Checks.ps1`) judge them with the same three states as the recent-attack
  panel: a stage is open when a check of it reports its condition, not judged
  when every check of it could not be judged (not evaluated, or turned off by
  `-PolicyFile`: never clean), clean otherwise. Checks that do not apply to the
  role of the host are left out, and a chain that keeps fewer than two stages
  on a host is not judged there.
- An **Attack paths** panel in the dashboard grid, next to "Protection against
  recent attacks", drawn stage by stage
  (`Get-ChainSvg` in `lib\Reporting.ps1`, inline SVG, no script): filled stage =
  the condition is there, grey dashed = nothing about it could be judged, plain
  = every judged check of it is clean. Each chain is drawn for **one** host, the
  worst of those in view, because the stages of several hosts put together would
  show a chain that none of them has. The dashboard already renders once per
  host, so the host selector switches the chains with it.
- Each check block in the report names the chains that check is a stage of.
- JSON Lines `host_summary`: `attack_paths_complete`, `attack_paths_partial`,
  `attack_paths_judged`, `attack_paths_total`, `attack_paths_open_stages`, and
  an `attackPaths` block in the report summary JSON (added, nothing renamed).
- `COVERAGE.md` gets an **Attack paths** section generated from the data file,
  the README a short one, and `tools\New-ReportGif.ps1` a slide for the panel.

### Changed
- The "Protection against recent attacks" panel and the new "Attack paths" panel
  fold: closed they show the ring, the title and one line of state (how many
  vectors exposed, how many chains complete), and the vectors, the chains and
  the wording open on click. Both sit in the dashboard grid, so the dashboard
  stays short enough to scan. `tools\New-ReportGif.ps1` opens them for its
  slides.

### Fixed
- **The recent-attacks panel called hosts exposed to a vector they were not.**
  Each vector of `data\recent-attacks.json` listed, in one `checks` list, both
  the condition it needs and checks that only make it easier or worse, and any
  one of them firing put the host in the exposed column. A host with shadow
  copies working was reported exposed to "ransomware clearing the way back"
  because Controlled Folder Access was off; one with no pasted command was
  exposed to ClickFix because a LOLBin could reach the network; one with
  app-bound encryption on was exposed to infostealers because a credential was
  saved in Credential Manager. The file now separates `checks` (the condition:
  this is what makes a host exposed) from `related` (context, reported next to
  the vector, never exposing on its own), and all 32 vectors were re-read
  against their checks: eleven of them had at least one check that was not the
  condition they name. On one real host the panel went from 18 vectors exposed
  of 32 to 7, with the other eleven reported as context. `Get-RecentAttackCoverage`
  returns `Related`, `RelatedHit` and `RelatedHosts`, and the panel, `COVERAGE.md`
  and the README name the two apart.
- The vector "Office macros through a trusted location" is now "Office macros as
  the way in (trusted locations, unsigned macros)": it is also judged on macro
  settings left to the user, which the old name did not cover.
- A score ring at 0% drew a dot, because the round line cap is painted even for
  an empty arc: it read as a sliver of progress. At 0% only the empty ring is
  drawn now. The recent-attacks ring also lost its "nothing found" caption,
  which was wider than the ring it sat under.

### Notes
- The hardening score, the checks and the collector are unchanged: the panel is
  a reading of findings the checks already produced, and no check exists only
  for a chain. A complete chain is evidence worth acting on, not proof that
  anyone walked it; a chain with a clean stage is not a guarantee either,
  because a snapshot shows configuration, not behaviour.

## [2.9] - 2026-11-16
### Added
- Eleven checks, from the vectors most reported between 2022 and 2026 and from
  data the collector already held but never judged (234 checks):
  - `network_port_proxy`: a `netsh interface portproxy` rule, read from
    `Services\PortProxy`. The host forwards a port into a segment the attacker
    cannot route to, nothing in the firewall shows it, and the rule survives a
    reboot. Forwarding to loopback is reported a step lower.
  - `run_dialog_payload`: what was typed into the Run dialog (`RunMRU`) or the
    Explorer address bar (`TypedPaths`), when it carries a sign of a
    paste-and-run lure (ClickFix, FileFix): an interpreter with a URL, a
    download piped into one, a WebDAV mapping, an encoded command. A bare `cmd`
    is what the dialog is for and stays quiet. It is evidence of what ran, not
    a setting to fix, and the remediation text says so.
  - `office_trusted_location_risky`: a trusted location that is not one of
    Office's own folders. Documents opened from there run their macros with no
    warning; a share or a Downloads folder is High, another local path Medium.
  - `browser_cookie_protection_off`: `ApplicationBoundEncryptionEnabled = 0` or
    `RemoteDebuggingAllowed = 1` for Chrome, Edge or Brave. Infostealers set the
    first themselves, with administrator rights, to undo the browser's own
    protection of its cookie and password store.
  - `wsus_insecure_transport`: a WSUS server set by policy over `http://`, or
    update detection allowed through a user-set proxy. Whoever answers for that
    name decides what the update agent installs, as SYSTEM.
  - `app_control_policy_suspect`: an App Control (WDAC) policy in force whose
    rules name an antivirus or EDR binary. A deny policy is the one way to keep
    a signed, trusted agent from starting at all; an allow-list policy can name
    the same file, so the finding lists the names and leaves the reading to you.
  - `winre_bitlocker_exposure`: BitLocker unlocking the system volume with the
    TPM alone while the recovery environment is enabled, with the date of the
    recovery image when it can be read. The condition the WinRE BitLocker
    bypasses need; judged only where there is no PIN or startup key.
  - `scheduled_task_masquerade`: a task in a `\Microsoft\Windows\` folder whose
    author is not Microsoft. High when it runs a program from outside the
    Windows folder.
  - `defender_service_disabled`: `AMServiceEnabled` false while Defender is
    still the registered antivirus, so nothing is scanning although real-time
    protection reports itself as on. Not judged in passive mode.
  - `local_account_dormant`: an enabled local account with no logon for longer
    than `-DormantAccountDays` (default 180), or none at all with a password
    older than that. Medium for a local administrator.
  - `credential_guard_no_lock`: `LsaCfgFlags = 2` (Credential Guard without the
    UEFI lock, which one registry write undoes), or the setting on with
    Credential Guard not running.
- A mapping of recent attacks to the checks that look for what each one needs
  (`data\recent-attacks.json`): 32 vectors of 2022-2026 and, as plainly, the
  nine kinds of attack a host snapshot deliberately says nothing about and why.
  It is written into `COVERAGE.md` by `tools\New-CoverageDoc.ps1` and summarized
  in the README; the regression refuses a row that names a check that is not in
  the catalog.
- A **Protection against recent attacks** panel in the report's dashboard, from
  that mapping (`Get-RecentAttackCoverage`): per vector, the hosts a check of it
  reports something on, the hosts where none of its checks could be judged, and
  the rest, each opening on what the vector needs, the checks that fired and the
  ones that could not be judged. A check that does not apply to a host's role is
  left out for that host, and a check the policy turned off or that was not
  evaluated counts as not judged, never as clean. The panel says in as many
  words that "exposed" is the condition and not proof the attack happened, and
  that "nothing found" is not a guarantee. The JSON Lines host summary carries
  `recent_attacks_exposed`, `recent_attacks_judged` and `recent_attacks_total`,
  and the report's summary block a `recentAttacks` object per host.
- Collector: `network.portProxy`, `boot.winRe` (read from `ReAgent.xml`, no
  `reagentc` call), `loadPoints.runDialog`, `loadPoints.officeTrustedLocations`,
  `hardening.browserSecurity`, `hardening.windowsUpdateSource` and
  `hardening.ciPolicies` (the file names a code integrity policy mentions, read
  from the `.cip` bytes, never the policy itself). All read-only.
- Fix scripts for six checks that had none: `credssp_encryption_oracle_weak`,
  `wpad_not_disabled`, `smb_encryption_off`, `ldap_server_signing_off` (signing
  and channel binding), `webclient_webdav_enabled` and
  `print_spooler_no_printers`. `lsa_not_protected` deliberately keeps none: the
  value the benchmark asks for (`RunAsPPL = 1`) sets a UEFI variable, so a
  rollback file cannot undo it, and it stays in the Strict remediation profile
  where it is printed as NOT REVERSIBLE.
- The window offers to open the report when it is final: after the AI question
  when no AI step runs, and from the AI step itself once its section is written,
  in the same dialog as the AI question. The guided menu already asked.
- `-DormantAccountDays` sets how long an enabled local account may go unused.
### Fixed
- `local_account_dormant` judged an account with no recorded last logon by the
  age of its password, which made the account in daily use on a Windows 11 Home
  machine (where `Get-LocalUser` leaves `LastLogon` empty for an account that
  signs in with a Microsoft account or Hello) look dormant. Found by running the
  collector on a real host before the release. Now only an account whose last
  logon the host actually recorded is judged, and a host that records none for
  any enabled local account lists the check as not evaluated.
- The collector read the NetBIOS setting of every adapter into an empty
  variable (`$a` instead of `$nic` in the `network` section), so
  `netbios_enabled` could never fire on a real host: the adapter name was empty
  and `tcpipNetbiosOptions` null, which the check reads as "not collected". The
  synthetic snapshots set the field by hand, which is why the regression never
  saw it.
### Security
- Everything new that can reach the AI prompt is tokenized before anything is
  sent: both ends of a port forwarding rule, the addresses and UNC paths inside
  a Run dialog command (the command itself stays readable, so the model still
  sees that it was mshta or PowerShell), the trusted location and the user whose
  list it is, the WSUS server, and the author of a task that is reported for
  sitting among Windows' own - that one only when it is not Microsoft or a
  resource string, so the word "Microsoft" is not rewritten everywhere else.

## [2.8] - 2026-11-13
### Security
- A snapshot is a file from a host that may itself be compromised, and what it
  says about its own size is no longer taken on trust. `Read-SnapshotText`
  refuses a file larger than 256 MB before reading it, and `Read-ZipSnapshot`
  reads the JSON inside a zip in pieces with the same bound instead of
  `ReadToEnd`, so a small archive that expands to gigabytes is refused by name
  rather than taking the analyzer's memory with it. A real snapshot of a busy
  server, STIG rules and all, is a few tens of megabytes: these are sanity
  bounds, not performance limits.
- `Unprotect-SnapshotBytes` bounds the PBKDF2 iteration count it reads from an
  `.hbx` header (10000 to 5000000) before deriving the key. That count sits in
  a header nothing has authenticated yet and it drives the derivation that runs
  *before* the HMAC can say whether the file is genuine, so a crafted file
  claiming two billion iterations would have spent minutes of CPU on a snapshot
  that was never authentic. The format itself is unchanged: the collector still
  writes 600000 (PBKDF2-SHA256) or 1300000 (the SHA-1 fallback), and
  `Protect-SnapshotBytes` and `Unprotect-SnapshotBytes` stay in step.
- The addresses in `HOSTBADGER_GEMINI_BASEURL` and the nine `HOSTBADGER_*_URL`
  test hooks are now checked before they are used (`Resolve-HbUri` in
  `lib\AI.ps1`): an address set in the environment replaces a shipped one only
  when it is https, or http on this machine (the regression's local listener).
  These variables are read at run time, so the list of addresses the safety
  review finds in the source was not the whole story: without this rule one
  variable, which anything running as this user can set, was enough to send a
  prompt - or the Gemini key, which travels in a header - anywhere. A refused
  address makes no request at all and never falls back to the shipped one, so a
  prompt meant for an internal gateway is not quietly sent to Google instead.
  The effective address is printed whenever a variable overrides a shipped one,
  so the run log says where the data went.

## [2.7] - 2026-11-12
### Added
- `data\stig-catalog.json` now records, per product, the PowerSTIG file and the
  DISA STIG version and release it was built from (`V2R7`), and the date of the
  build. The release was written by hand in three places before (the dashboard
  labels in `lib\Checks.ps1`, the table in `tools\New-CoverageDoc.ps1`, the file
  names in the converter) and could drift from the rules actually shipped; now
  the report, the Results tab and `COVERAGE.md` all read it from the catalog, and
  the regression fails if any of them names a release the catalog was not built
  from, or if the catalog and `tools\Convert-PowerStigData.ps1` disagree about
  which files HostBadger ships. The CIS benchmark versions in `COVERAGE.md` come
  from `data\cis-map.json` the same way, and the ASD Essential Eight model
  release is now one value (`$script:E8ModelVersion`). A catalog from an earlier
  release still loads: it simply names no release.
- `tools\Test-CatalogVersions.ps1`: a developer tool for a release that says
  whether a newer DISA STIG or CIS benchmark sits in your local PowerSTIG or
  ansible-lockdown clones, and whether the shipped catalogs still match the
  converters. Like the other tools it reads local files only and downloads
  nothing, and nothing in a run or a report depends on it: which framework
  release HostBadger ships is a maintainer's decision, not a host finding.

### Fixed
- `powershell_v2_enabled` no longer promises a downgrade attack that the host
  cannot run. `powershell -Version 2` runs on the .NET 2.0 CLR (v2.0.50727,
  installed with the `NetFx3` optional feature): where that is missing the engine
  does not start at all ("The version v2.0.50727 of the .NET Framework is not
  installed"), so there is no way to escape AMSI, script block logging or
  Constrained Language Mode through it. The collector records `v2ClrFile` (the
  presence of `mscorwks.dll`, read-only) and the finding is Low, saying the
  engine cannot start, instead of Medium. The feature is still reported, because
  it is still installed and the Essential Eight still wants it removed, and a
  snapshot from an older collector keeps Medium.
- `always_install_elevated` no longer reports a privilege escalation that needs a
  second policy nobody set. Windows Installer installs a package with SYSTEM
  rights only when `AlwaysInstallElevated` is 1 in the machine policy **and** in
  the user's own policy; the machine value alone installs nothing elevated. The
  collector now reads the per-user policy from the loaded profiles
  (`alwaysInstallElevatedUsers`, `alwaysInstallElevatedUserHives`), and the
  finding is High only when a profile has it too (naming the users), Medium when
  the machine policy is alone or no profile could be read. It stays a finding
  either way: CIS and the STIG expect 0, and the user half can arrive with the
  next policy refresh.
- The AI step on a report already written (`-AiReport`) asked for the password of
  any encrypted snapshot that happened to sit in the snapshot folder, an older
  collection of the same host included, although it only needs the snapshot of
  the collection the report was made from. In the window, whose runspace has no
  host to ask, the question made the whole step fail ("a command that prompts
  the user failed"), send and dry run alike; at a console it asked for a password
  nobody needed. The analyzer now keeps only the snapshots of the host **and**
  the minute the report names before looking at encryption, so an older `.hbx` is
  simply skipped, and the window's own check for "type the password first" asks
  the same question instead of refusing on any `.hbx` named after a host of the
  report. A name without a collection time in it is still opened, since only its
  content can tell.
- The LSA package findings of `persistence_registry_hijack` said that every
  package "sees the passwords typed at logon". A notification package is a
  password filter: it is handed a new password in clear when one is *changed*,
  and only if it exports `InitializeChangeNotify` - LSASS loads one that does not
  and drops it again. The collector records `changeNotify` for notification
  packages (the export table is parsed, the DLL is never loaded) and each finding
  now says what the package actually sees, a notification package without that
  entry point being reported a step lower (its code still runs inside LSASS, but
  it sees no password). Security and authentication packages are described as
  taking part in authentication.

## [2.6] - 2026-11-11
### Fixed
- `persistence_credential_capture` no longer accuses every third-party network
  provider of stealing logon credentials. A provider is handed the user name and
  password at interactive logon only if it registers `NPLogonNotify` (the NPPSpy
  technique); one that merely maps network drives (WinFsp, `webclient`, `p9np`,
  and similar file-system tools) exports no such entry point and never sees a
  credential. The collector now reads the provider DLL's export table (read-only,
  the DLL is never loaded) and records `logonNotify`; the check reports a provider
  only when it registers `NPLogonNotify`, or when the DLL's exports could not be
  read (then the finding says the risk is unconfirmed). Previously any
  non-Microsoft provider was reported as capturing passwords, a false positive on
  legitimate drive-mapping tools.

## [2.5] - 2026-11-09
### Added
- `-ExploitsOnline` / `-ExploitFile`: for the CVEs `software_cve` already finds
  by installed version, note whether a ready Metasploit module or an Exploit-DB
  entry exists, so the exploited ones are patched first. A prioritization signal
  like KEV and EPSS, kept as references only (the module name and the Exploit-DB
  id, never exploit code); a ready Metasploit exploit module raises the finding
  to High. The two reference lists are downloaded whole (the Metasploit module
  metadata from raw.githubusercontent.com, BSD-3, and the Exploit-DB index from
  gitlab.com, GPLv2 data), the same whatever the hosts have, so the requests
  reveal nothing; the reduced copy is kept next to the report
  (`<report>_exploits.json`). Offered in the guided menu, the window and the
  global settings.
- Every finding whose check has a well-known offensive-tool association now
  carries the **tools attackers use** against it (Responder, Mimikatz, Impacket,
  NetExec, PowerUp...), shown under the check in the report, in the `Tools` CSV
  column and the `tools` JSON Lines field: threat-informed context for
  defenders to expect and detect, references only.

## [2.4] - 2026-11-06
### Added
- Window: after **Analyze** a question offers the AI summary (send to Gemini,
  dry run, not now) on the analysis just made. Settings can turn it off, and
  it stays quiet when the report has no findings.
- `-AiReport <report.html>` runs only the AI step on a report already written,
  with `-Snapshot` reaching its snapshots: the findings and scores are read
  back from the report and its CSV, the prompt is the one the analysis would
  write, and the AI section is added to that report (an earlier one is
  replaced). The snapshots are still needed, as they were collected then:
  their names are what the prompt replaces with tokens, so without them
  nothing is written or sent.
- Window: Settings can check for updates each time the window opens (off by
  default). It is the same check as the button, and it installs nothing.
- Named pipes (`-NamedPipes`): the collector now records the process that
  exposes each writable pipe (name, PID and path), through one read-only
  P/Invoke of `GetNamedPipeServerProcessId` (kernel32). The
  `named_pipe_writable_by_everyone` finding names it ("Exposed by X (path)"),
  which turns a bare pipe name into an actionable lead. The server process and
  path are pseudonymized before anything reaches the AI step. The safety review
  allows this one compiled-C# P/Invoke in the collector only and still rejects
  any other `Add-Type -MemberDefinition`/`-TypeDefinition` or `DllImport`.

### Changed
- Window: with no analysis in memory the AI buttons ask which existing report
  to use, through `-AiReport`.
- Window: the header buttons are all the same size, in one aligned row.
- Report summary block: `comparison.newItems` and `comparison.resolved[].type`.

### Fixed
- Window: the AI buttons no longer analyze again (and download the catalogs
  again) when the window was reopened, after a send, or after a send that
  failed. The analysis now stays in memory until the next analysis.
- `kev_software_match`: a CISA KEV entry whose product is only the name of a
  vendor with many products (CVE-2026-42897, an Exchange Server flaw listed as
  product "Microsoft") no longer matches everything of that vendor. The
  product now comes from the vulnerability title, so it matches Exchange only.

## [2.3] - 2026-10-30
### Changed
- Remediation profile *Essential* now changes nothing the user sees or does.
  The fixes of the findings that would (CTRL+ALT+DEL required, last user name
  hidden at logon, screen lock after inactivity, UAC turned on or prompting
  more, AutoPlay off, scripts opened as text, fewer cached logons, network
  passwords no longer saved, firewall notifications off, PowerShell
  transcripts in Documents, RDP password prompt and drive redirection) are
  listed in the script as left out and applied from *Recommended* on. Game
  recording, the Xbox services, SSDP/UPnP discovery, media sharing and online
  speech recognition moved from Essential to Recommended.
- `credential_guard_off` is not evaluated on Windows Home, which has no
  Credential Guard (Enterprise and Education only): the score of a Home PC no
  longer counts a gap its edition cannot close. Still judged on Pro.
- Window: the Results tab shows the number of findings of the last report as
  soon as the window opens, not only after the tab was clicked.
- Catalogs: a kept copy over a week old is no longer used by default. In the
  guided menu Enter downloads a fresh one (U still uses the kept copy), the
  window selects **Download now** for it, and the default mode of every
  catalog in the global settings (menu 8, window Settings) is now *auto*: the
  kept copy if it is at most a week old, else a download. *Kept* (whatever its
  age) is still there for who wants it. Settings saved by earlier versions had
  *kept* as their default, so their *kept* is read as *auto*.
- Window: the status line follows the step the run is at (*Downloading the
  CISA KEV catalog*, *Reading snapshots*, *Analyzing host 2 of 5*, *Building
  the HTML report*, *Collecting services*...) instead of saying *Analyzing* or
  *Collecting* for the whole run. These are the steps the console spinner
  already shows.
- Score: the Low checks add 10 to the penalty at most (they added 1 each), so
  a host with many minor gaps and few serious ones is no longer graded like a
  weak one. Scores rise where more than ten Low checks fired: a score history
  shows a step at the first 2.3 run.
- Window and guided menu: fixing this machine with debloat and telemetry only
  (*No fix of the findings* in the window, choice D of menu 6) no longer
  collects and analyzes it: those settings depend only on its role, so the
  script is written at once and previewed. In the window the question that
  follows the preview is now a panel in the Fix tab (*Apply N change(s)* /
  *Don't apply*), not a dialog, so the preview in the log can be read and
  scrolled before answering; starting any other step withdraws it.
- A cleaner look, same layout and fields. Window: secondary buttons drawn as
  outlines, Stop and Fix this machine in red, flat buttons that press down and
  grey out when disabled, slim scroll bars, the fix levels as option cards,
  the warning about changing this machine in a red callout, and progress bars
  that keep their place when idle. Guided menu: a framed banner, the options in
  three groups (collect and analyze, fix this machine, tools) with the keys
  highlighted, the account the menu runs as, and clearer step headers.

### Added
- Window: **Stop**, next to Analyze and to Fix this machine, stops the step
  that is running (a download, a collection, an analysis); what would have
  followed it (the analysis after a collection, the fix preview) is not run.
  Stopping fixes while they are applied asks first, as closing the window
  does.
- Window: collecting this machine without administrator rights opens a
  warning first (the checks that need them come out not evaluated): restart
  as administrator, go on anyway, or cancel.
- Window: **File...** buttons for the exceptions file, the policy file and the
  earlier CSV to compare with (Your organization).
- Window: the option that saves a fix script per host with each analysis moved
  from the Fix tab to Report, in the Analyze tab, as **Also save a fix script
  for each host** (with the changes chosen in the Fix tab; nothing applied).
  The policy file has a tooltip saying what it is.
- 32 checks (213 in all), on what attackers leave behind and few audits read.
  Collector sections `loadPoints`, `tamper`, `localGroups`, `shares` and `dns`, and
  new `hardening` fields; a snapshot from an older collector lists the checks
  as not evaluated.
  - Persistence: `persistence_credential_capture` (network providers that get
    every logon password, NPPSpy; credential providers and filters not signed
    by Microsoft), `persistence_dll_load_point` (AppCertDlls, Session Manager
    BootExecute / SetupExecute / Execute, time providers, print processors, a
    machine-wide .NET profiler, the AeDebug crash debugger),
    `persistence_service_hook` (a ServiceDll outside System32, a recovery
    command), `service_hidden` (deny entries that hide a service, a service key
    the service manager does not list), `scheduled_task_hidden` (Tarrask: no SD
    value while the task XML is still there; Index 0 and keys of removed tasks
    are not reported, Windows upgrades leave many), `persistence_logon_script`
    (local Group Policy scripts,
    UserInitMprLogonScript), `persistence_powershell_profile` (all-users
    profiles, High when users can write them), `persistence_office_hooks`
    (Office test key, Outlook home pages, XLL add-ins),
    `persistence_ssh_authorized_keys` (counted, never read),
    `persistence_bits_job` (a notification command line),
    `accessibility_binary_replaced` (Sticky Keys and the other logon screen
    tools compared by their version resource, since a copy of cmd.exe keeps
    Microsoft's signature), `autostart_suspicious_command` (encoded or
    downloading commands in services, tasks, Run keys, WMI consumers and IFEO;
    a hidden window alone does not count, Windows' own tasks use it) and
    `autostart_target_missing` (a service, task or Run key whose missing
    program users may create).
  - Accounts and groups: `local_account_rid_hijack` (the F value of the SAM
    only, read as SYSTEM; never the hashes), `local_account_hidden_name`
    (names ending in $), `local_privileged_group_member` (Backup, Print,
    Server, Account Operators, Hyper-V Administrators; the remote access
    groups when everyone is in them).
  - Evasion: `event_logging_suppressed` (MiniNt, Event Log service disabled,
    EventLog-* and Defender autologgers off, the security auditing provider
    off), `boot_integrity_weakened` (TESTSIGNING, DISABLE_INTEGRITY_CHECKS,
    DEBUG, DEP off), `hosts_file_redirect` (update, Defender, SmartScreen and
    EDR names), `winhttp_proxy_set`, `trusted_publisher_added`.
  - Settings: `credssp_encryption_oracle_weak` (CIS 18.9.4.1),
    `credential_delegation_any_server`, `winrm_trusted_hosts_any`,
    `remote_session_takeover` (shadowing without consent, CIS 18.9.35.1 and
    18.9.35.2), `dsrm_network_logon` (domain controllers),
    `sudo_inline_enabled`, `developer_mode_enabled`,
    `recall_snapshots_enabled`.
  - Network: `share_writable_by_everyone` (share permissions and NTFS both),
    `dns_cleartext_resolver` (a public resolver used without DNS over HTTPS,
    or the DoH policy prohibiting it, CIS 18.6.4.1; internal resolvers are not
    judged; the DoH template, which can name a personal profile, is not kept).
- Collector: `Get-BitsTransfer -AllUsers` (read only) for the BITS jobs.
  `Get-AuthenticodeSignature` also names the signer of network and credential
  providers, AppCertDlls, time providers, print processors, ServiceDlls, the
  .NET profiler, the crash debugger and the logon screen tools.
- AI step: the names the new sections carry (shares, BITS jobs and owners,
  group members, providers, logon script paths, Outlook home pages, the
  WinHTTP proxy, trusted publishers) are tokenized.
- 10 checks on smaller doors (223 checks in all), from a new collector section
  `surface` and two new `defender` fields:
  - `print_spooler_no_printers`: the spooler running on a member server with
    no printer but the virtual ones Windows installs.
  - `wsl_distribution_installed` (Low, Medium on servers) and
    `client_hypervisor_enabled` (Hyper-V or Windows Sandbox on a
    workstation): code there is out of the host EDR's sight.
  - `named_pipe_writable_by_everyone`: a vendor pipe that Everyone,
    anonymous, authenticated or local users may write to (Medium with
    anonymous); Windows' own RPC pipes are left out. Read only when the
    collector runs with the new `-NamedPipes` (in the window: *Read named pipe
    permissions* under This machine), since opening a pipe takes one
    of its instances for a moment; without it the check is off, not "not
    evaluated".
  - `office_addin_unsigned`: a COM add-in whose DLL has no valid signature
    (High from a user folder), or a VSTO add-in from a web address.
  - `credential_manager_saved`: Credential Manager files per profile, counted
    and never opened (more than 10 on a workstation, any on a server).
  - `defender_asr_exclusion_broad`: exclusions from all ASR rules or from one
    (High for a user-writable folder, a drive, a wildcard or a script host).
  - `shadow_copies_disabled`: the Volume Shadow Copy service disabled, or
    System Restore turned off by policy on a workstation.
  - `windows_hello_software_keys`: a Hello PIN or Hello for Business without
    a working TPM.
  - `firewall_inbound_user_program`: inbound allow rules for a program in a
    user folder (Medium on the Public profile from any address), one finding
    per program.
  The AI step tokenizes the new names (WSL distributions, add-ins, pipes,
  programs, ASR exclusions).
- README: "How it compares" gains rows for the Italian NIS2 rules (ACN basic
  measures), the Essential Eight, MITRE ATT&CK, signs of persistence and
  tampering, fleet checks and the interface.

### Fixed
- The banner of the analyzer and of the guided menu still said v2.2.
- Global settings: the browser extensions catalog was missing from the menu's
  defaults, so its saved mode was never read.

## [2.2] - 2026-10-28
### Changed
- Window: **Search missing updates** moved to the Catalogs card, next to the
  other choices that reach the network (it stays greyed out when analyzing
  snapshots already collected). The certificate for an encrypted snapshot has a
  **File...** button and a line saying what goes there (the public .cer of
  whoever opens the snapshot, or a thumbprint in the store).

### Fixed
- Window: the three Encryption choices (None, Password, Certificate) could all
  stay selected at once, since each sat in its own panel; they are one group
  now, as are the Settings ones.

## [2.1] - 2026-10-26
### Added
- `-History <file>`: the score of every run, one CSV line per host and
  snapshot (a snapshot analyzed again replaces its line; each host keeps its
  newest 100). The Hosts table of the report gets a Trend column (the score
  over the runs and the change since the previous snapshot), the JSON Lines
  host summary `score_previous`, `score_previous_collected`, `score_change`
  and `score_history_points`, the report's summary block a `trend` per host.
  The guided menu and the window keep `hostbadger-history.csv` next to their
  reports; the window shows the change in its overview, the scores of the last
  runs of one host and the file in Outputs.
- `-Threads`: from 16 hosts the hosts are analyzed several at once (up to 4 by
  default, one runspace each with its own copy of the checks), on Windows
  PowerShell 5.1 and PowerShell 7; `-Threads 1` analyzes one at a time. The
  findings, CSV and JSON Lines are the same either way.
- Window: the fix choices and **Fix this machine** have their own tab, **Fix**,
  with the progress and the log of the run on the right.
- Window: **Fix this machine** uses again a collection of this machine made in
  the window less than 30 minutes before with the same collection options (and
  its analysis when the fix and analysis choices have not changed) instead of
  collecting it again; the preview still reads every setting on the machine.
  The warning before applying says that only Yes applies and that No, already
  selected, is what Enter answers.
- 11 checks (181 in all), from a comparison with the settings that Harden
  Windows Security applies, kept where a host can show a defect:
  `exploit_protection_off` (DEP, bottom-up or high-entropy ASLR, Control Flow
  Guard or heap termination off for the whole machine, read with
  `Get-ProcessMitigation -System`), `vbs_policy_gaps` (CIS 18.9.5.4/6/7: UEFI
  memory attributes table, System Guard Secure Launch, kernel shadow stacks),
  `defender_threat_action_allow` (a threat level or per-threat overrides set to
  Allow or No action), `defender_network_blocks_off` (brute-force and remote
  encryption protection not blocking), `phishing_protection_off` (Enhanced
  Phishing Protection, CIS 18.10.75.1.x, Windows 11 22H2 and later),
  `ntlm_audit_off` (CIS 2.3.11.11/12), `amsi_provider_signing_off` (AMSI
  FeatureBits without 0x2), `uac_admin_protection_off` (Administrator
  protection, Windows 11 build 26100 and later), `bitlocker_unlock_exposure`
  (standby and machine lockout threshold with BitLocker on, CIS 18.9.33.6.3/4
  and 2.3.7.3), `smb_encryption_off` (servers and domain controllers) and
  `os_hardening_extras` (svchost mitigation options, LMHOSTS, smart multi-homed
  name resolution, user information on the locked screen, Kerberos armoring on
  domain members). Snapshots from an older collector list them as not
  evaluated.
- `defender_protection_features_off` also reports archive scanning and network
  file scanning turned off; `schannel_legacy_crypto_enabled` also reports a
  legacy protocol offered by default (`DisabledByDefault = 0`) and weak suites
  (NULL, EXPORT, DES, 3DES, RC4, MD5) in the cipher suite order policy.
- Collector: the new values above (`defender`, `network.smbServerEncryptData`,
  `hardening`), and `Get-ProcessMitigation` in the safety review's read-only
  list.

### Changed
- Scores, the fleet findings, the per-host reports and fix scripts, the JSON
  Lines host summaries, the report's Hosts table and the AI host table index
  the findings by host once instead of going through all of them for every
  host: on 200 hosts the scores went from 10 seconds to a quarter of a second.
- The fleet checks go through the hosts in name order: on PowerShell 7 a
  hashtable comes back in a different order in every process, so two runs on
  the same snapshots could list the fleet findings in a different order.

## [2.0] - 2026-10-23
### Added
- `Start-HostBadgerGui.ps1`: HostBadger in a window, in the style of the
  report, with a badger icon on the taskbar. One page: this machine (collected, then analyzed, with one button)
  or snapshots already collected (the newest is proposed; a folder for a
  fleet), the safety review, then the AI dry run or the send to Gemini
  without analyzing again. The log runs on the right, under links to what the
  last run wrote (report, per-host reports, run log, CSV, JSON Lines, fix
  scripts, AI prompt, snapshot, settings file). Catalogs propose the newest
  kept copy, else the copy HostBadger ships. "Fix what the analysis finds"
  switches the fix section on: a level (only the findings, Essential,
  Recommended, Strict, or nothing but the two options) plus two independent
  options, "Debloat" and "Disable telemetry". On this machine the fix script
  is then previewed and, after a warning with the number of changes (and of
  those NOT REVERSIBLE), applied as administrator with a System Restore point
  and a rollback file; snapshots of other hosts only get their scripts.
  Settings (the global settings of menu 8): folders, Gemini model and
  attempts, catalog modes, encryption, and the Gemini and NVD keys, kept for
  the window or, when asked, as environment variables of the Windows account
  (never in the settings file). Each run saves the choices of the form in
  the same file, so the window opens as it was left. "Check for updates"
  compares a git clone with `origin/main` and offers
  `git pull --ff-only origin main`; outside a clone it reads the version on
  GitHub. The AI buttons work on the last report or on an earlier one
  ("Other report..."): for a report of an earlier session the snapshot is
  analyzed again in the same run and that report rewritten with the AI
  section.
- Remediation profiles, more privacy and telemetry settings (121 items):
  online speech recognition, feedback notifications and diagnostic log
  collection (Essential, CIS L1); Delivery Optimization limited to the local
  network (Recommended, CIS 18.10.16.1, at most); online tips, File Explorer
  cloud recommendations, message sync, news and interests, Push To Install,
  cloud search, search highlights, Windows Ink suggested apps, handwriting
  error reports, Windows Error Reporting and activity upload (Strict, CIS L2);
  the DiagTrack service, the Retail Demo and Windows Insider services, Windows
  Fax and Scan and the Work Folders client (Strict).
- `-RemediationDebloat` (and "Debloat" in the window and the guided menu) now
  also disables or removes the unused consumer services and components, not
  only the apps: Xbox services, Windows Media Player sharing, Maps, Retail
  Demo, Windows Insider, PushToInstall, Windows Fax and Scan, Work Folders,
  Steps Recorder and Math Recognizer (`debloat: true` in
  `data\remediation-profiles.json`). Bluetooth, location and WSL stay in
  Strict only: they are a choice.
- Two new kinds of profile item: `task` (a scheduled task disabled, enabled
  again by the rollback: the Customer Experience Improvement Program, disk
  diagnostic, Compatibility Appraiser, ProgramDataUpdater, Feedback and Family
  Safety tasks) and `capability` (an optional Windows capability removed, added
  back from Windows Update by the rollback: Steps Recorder, Math Recognizer).
- More preinstalled apps known to `bloatware_installed` and to the debloat
  step: Quick Assist (abused in tech-support scams), Copilot, the new Outlook,
  personal Teams (not the work client), Phone Link, Power Automate, Get Help,
  People, Maps, To Do, the 3D apps, more Bing apps, Microsoft extras (Sway,
  Power BI, Network Speed Test, Messaging, Wallet, Mobile Plans), Minecraft
  and other preinstalled games, common third-party apps (Adobe Photoshop
  Express, Amazon, Duolingo, Flipboard, LinkedIn, Shazam, WinZip, PicsArt),
  and the Dell and Samsung extras (never their update or settings tools).
- The window has two tabs, Analyze and **Results**. Results shows the
  findings of the last report (or of an earlier one) from the CSV next to it:
  the categories with their counts and the colour of their worst finding, a
  table sorted by severity, and the details of the finding chosen (what was
  found, the value on the host and the one expected, why it matters, how an
  attacker uses it, how to fix it, CIS rule, MITRE ATT&CK, the fix script of
  the host). Filters: host, search (Ctrl+F), severity, CIS-based and DISA
  STIG. It opens by itself after an analysis, on an **Overview**: a score
  badge (the lowest host, or the one chosen), the hosts with score and grade,
  findings by severity and checks not evaluated, the details of one host (OS,
  EDR, programs, missing-updates source, why each check was not evaluated),
  CIS-based and STIG pass rates, Essential Eight maturity, NIS2 ACN measures,
  the comparison with an earlier run, accepted exceptions, fix scripts and the
  AI summary.
- The HTML report carries those figures as a JSON block
  (`<script type="application/json" id="hostbadger-summary">`, never run by
  the browser), so the window reads them from any report written from now on.
- Window: **Fix this machine** is its own button, next to Analyze, usable
  whatever source is chosen; Analyze never changes anything, and "Write the
  fix scripts with each analysis" writes one script per host for the other
  hosts. Without administrator rights it offers to restart as administrator.
- Three checks (170): `printer_drivers_by_users` (CIS 2.3.4.1, AddPrinterDrivers
  = 0) and `network_credentials_stored` (CIS 2.3.10.4, DisableDomainCreds = 0),
  both judged only when the value is set and both with a fix script, and
  `controlled_folder_access_off` (Defender Controlled Folder Access off or
  auditing, workstations, Low; not judged when Defender is passive). The
  collector reads AddPrinterDrivers, DisableDomainCreds and
  EnableControlledFolderAccess.
- Remediation profiles (146 items): Recommended stops saving network passwords (CIS
  2.3.10.4); Strict adds only administrators installing printer drivers (CIS
  2.3.4.1), Controlled Folder Access, no DLLs loaded from a network current
  folder (CWDIllegalInDllSearch = 2), strong cryptography for .NET Framework 4,
  no 8.3 short names, outbound blocks for cmstp, msiexec, rundll32 and
  powershell_ise, .wsc, .scr, .chm, .iqy and .slk files opened as text, Chrome
  site isolation, no going past certificate errors in Edge, and in privacy the
  activity history, settings sync, web results in Windows Search and the
  Firefox default browser agent turned off. Debloat lists HP's promotional
  apps (JumpStart, WorkWell, QuickDrop).
- Window and report summary: DISA STIG compliance by product (per host in
  the summary JSON, `stig`), shown in the overview for one host or all.

### Changed
- The browser extensions catalog is called "Malicious browser extensions" in
  the guided menu.
- The window adds what a run prints to the log once per refresh instead of
  line by line (an analysis with the STIG rules prints thousands of lines),
  fits the work area of a small screen, and wraps the encryption choices and
  the missing-updates label instead of cutting them at the edge of the card.

### Fixed
- `-PerHost` with a single host wrote a second report identical to the main
  one. It now writes the per-host reports only when there are two hosts or
  more.
- Window: a snapshot encrypted with a certificate was refused with "type their
  password first"; only a password-encrypted one needs a password now. The AI
  buttons on an earlier report asked nothing for a password-encrypted
  snapshot, and the analysis failed on the password prompt the window cannot
  show.
- Window: a report name typed without `.html` made the JSON Lines file the
  same file as the report; `.html` is added.
- Window: closing it while a step ran stopped the step without a word, the
  fixes halfway included; it now asks first.
- Window: "Show the DISA STIG findings" stayed editable at the start when the
  STIG rules were off in the saved settings.
- Window: Restart as administrator opened the new window in System32
  (`-Verb RunAs` ignores the working folder), where it found neither the
  settings nor the kept catalogs: the catalogs fell back to "Not used". The
  folder now goes as `-StartIn`, as in the guided menu, and the choices of
  the form are saved before the restart.
- Window: "One report per host" was greyed out unless a folder was chosen.
  It is always available: the analysis writes the per-host reports only when
  there are two hosts or more.

## [1.8] - 2026-10-23
### Added
- Remediation profiles. `-RemediationProfile Essential | Recommended |
  Strict` (with `-OutRemediation`) adds a fixed list of settings to every
  per-host fix script, on top of the fixes of the findings; the guided menu
  asks for it in "Remediate this machine" (menu 6) and keeps a default in the
  global settings (menu 8). The tiers nest. Essential: CIS Level 1 and
  Essential Eight Maturity Level One settings safe on any machine (consumer
  experiences and Remote Assistance off, required diagnostic data only, Xbox,
  SSDP, UPnP and other unused services disabled, Internet Explorer 11
  removed). Recommended: the rest of CIS Level 1 that fits a managed machine
  and Essential Eight Maturity Level Two (the 13 CIS attack surface reduction
  rules in block mode, Cortana and widgets off, SSH server, hotspot, IIS and
  FTP services disabled on workstations). Strict: CIS Level 2, Essential
  Eight Maturity Level Three (LSA protection, .NET 3.5 and PowerShell 2.0
  removed) and opinionated hardening (three more ASR rules, outbound
  firewall rules for certutil, mshta, wscript, cscript, regsvr32, wmic,
  bitsadmin and hh, script files opened as text, Windows Script Host off),
  and the removal of preinstalled apps. Each setting quotes its CIS rule or
  Essential Eight requirement (`data\remediation-profiles.json`, rule numbers
  and values from the ansible-lockdown Windows-11-CIS role), is filtered by
  the host's role, and is read before it is changed. Left out on purpose:
  services whose loss breaks a core function (Print Spooler, Server, Remote
  Desktop, WinRM, push notifications) and the virtualization-based security
  settings that set a UEFI lock.
- `-RemediationDebloat`: the removal of the preinstalled apps on its own,
  with or without a profile (menu 6 keeps asking per group of apps).
- `-RemediationPrivacy`: the privacy and telemetry settings of every tier,
  with or without a profile. Menu 6 and menu 8 offer "[D]ebloat and
  telemetry only" (this, `-RemediationDebloat` and `-RemediationOnlyProfile`,
  which leaves the safe fixes of the findings out: nothing but privacy,
  telemetry and apps).
- Menu 6 lists the preinstalled apps found on the machine, and only those;
  Enter removes them all, C asks group by group, N keeps them. With Strict
  or debloat and telemetry the list comes straight after the fixes (the
  script leaves the apps to the menu: `-RemediationNoApps`); otherwise it is
  offered as before.
- Menu 6 and menu 7 propose a restart at the end: typing YES restarts the
  machine at once, Enter leaves it for later.
- Menu 7 says what each run did (profile, finding fixes, profile settings,
  apps removed); menu 6 writes the profile chosen in `run.json` in the run
  folder.
- The fix scripts offer a System Restore point before `-Apply` changes
  anything (asked at a console; `-RestorePoint` makes one without asking, for
  a run through an RMM or EDR job; `-NoRestorePoint` skips it). Without a
  console and without either switch they say so and go on, so an unattended
  run never waits for an answer. Menu 6 still makes its own and passes
  `-NoRestorePoint`. When Windows cannot make one, the script and menu 6
  name the disabled service it needs (Volume Shadow Copy `VSS` or its
  provider `swprv`) and how to put it back.
- `system_path_writable` (High): a folder of the machine PATH that
  non-administrators can write, or that does not exist and that they can
  create (an uninstalled program often leaves its entry, and Authenticated
  Users may create folders at the root of C:). Every process searches the
  PATH, services running as SYSTEM included, so a planted DLL runs as SYSTEM
  (CWE-427). Medium when only one non-admin account can write it.
- `program_dir_writable` (Medium): a program installed for all users in a
  folder non-administrators can write, typically outside Program Files
  (C:\Python39 inherits the right of Authenticated Users to change files).
  Windows looks for a program's DLLs in its own folder first. A folder
  already reported as a PATH folder or as the folder of a service, task or
  autorun program is not reported twice.
- Organization policy, `-PolicyFile policy.json` (menu 8 keeps one, and the
  settings shown before each analysis can change it): the checks your
  organization turns off, each with an optional reason (`*` patterns work,
  such as `stig_*`). They are not run, do not count in the score or in the
  CIS and Essential Eight panels (a requirement judged only by a check turned
  off is not shown as met), are not "not evaluated", and the report lists
  them with the policy's name and the reason. A name that matches no check
  stops the run. JSON Lines: `policy_disabled_checks` in the host summary.
  Example: `examples\policy.example.json`.
- Collector section `writablePaths` (Get-Acl only): the machine PATH folders
  with who may create files in them, and the install folders of the programs
  that someone besides the administrators may write. The AI pseudonymizer
  tokenizes those folders and program names.
- Changes that the rollback file cannot undo (an app removed, LSA protection
  with its UEFI lock) are marked NOT REVERSIBLE in the preview and counted in
  the summary; the menu points to the System Restore point for them.
- Browser extensions. The collector reads the extensions of Chrome, Edge,
  Brave, Vivaldi, Chromium and Firefox in every user profile (new
  `browserExtensions` section: id, name, version, enabled, source,
  permissions, content scripts), read only. Four new checks:
  `browser_extension_malicious` (removed from the store as malware, spyware or
  adware, or documented as malicious; severity from the reason, Low when
  switched off everywhere), `browser_extension_sideloaded` (developer mode, a
  file outside a store, unsigned), `browser_extension_not_allowed` (with the
  new `-AllowedExtensions`, ids or names with wildcards; extensions pushed by
  policy count as approved) and `browser_extension_broad_access` (every site,
  without a list; Low, to verify). 167 checks.
- `data\malicious-extensions.json`: the malicious_extension_sentry list
  (malext.io, CC BY 4.0) and Wladimir Palant's list (CC0), rebuilt by
  `tools\Convert-MaliciousExtensions.ps1`. `-ExtensionsOnline` downloads the
  current store list (raw.githubusercontent.com) and keeps a copy next to the
  report; `-ExtensionsFile` reuses it or a CSV you downloaded. The guided menu
  asks for it like the other catalogs, and keeps the allowed extensions in the
  global settings.
- NIS2 in Italy, with `-Nis2Acn` (the guided menu asks, and keeps the answer
  in the global settings): the basic security measures of the Agenzia per la
  Cybersicurezza Nazionale (Determinazione 379907/2025, D.Lgs. 138/2024,
  Allegato 1 soggetti importanti and Allegato 2 soggetti essenziali). The
  requirements a host shows are tied to the checks that give evidence about
  them, quoted in ACN's wording: a dashboard panel with those not met or not
  judged, a row in the summary by framework, the measures under each check,
  a section in `COVERAGE.md`, and `acn_unmet` / `acn_not_judged` in the JSON
  Lines `host_summary`. `data\acn-nis2-measures.json` is built by
  `tools\Convert-AcnMeasures.ps1` from the spreadsheets ACN publishes. The
  software inventory requirement is judged only with an approved list, drift
  only among five hosts of a role.

### Changed
- The guided menu restarted as administrator stays in the shell it was started
  from when it can: Windows `sudo` in inline mode, else a new Windows Terminal
  tab, else a PowerShell window that stays open.

### Removed
- `-OutTickets` / `-TicketFormat` (the Jira / ServiceNow CSV export, never
  documented). The CSV and JSON Lines exports cover the same data.

### Fixed
- The guided menu analyzed everything a second time when you asked for the AI
  summary after the report. The analysis now stays in the session's memory
  (`-AiLater`, never on disk) and `-AiContinue` runs only the AI step on it.
- The profiles set diagnostic data to "required" (1) even where it was
  already off (0): the setting is now "at most 1" (`atMost` in
  `data\remediation-profiles.json`, `-AtMost` in the fix script), so a
  stricter value is never loosened.
- Removing a preinstalled app reported "The system cannot find the path
  specified" although the app was gone: removing it for every user also
  takes it off the provisioned list, and the second removal found nothing.
  The provisioned copy goes first now, and an app counts as removed when it
  is no longer there, whatever a single command answered.
- The restore point failed with "the service cannot be started because it is
  disabled" when System Protection is off (the default on many new and virtual
  machines), and the hint blamed the shadow copy services. Menu 6 and the fix
  scripts now see that System Protection is off and offer to turn it on for
  the system drive first (at a console only; an unattended run prints the
  command).
- The profile question of the guided menu accepted any answer (typing 1 went
  on with the default): it now asks again until the answer is one of the
  choices on screen.
- A fix script that disables a service matches the exact service name:
  `Get-Service -Name` falls back to the display name, so "Browser" found the
  `bowser` driver.
- A service or Windows feature that is not installed is reported as such
  instead of as a failure, and a preview without elevation says which
  settings only an elevated PowerShell can read.

## [1.7] - 2026-10-21
### Added
- Run logs. Every analysis writes `<report>.log` next to the report: the
  settings of the run (`-OutLog` to put it elsewhere, `-NoLog` for none),
  then everything it printed. Every guided menu session writes
  `output\hostbadger-menu_<time>.log`: the questions, the answers typed and
  what the collection and the analysis printed. Both are PowerShell
  transcripts; the safety review allows `Start-Transcript`/`Stop-Transcript`
  in the two entry points only.
- Global settings in the guided menu (menu 8, saved in
  `output\hostbadger-settings.json`): the answers a collection or an analysis
  asks every time (report folder, STIG and CIS, catalogs, JSON Lines,
  remediation scripts, exceptions, allowed administrators, EDR, the AI step;
  snapshot folder, ACLs, missing updates and encryption for a collection).
  When they are saved, each run asks once whether to use them; with yes the
  questions are skipped and the review screen lists the saved answers, still
  changeable for that run. A catalog can also be set to "auto": the kept copy
  if it is under a week old, else a download. Passwords and the Gemini key
  are never saved.
- 16 checks (161 in all), with four new collector sections, all read-only:
  - Credentials left on the host: passwords in Windows setup answer files
    (`unattend_credentials`, Critical when it is the domain join account),
    Group Policy Preferences cpasswords in the local copies or in SYSVOL
    (`gpp_cpassword_cached`), PowerShell history lines that look like a
    secret (`powershell_history_secrets`; only the number of lines and their
    kind are collected, never the line), services and "run whether logged on
    or not" tasks that run as a domain account, whose password sits in the
    LSA secrets (`service_domain_account`; gMSAs are not reported).
  - Kerberos RC4 or DES allowed (`kerberos_rc4_allowed`, CIS 2.3.11.4).
  - A new Persistence category: WMI event subscriptions that run a command
    or a script (`persistence_wmi_subscription`), and code planted in
    Windows load points (`persistence_registry_hijack`: IFEO debuggers,
    SilentProcessExit, AppInit_DLLs, Winlogon Shell/Userinit, LSA packages,
    print monitors, netsh helpers). Windows' own entries are known by name
    and by their Microsoft signature (the collector reads the Authenticode
    signer of those DLLs, `Get-AuthenticodeSignature`).
  - Root certificates added outside Microsoft's trusted root program
    (`root_ca_added`, checked offline against the list Windows keeps; High
    when the private key is on the host; roots pushed by Group Policy are not
    reported).
  - Remote access tools (`remote_access_tool`: AnyDesk, TeamViewer,
    ScreenConnect, VNC, RustDesk and 20 others, by service and by installed
    program). New `-AllowedRemoteTools` (question, review screen and global
    setting in the guided menu): the approved tools are not reported, the
    others are Medium; without the list each one found is Low.
  - Saved Wi-Fi networks that are open, WEP or TKIP
    (`wifi_profile_insecure`, the key is never read).
  - Event logs not forwarded (`log_forwarding_missing`: no WEF subscription
    manager, no known log agent, no EDR) and no process telemetry
    (`sysmon_missing`: no Sysmon, no EDR).
  - Restart overdue (`reboot_overdue`: up more than 30 days, or a restart
    pending to finish updates).
- Fleet checks, run once all hosts are analyzed: the same local account
  password set at the same second on several hosts
  (`local_admin_password_shared`), the same machine SID on several hosts
  (`machine_sid_duplicate`, cloned without Sysprep), and the settings where a
  host differs from at least 80% of five or more hosts with its role
  (`config_drift`, Low and out of the score).
- The AI pseudonymizer tokenizes the new names: answer file and GPP paths,
  history profiles, WMI consumers and their commands, Wi-Fi names (SSID-n)
  and the subjects of added root CAs (CERT-n).

### Changed
- Snapshots from earlier collectors list the new checks as not evaluated.
- The Gemini key pasted in the guided menu is typed hidden, so it is neither
  shown nor logged; passwords already were.
- Progress cursors (analysis, collection, downloads, the Gemini call) are
  drawn straight on the console, so the logs keep one line per step instead
  of every frame; `HOSTBADGER_NO_SPINNER` turns them off.
- With an AI summary, the line under the report title also names the Gemini
  model and how long the Gemini call took.
- "Remediate this machine" (menu 6) offers the snapshots of this machine
  already taken, so it can skip the collection.

## [1.6] - 2026-10-19
### Added
- `service_permissions_weak`: the permissions of the service itself let an
  account that is not an administrator change its configuration, permissions
  or owner (High: `sc config` points it at any program, as LocalSystem) or
  delete it (Medium). Starting and stopping alone are not reported (many
  vendors allow them on purpose). The collector now reads every service's
  descriptor (`permissions`, `permissionsRead`, and `startableBy` for all
  services, not only those with a writable folder). A snapshot from an older
  collector lists the check as not evaluated.
- Essential Eight maturity levels. The dashboard no longer shows "related
  checks clean": each strategy gets the highest maturity level whose
  requirements, and those of the levels below, a host shows as met. The
  requirements come from the ASD Essential Eight Maturity Model (November
  2023, Appendices A to C, still the current model), quoted word for word,
  each tied to the checks that judge it (`$script:E8Requirements`, listed in
  `COVERAGE.md`). A requirement no check could judge (release or CVE data not
  loaded) stops the level and shows as `ML<n>+?`. MFA, backups, central
  logging and scanning cadence are not visible from a host, so the level is
  an upper bound. Checks that were mapped to a strategy only through
  third-party guides (UAC, user rights, WDigest, script file associations,
  removable media...) are no longer counted under the Essential Eight. JSON
  Lines `host_summary`: `e8_levels` and `e8_capped` (added).
- Six checks for Essential Eight requirements that nothing judged yet:
  `app_control_not_enforced` (no enforced WDAC user-mode policy or AppLocker
  executable rules; Smart App Control does not count), `powershell_clm_off`,
  `netfx3_enabled`, `ie11_enabled`, `remote_credential_guard_off` (domain
  members: the Remote Desktop client policy and AllowProtectedCreds on the
  host) and `office_macro_settings_weak` (per loaded profile: macros from the
  internet, macro antivirus scanning, macro security level set by policy,
  signed macros only, OLE packages). New collector fields
  `hardening.appControl`, `optionalFeatures`, `ieDisabledByPolicy`,
  `credentialsDelegation`, `officeInstalled`, `officeUserPolicy` (read only;
  Win32_OptionalFeature and the HKU Office policies, without user SIDs).

### Fixed
- Without administrator rights the collector could not read who may start a
  service (the registry copy of the descriptor is for administrators and
  SYSTEM), and a writable service folder that users can start read as Medium
  instead of High. It now falls back to `sc.exe sdshow`, which only prints the
  descriptor; the safety review allows `sc.exe` with `sdshow` only (`sc` and
  every other `sc.exe` verb stay banned). When it still cannot be read, the
  finding says so.
- `powershell_v2_enabled` fired on Windows builds that removed PowerShell 2.0
  (Windows 11 24H2 and later): they leave the engine registration behind.
  The collector now also checks for the engine's assembly
  (`powershell.v2EngineFile`) and a registration without it is not reported.
- Dashboard: the DISA STIG panel also says how many rules are not met (one
  finding each), the number the summary by framework shows.

## [1.5] - 2026-10-16
### Added
- Guided menu: it says at the start whether it runs as administrator. If not,
  options 1 and 3 are marked "with gaps", 6 and 7 "needs administrator", and at
  an interactive console it offers to restart itself elevated (Windows asks you
  to confirm, UAC), in the same folder (new `-StartIn` parameter).
  `Start-Process` (`-Verb RunAs` of the menu itself) and `Set-Location` are
  allowed by the safety review in `Start-HostBadger.ps1` only.
- Guided menu: catalogs kept by an earlier analysis (`<report>_kev.json`,
  `_drivers.json`, `_eol.json`, `_choco.json`, `_cve.json`, next to the new
  report or in `.\output`) are offered as the default, with their date and age
  (over a week: a fresh download is advised): Enter uses the newest copy, O
  downloads a fresh one, N goes without. The review screen shows the file used.
- Report: "Summary by framework" next to the summary by category, with one row
  for CIS, one for DISA STIG, one for the ACSC Essential Eight and one per
  Essential Eight strategy (severities, checks triggered, hosts). In the
  dashboard each Essential Eight strategy opens on the checks that are not
  clean (worst severity, findings, hosts) and the clean ones, and the CIS panel
  lists the CIS-based checks that are not clean with their rules. Each check in
  the details names the Essential Eight strategies it relates to.

### Changed
- Score: it measures exposure. The DISA STIG rules and `brave_policy_gaps`
  (compliance with a policy baseline, shown in their own dashboard panel) no
  longer lower it, and a `kev_software_match` on a program the CVE data judged
  by its version is listed but not counted twice (its Detail says so). On a
  home PC that is not managed against the STIG the score of the same snapshot
  went from 33 (E) to 48 (D).
- DISA STIG: a value that no policy sets, while the snapshot shows the setting
  in effect is the compliant one, is a Low finding instead of the rule's
  severity, with Found "not configured (in effect: ...)": the firewall profile
  on, inbound blocked by default, dropped packets logged; Defender PUA,
  real-time, behavior, download and script scanning, block at first sight, MAPS,
  network protection, and signatures at most 7 days old for the signature-age
  rules.
- Dashboard: the verdict follows the grades (A-B good, C-D partial, E-F weak)
  and so does the color of the score ring: 48 (grade D) read "weak protection"
  before.
- Report: DISA STIG is no longer a row of the summary by category (it is in
  the summary by framework).
- Documentation: the collector is described as runnable by any tool that runs
  a .ps1 on the hosts (an EDR's live response, an RMM, Configuration Manager or
  Intune, a Group Policy startup script, PowerShell remoting), not only by an
  EDR; the README has a PowerShell remoting example next to CrowdStrike RTR and
  notes on the execution policy for each kind of tool.
- Guided menu: option 4 is called "Analyze with an AI summary" (it runs a
  whole analysis, with the AI questions up front); after a collection (option
  1) it says that option 2 lists the new snapshot.
### Fixed
- The collector reported version 1.0 on screen and in `meta.collectorVersion`
  since the first release: it now carries the HostBadger release (1.5), and the
  regression fails if the two versions differ.

## [1.4] - 2026-10-15
### Added
- Guided menu: after the last question of an analysis it lists every answer,
  numbered, and lets you change any of them before the run (a yes/no flips, a
  path or a list is typed again, "-" clears it); Enter runs, Q cancels.
- Guided menu: at the end of an analysis it offers to open the report with the
  default program for .html (the browser), only at an interactive console
  (`Invoke-Item`, allowed by the safety review in `Start-HostBadger.ps1` only).
- Guided menu: saved progress. The answers of a run are written after every
  answer to `output\hostbadger-wizard-state.json`, so a run stopped halfway
  (Ctrl+C, a closed window) is offered at the next start and resumes with the
  answers it had, asking only the rest; a run that stopped during the analysis
  runs it again, and "collect and analyze" resumes after a finished collection.
  Never saved: passwords, the Gemini key, the menu choice and the YES of a
  remediation. An interrupted remediation is never resumed: the next start says
  whether it had begun applying and offers the restore. The file goes when a
  run finishes; `HOSTBADGER_NO_RESUME` turns the feature off (the tests do).

### Changed
- Guided menu: a snapshot is no longer encrypted by default; the question reads
  (p/c/N) and a password or a certificate has to be chosen.
- Dashboard: the CIS panel gives the number of findings that quote each benchmark,
  and says why a workstation can show Windows Server 2022: a check that follows
  a rule only the server benchmarks have (mDNS, 18.6.4.1) quotes the server rule.

## [1.3] - 2026-10-15
### Added
- Guided menu: "Remediate this machine" (option 6, as administrator) and
  "Restore a remediation backup" (option 7). The first collects and analyzes
  this machine into `output\remediation\<time>`, shows what its fix script
  would change, and applies it only after you type YES, with a System Restore
  point first where Windows has one; the script writes every previous value to
  a rollback file, which option 7 previews and puts back after YES. Preinstalled
  Store apps from the bloatware list can be removed there, one group at a time
  on an explicit yes (not reversible: they come back from the Store). This is
  the only part of HostBadger that changes a machine: the collector and the
  analyzer stay read-only, and `Test-HostBadgerSafety.ps1` allows the commands
  it needs in `Start-HostBadger.ps1` only and says so in its verdict.
- Dashboard tab, the first thing the HTML report shows (the full report moves
  to a Details tab): the hardening score and findings by severity, DISA STIG
  compliance by product with its release (rules met / judged), CIS-based
  compliance, the ACSC Essential Eight strategies with the related checks
  judged and clean (coverage of settings, not a maturity assessment: MFA and
  backups are not visible from a host), the hardening categories and the top
  risks with the attacks they enable. A fleet report has a selector for the
  fleet or one host. Print shows both tabs.
- Three checks from a gap analysis against AtlantHarden, with new read-only
  collector fields in `hardening`: `script_files_execute_on_open` (.js, .jse,
  .vbs, .vbe, .wsf, .wsh, .hta run on a double click instead of opening as
  text; Medium on workstations, with a fix that sets the extension to
  `txtfile`; the Windows Script Host types are not judged when WSH is
  disabled), `lolbin_outbound_not_blocked` (no outbound firewall block rule for
  certutil, mshta, wscript, cscript, regsvr32, wmic, bitsadmin, read from the
  local and Group Policy rule stores; no fix, an organizational choice) and
  `removable_media_execute_allowed` (Removable Disks: Deny execute access not
  set; workstations, no fix). A snapshot from before these fields is not
  judged on them.
- `brave_policy_gaps`: Brave is judged on the machine rules of the DISA Chrome
  STIG read under its own policy key (Brave reads the Chromium policies), and
  on three Brave policies of its own (TorDisabled Medium, BraveWalletDisabled
  and BraveRewardsDisabled Low). An adaptation, not a DISA STIG: it does not
  count in the STIG compliance figures. The collector reads those values and
  detects Brave (`stig.products.brave`).
- DISA STIG for Adobe Acrobat Reader DC Continuous V2R1 (26 registry rules) and
  Acrobat Pro DC Continuous V2R1 (22), from the PowerSTIG processed files, as
  one check type `stig_adobe` (ARDC / AADC rule IDs); judged only where the
  product is installed (new `stig.products.adobereader` / `adobepro`). 1,475
  STIG rules in 14 products.- `bloatware_installed` (Low): preinstalled games, consumer apps and antivirus
  trials from a curated list (OEM driver and firmware tools left out), from a
  new read-only collector section `appx` (the AppxAllUserStore registry key:
  package names, provisioned or not, and how many profiles have each; no user
  SIDs) and the Programs and Features list. A snapshot without the section is
  "not evaluated" for it.
- ASR: the two newer rules (block rebooting into Safe Mode, block copied or
  impersonated system tools) join the "other rules", and the web shell rule is
  judged where Exchange Server is installed (Microsoft's ASR reference).
- Remediation engine and fix snippets handle a key's default value
  (`(default)`), backed up and restored like any other value.
- Guided menu: asks whether to write one remediation script per host
  (`-OutRemediation`), in a folder next to the report, and says what they are
  (text files HostBadger never runs, previewing until `-Apply`, with a rollback).
- CIS Windows Server services: `service_should_be_disabled` now also judges
  member servers, where the server benchmarks list one service, Print Spooler
  (rule 5.2, Level 2, Low; a print server needs it). Domain controllers stay
  with `spooler_on_dc`.
- `tools\New-ReportGif.ps1`: turns a report into the README GIF (Windows
  PowerShell 5.1 and Edge or Chrome, headless), one captioned slide per section,
  with one check opened; each slide is a window-sized screenshot, since a single
  screenshot of a long report comes out partly blank.

### Changed
- README: the "When to use something else" list under the comparison table is gone.
- `examples/demo_report.gif` rebuilt from the 1.2 demo report: version, "Attacks
  it enables", an opened check with its fix script and found/required values,
  the installed software and all findings (no AI section), starting with the
  dashboard.

## [1.2] - 2026-10-15
### Added
- "Attacks it enables" for every check: what an attacker can do with the
  finding (NTLM relay, credential dumping, privilege escalation, evasion...),
  written for each of the 132 checks (one text per DISA STIG product, whose
  rule IDs name the attack). Shown under each check of the report, in a new
  `Attacks` CSV column and a new `attacks` JSON Lines field (added, nothing
  renamed). The regression fails on a check without it.
- SQL Server through endoflife.date: the collector reads each Database Engine
  instance (new `sqlServer` section: the version of `sqlservr.exe`, and the
  registry `Setup` PatchLevel, Version, SP and Edition, read only). With
  `-EolOnline` / `-EolFile` each instance is placed on its service pack line
  (2016 SP2, SP3, SP3 Azure Connect Pack, 2008 R2 SP3...) by its build:
  `software_eol` when that line has ended (Low while ESU runs), and
  `software_outdated` when it is behind the latest cumulative update, or the
  latest GDR build for an instance on the security-only branch. Once every
  instance is placed, the Programs and Features rows of SQL Server are left to
  it; the copy kept next to the report also keeps the label and latest GDR
  build of each line. Without the data SQL Server stays on the lifecycle table.
- Launcher banner framed, with the repository address; the version reads v1.2.
- `.gitattributes` pins the line endings (LF in the repository, CRLF on disk), so
  a tool that rewrites a file with other line endings no longer makes a
  whole-file diff; the regression checks the rule is there.
- `CONTRIBUTING.md` (reporting bugs without real host data, proposing changes,
  the tests to pass); `SECURITY.md` names the security contact and links GitHub
  private vulnerability reporting; OpenSSF Baseline badge in the README;
  `.gitignore` also keeps out the downloaded catalog copies and `.pfx` files.
- AI step: when Gemini still answers 503 (model overloaded) or 429 after the
  retries, HostBadger suggests a smaller model (`-Model gemini-3.5-flash-lite`,
  for example) and points at the Gemini models page; the README says the same.
- `software_cve`: known vulnerabilities of the installed version of Python,
  Node.js, .NET, Notepad++, PowerShell 7, VirtualBox, Wireshark, 7-Zip, VLC,
  Git, GIMP, WinSCP, PuTTY, FileZilla, KeePass, Audacity, Mullvad VPN and
  AnyDesk. `-CveOnline` asks the NVD CVE API 2.0 (services.nvd.nist.gov) for the
  CVEs of each product by CPE, never by version and for the whole list whatever
  the hosts have, and judges the version ranges locally; then one GET of the
  FIRST EPSS daily file (epss.empiricalsecurity.com, gzip, about 3 MB), of which
  only the scores of those CVEs are kept. Only CVEs published before collection
  count, KEV from the date CISA added the CVE. One finding per program with the
  count, highest CVSS, the CVEs in KEV, the highest EPSS score and the release
  that fixes them all; High with a KEV CVE, CVSS 9.0 or EPSS 0.1, Medium for CVSS
  7.0 or EPSS 0.01. `NVD_API_KEY` is sent as a header and never written; without
  it requests are 6.5 s apart (about 2.5 minutes). Copy kept as
  `<report>_cve.json`, `-CveFile` reads it; guided menu question; AI re-run
  reuses it; both addresses allowed in `Test-HostBadgerSafety.ps1`.
- Program versions from the Chocolatey community repository: `-ChocoOnline`
  (GETs to community.chocolatey.org/api/v2/, page by page, nothing is sent; the
  copy is kept as `<report>_choco.json`) or `-ChocoFile`. `software_outdated`
  now also covers 7-Zip, VLC, Git for Windows, GIMP, WinSCP, PuTTY, FileZilla,
  KeePass, Audacity, Mullvad VPN, OBS Studio and AnyDesk, which endoflife.date
  lacks: every version has its publication date, so a host is late only for
  releases that existed at collection, and the grace period counts from the
  first one it missed. The same package list is asked for whatever the hosts
  have. The feed is often busy (503/504): each page is tried three times, and a
  package whose history did not come back whole is not judged. Guided menu
  question, AI re-run reuses the copy, community.chocolatey.org allowed in
  `Test-HostBadgerSafety.ps1`.
- README: "How it compares" (HardeningKitty, Policy Analyzer, DISA SCC,
  CIS-CAT Pro, Tenable/Qualys, Defender Vulnerability Management), with when to
  use something else.
- Eclipse Temurin JDK/JRE in the endoflife.date product map.
### Changed
- `software_outdated`: a program several releases behind a recent one (Notepad++
  8.9.1 when 8.9.8.1 came out within the grace period) is now flagged, Low;
  endoflife.date gives only the newest release's date, so the grace period
  alone hid hosts that had missed months of updates. One release behind inside
  the grace period is still not flagged. Build metadata ("+1") is ignored when
  versions are compared.
- `software_eol`: installed software past its vendor's end of support (Flash,
  Shockwave, Silverlight, Java 6/7, Adobe Reader/Acrobat XI, 2015 and 2017,
  Office/Visio/Project 2007 to LTSC 2021, Exchange 2010 to 2019, SQL Server 2008
  to 2016, Python 2 and 3.5 to 3.9, Node.js by major version, .NET Core / .NET 1.0
  to 7, Visual C++ 2005 to 2013 runtimes). The lifecycle table lives in
  `lib\Checks.ps1` next to the Windows one and is judged at collection time;
  severity per product (High for browser plugins, old readers and Exchange, Low
  for the Visual C++ runtimes). No collector change: it reads the existing
  `software` section. The installed name is tokenized for the AI prompt like
  the KEV finding. Paid extended support still running (Exchange 2016/2019,
  Oracle Java 8) lowers the finding to Low and says until when.
- Software lifecycle data from [endoflife.date](https://endoflife.date) (MIT):
  `-EolOnline` (one HTTPS GET of about 3 MB to endoflife.date/api/v1/products/full,
  nothing is sent; the reduced copy is kept next to the report as
  `<report>_eol.json`) or `-EolFile`. With it `software_eol` uses current dates
  and also covers Oracle Java, PowerShell 7, VirtualBox and Wireshark, and the
  new check `software_outdated` flags a program behind the latest release of its
  line (Python, Node.js, .NET runtimes, Java, PowerShell, VirtualBox, Wireshark),
  or a Firefox, Chrome or Notepad++ whose release line has already been replaced.
  A release counts only if it came out before collection and more than
  `-SoftwareGraceDays` (default 30) earlier; Medium when it is over 180 days old.
  The guided menu asks for it; the AI re-run reuses the kept copy. Allowed in
  `Test-HostBadgerSafety.ps1` as the only new address. The three catalog
  downloads now share one function (`Get-CatalogText`).
### Fixed
- AI pseudonymizer: a four-part program version ("version 32.0.0.465") is no
  longer taken for an IP address.
- AI pseudonymizer: check titles are no longer tokenized. On a host with an
  account called "support", "Windows version out of support" reached the model
  as "out of USER-1"; titles are now set aside like the CIS references, and the
  leak test ignores them (the same word elsewhere is still caught).
- `tests\New-ReportGif.ps1` turns a report into the slide GIF of the README
  (headless Edge or Chrome, Windows PowerShell 5.1). `examples\demo_report.gif`
  is regenerated from the current synthetic fleet and now includes the AI
  summary and the exploitability triage (Gemini, on the synthetic snapshots).
  `examples\demo_ai_prompt.txt` is regenerated too (`-AiDryRun`, current fleet).
- Two host-hardening checks for NTLM coercion / capture vectors: `webclient_webdav_enabled`
  (the WebClient / WebDAV Redirector service not disabled, which lets coercion such
  as PetitPotam force HTTP authentication for NTLM relay; High on a domain controller)
  and `wpad_not_disabled` (Web Proxy Auto-Discovery left on, so clients resolve
  "wpad" and an attacker who answers captures NTLM). New read-only collector field
  `hardening.wpadDisabled`; WebClient is read from the existing service list.
- DISA STIG coverage for Windows Server 2016 (V2R10) and Windows Server 2025
  (V1R1), domain-controller and member-server variants, as the check types
  `stig_server2016` and `stig_server2025` (the Server 2016 rules on a host its
  own CIS benchmark already recognises; Server 2025, which shares build 26100
  with Windows 11 24H2, is told apart by its server product type). The STIG
  layer now covers twelve products and 1,427 registry rules. No new collector
  command: the extra registry values were added to the read-only list the
  collector already reads.
- Five more CIS Windows Server checks for settings the Windows 11 benchmark does
  not have: `explorer_motw_bypass` (Mark of the Web not applied to files from
  insecure sources, CIS 18.10.29.2), `app_installer_policy_gaps` (App Installer
  / winget local-archive scan override, Store certificate-pinning bypass and
  command-line interfaces, CIS 18.10.18.4/.6/.7), `server_network_policy_gaps`
  (default IPv6 DNS servers and Internet Explorer feed Basic authentication, CIS
  18.6.4.3 / 18.10.58.2), `ldap_client_encryption_weak` (LDAP client encryption
  below Negotiate sealing, CIS 2.3.11.8) and, on domain controllers,
  `dc_security_policy_gaps` (ROCA-vulnerable Windows Hello for Business key
  validation and NTLM-in-domain auditing, CIS 18.9.39.1 / 2.3.11.13). New
  read-only collector field `hardening.serverPolicy`. 125 checks.
- CIS Windows Server coverage completed for settings that the Windows 11
  benchmark does not have (ansible-lockdown Windows-2022/2019/2016-CIS, MIT):
  three new server/domain-controller checks — `smb_server_hardening_gaps`
  (minimum SMB dialect 3.1.1 and SMB client Require Encryption, CIS 18.6.7.1 /
  18.6.8.2), `defender_server_baseline_gaps` (exclusions hidden from local
  users and scanned during a quick scan, CIS 18.10.43.17 / 18.10.43.13.1; it
  follows the Defender passive-mode rule) and `terminal_services_server_gaps`
  (per-session temporary folders and a single Remote Desktop session per user,
  CIS 18.10.57.3.11.2 / 18.10.57.3.2.1). Two more user rights are judged on
  servers — Create symbolic links (CIS 2.2.14, server 2.2.18/2.2.19) and
  Synchronize directory service data (server 2.2.48, domain-controller only) —
  and four more advanced-audit subcategories on domain controllers: Computer
  Account Management, Distribution Group Management, Other Account Management
  Events and Directory Service Access (CIS 17.2.2 to 17.4.1; GUIDs verified
  live against `auditpol`). New collector fields `hardening.serverSmb`,
  `hardening.defenderPolicy` and `hardening.terminalServicesPolicy`.
  `data\cis-map.json` now also lists, in a new `extra` section, the rule number
  and level of every server/Windows-10-only rule in each benchmark, so these
  findings quote the host's own number (`Add-Finding -ServerCis` with a Server
  2022 key resolves it through `Resolve-ExtraCis`). 120 checks.
- Three checks from a review of Harden-Windows-Security (MIT; ideas and public
  setting names only) against what HostBadger already reads:
  `bitlocker_weak_encryption` (a BitLocker volume on the drive's own hardware
  encryption, CVE-2018-12037, Medium; on a 128-bit key or CBC instead of
  XTS-AES 256, Low; from data already collected), `mdns_enabled` (multicast DNS
  on, like LLMNR and NetBIOS open to Responder; CIS Server 18.6.4.1; Low, with a
  fix script) and `authenticode_padding_check_off` (`EnableCertPaddingCheck`
  not 1, the opt-in fix for CVE-2013-3900, in CISA KEV; Low; no fix script
  because Microsoft warns that some installers then look unsigned). New
  collector fields `network.mdnsPolicyEnable` / `mdnsServiceEnable` and
  `hardening.certPaddingCheck` / `certPaddingCheckWow` / `is64BitOs`. Lynis
  (GPL-3.0) was reviewed for ideas only; its checks are for Unix systems.
- Encrypted snapshots: the collector's `-EncryptPassword` (AES-256-CBC with an
  HMAC-SHA256, encrypt-then-MAC, keys from PBKDF2-SHA256 at 600,000 rounds, or
  PBKDF2-SHA1 at 1,300,000 on a .NET Framework older than 4.7.2) or
  `-EncryptCertificate` (CMS EnvelopedData, AES-256, to a .cer file or a
  thumbprint in the certificate store) writes `hostsnapshot_<host>_<time>.hbx`
  instead of the zip; the zip is built in memory and nothing is written in
  clear. A missing certificate stops the collector before it collects. The
  analyzer reads `.hbx` files like zips, with `-SnapshotPassword` (asked for
  when missing) or the private key from the certificate store or
  `-SnapshotPfx` (loaded as an ephemeral key, never written to the profile); a
  wrong password or a changed file is reported and that snapshot is skipped.
  `meta.options.encryption` records the mode, never the secret. The guided
  menu asks when it collects (a password by default), and asks for the
  password once when it analyzes encrypted snapshots.
- Vulnerable and malicious drivers: new collector section `drivers` (every
  kernel driver service: name, state, start mode, file and its SHA-256, read
  with `Get-FileHash`; plus `VulnerableDriverBlocklistEnable`) and two checks.
  `vulnerable_driver_present` matches the hashes against the LOLDrivers catalog
  (www.loldrivers.io, Apache License 2.0): Critical for a known malicious
  driver, High for a loaded vulnerable one, Medium when installed but not
  running, one level lower for a sample LOLDrivers has not verified.
  `driver_blocklist_off` flags the Microsoft vulnerable driver blocklist
  explicitly turned off (Medium, with a fix script). The catalog ships as
  `data\vulnerable-drivers.json` (2,198 driver files), rebuilt by the new
  developer tool `tools\Convert-LolDrivers.ps1`; `-DriversOnline` downloads a
  fresh one (one GET of about 30 MB to www.loldrivers.io, from `lib\AI.ps1`)
  and keeps the converted copy next to the report. The guided menu asks, and
  names the address. Driver paths are tokenized for the AI step.
- Found versus required: every CIS and DISA STIG finding now carries the value
  on the host and the value the framework requires, as `Found` / `Expected`
  (new CSV columns, new JSON Lines fields `found` / `expected`) and as two
  "Found" / "Required" columns in the report table of each check (only for
  checks that have them). STIG findings take them from the catalog ("not
  configured" / "1"); CIS findings from their detail ("Name = value (CIS x
  expects y)") or from the check itself where the detail did not say what is
  required. The two aggregate checks (audit subcategories, ASR rules) keep
  listing every item in the detail and leave both empty. The fields do not
  reach the AI prompt.
- DISA STIG for Windows Server: two new checks, `stig_server2022` (Windows
  Server 2022 STIG V2R8) and `stig_server2019` (Windows Server 2019 STIG
  V3R8), 401 more registry rules (1039 in all). A server gets the domain
  controller rules (99 on 2022, 98 on 2019) or the member server rules (102),
  by role; Objects read `WN22-DC V-...`, `WN19-MS V-...`. Other server
  versions get no Windows STIG. The data comes from the PowerSTIG processed
  files (MIT), rebuilt with `tools\Convert-PowerStigData.ps1`; the collector's
  `STIG-REGISTRY` list now reads 514 values. The synthetic domain controller
  runs Windows Server 2019 (a Server 2016 domain controller is still tested).
- CIS on Windows 10 and Windows Server 2016: findings on those hosts now quote
  the *CIS Microsoft Windows 10 Enterprise Benchmark v3.0.0* and the *CIS
  Microsoft Windows Server 2016 Benchmark v3.0.0* (for example SSDP Discovery is
  5.31 on Windows 10, 5.30 on Windows 11), from the MIT-licensed
  ansible-lockdown Windows-10-CIS and Windows-2016-CIS roles added to
  `data\cis-map.json` (each pairing cross-checked on its title). Server-only
  rules keep their number on Server 2016, except the Windows LAPS rule its
  benchmark lacks (it covers legacy LAPS), which quotes Server 2022. Expected
  values are unchanged. `tools\Convert-CisMapping.ps1` now also reads the
  `win_security_policy` registry form (`LegalNoticeText`), skips the duplicate
  `gpo_creation` tasks and records the BitLocker and next-generation profile
  levels.
- Report: a pie chart of the local accounts across the hosts, enabled
  administrators (members of the local Administrators group, matched by SID)
  versus enabled standard users and disabled accounts. Domain controllers (no
  local accounts) and hosts whose Administrators group could not be read are
  left out, never counted as standard users. No new collector field.
- Server-only CIS rules (CIS Windows Server 2022/2019 v4.0.0), two new checks.
  `dc_netlogon_policy_weak` (domain controllers): an exception list for
  vulnerable Netlogon secure channel connections, the Zerologon enforcement
  exceptions (2.3.5.2, High; only its presence is collected, never the
  accounts), machine account password changes refused (2.3.5.5) and Server
  Operators allowed to schedule tasks (2.3.5.1), Medium. `server_baseline_gaps`
  (servers, Low): shutdown from the logon screen (2.3.13.1), a member server
  that unlocks without asking a domain controller (2.3.7.8), and Windows LAPS
  backing up to Active Directory without password expiration protection
  (18.9.25.2). Fix scripts for the password change refusal, Server Operators
  tasks and shutdown without logon; not for the Zerologon list, the unlock
  rule or LAPS, which need a decision. New collector fields
  `hardening.netlogon.refusePasswordChange`,
  `hardening.netlogon.vulnerableChannelAllowListPresent`,
  `hardening.serverLogon` and `laps.windowsLapsPolicyRoot` /
  `laps.windowsLapsPasswordExpirationProtection`. Catalog field `CisServer`
  for checks whose rules only the server benchmarks have;
  `ldap_server_signing_off` now quotes 2.3.5.3 / 2.3.5.4 and
  `lsa_not_protected` CIS 18.9.26.2 (NG profile on servers).
  `tools\Convert-CisMapping.ps1` falls back on the title when the two roles
  write a setting under different keys, and records the NG profile level.
- User rights on servers: `user_rights_excessive` and `deny_logon_rights_missing`
  now run on member servers and domain controllers too, with the member server
  and domain controller lists of the CIS Windows Server 2022/2019 benchmarks
  (for example network logon: Administrators and Authenticated Users, plus
  ENTERPRISE DOMAIN CONTROLLERS on a DC; Remote Desktop: Administrators only on
  a DC; deny network logon: "Local account and member of Administrators" on a
  member server, Guests only on a DC). New on domain controllers: "Add
  workstations to domain" (`SeMachineAccountPrivilege`, CIS Server 2.2.5)
  held by anyone but Administrators; Windows grants it to Authenticated Users
  by default, which with the machine account quota lets any user create
  computer accounts. `Add-Finding -ServerCis` quotes a rule that only the
  server benchmarks have.
- CIS on Windows Server: on Server 2022 and Server 2019 the findings now quote
  the rule of the *CIS Microsoft Windows Server 2022 / 2019 Benchmark v4.0.0*
  (domain controller or member server variant by role, with the server
  profile level) instead of the Windows 11 number, in the Detail, the `Cis`
  field and the report. New JSON Lines field `cis_benchmark` and CSV column
  `CisBenchmark` name the benchmark. A rule with no server counterpart is
  quoted as `Windows 11 x.y.z`. The mapping is `data\cis-map.json`, built by the
  new developer tool `tools\Convert-CisMapping.ps1` from local clones of the
  MIT-licensed ansible-lockdown roles (same registry value, else same title;
  every registry pairing cross-checked on its title). Expected values are
  unchanged: they are the same in the three benchmarks for every setting
  HostBadger reads, except the one under Fixed.
- BitLocker Group Policy, CIS Windows 11 18.10.9.x (the optional BitLocker
  profile, all 47 rules), as two checks. `bitlocker_policy_weak` (Medium, with
  per-value severity) flags values that lower the protection itself: drive
  hardware encryption trusted, BitLocker without a TPM, Secure Boot not used for
  integrity, no additional authentication at startup, a password on the OS
  drive; on workstations (not Home) it also flags `DisableExternalDMAUnderLock`
  and `RDVDenyWriteAccess` when not set, since the Windows default is the
  problem. `bitlocker_policy_gaps` (Low) compares the other 38 values with the
  profile only when they are set (recovery options, AD DS escrow, smart cards,
  TPM startup combinations): organizational choices, reported as a comparison.
  No fix script for either (BitLocker policy is an organizational decision).
  New collector field `hardening.bitlockerPolicy` (47 read-only registry
  values; `RDVDenyWriteAccess` is read under
  `HKLM\SYSTEM\CurrentControlSet\Policies\Microsoft\FVE`, where Group Policy
  writes it).
- New check `firewall_notifications_on` (Low, CIS Windows 11 9.1.3 / 9.2.3 /
  9.3.3, L1): the firewall policy of the Domain, Private or Public profile
  explicitly sets `DisableNotifications` to something other than 1. Judged only
  when the value is set. Fixable (one HKLM policy value per profile). New
  collector field `hardening.firewallPolicy` (three read-only registry values).
- `winrm_insecure_auth` now also judges two more CIS Windows 11 rules on the
  WinRM service: `AllowAutoConfig` (18.10.88.2.2, Level 2 - remote
  reconfiguration of WinRM over WinRM itself; deliberately left without a fix
  script, since disabling it can break EDR/RMM tooling that configures WinRM
  remotely) and `DisableRunAs` (18.10.88.2.4 - storing RunAs credentials for a
  listener; fixable, and judged on the Windows default too since "not
  configured" behaves as insecure). Two new collector fields in the existing
  `hardening.winrm` section (`serviceAllowAutoConfig`, `serviceDisableRunAs`),
  same registry key already opened for the other WinRM values. `Cis` widened
  to '18.10.88.1.1 - 18.10.88.2.4 (L1/L2)'.
- `audit_policy_gaps` now judges all 27 rules of CIS Windows 11 section 17
  (Advanced Audit Policy Configuration), not just 13 of them: added the other
  14 subcategories to `$script:RequiredAudit` (Application Group Management,
  Plug and Play Events, Group Membership, Logoff, Other Logon/Logoff Events,
  Detailed File Share, File Share, Removable Storage, Authorization Policy
  Change, MPSSVC Rule-Level Policy Change, Other Policy Change Events, IPsec
  Driver, Other System Events, Security State Change), each with the
  Success/Failure requirement the benchmark sets. Every GUID (new and
  pre-existing) was verified live against `auditpol /list /subcategory:* /v`
  on a real Windows 11 host, not taken from memory or secondary sources; this
  caught and corrected one wrong GUID candidate for "Other Policy Change
  Events" before it shipped. No new collector field: `auditpol /backup`
  already returns every subcategory. `Cis` annotated on the catalog entry for
  the first time ('17.1.1, 17.2.1 - 17.2.3, 17.3.1 - 17.3.2, 17.5.1 - 17.5.6,
  17.6.1 - 17.6.4, 17.7.1 - 17.7.5, 17.8.1, 17.9.1 - 17.9.5 (L1)').

### Fixed
- Regression suite: a launcher test whose typed answers slipped could send
  the synthetic fleet (pseudonymized) to the real Gemini with the developer's
  `GEMINI_API_KEY`. The suite now runs with a fake key and the AI endpoint on a
  dead local port, and fails if a run leaves a file in the project folder.
- Guided menu: adding the AI summary after a report downloaded the CISA KEV
  and LOLDrivers catalogs a second time. The AI run now reuses the copies kept
  next to the report (`<report>_kev.json` with `-KevFile`, `<report>_drivers.json`
  with the new `-DriversFile`), so nothing is downloaded again and the summary
  works on the same data as the report. `-DriversFile` also takes the original
  drivers.json from www.loldrivers.io.
- A list of rules in a finding ("CIS 2.3.7.5, 2.3.7.6") had only its first
  number translated to the host's benchmark; every number is now.
- Windows LAPS configured through Group Policy was not seen: the collector read
  `HKLM\SOFTWARE\Policies\Microsoft Windows\LAPS`, which Windows LAPS does not
  use, so such hosts got a false "LAPS not configured" (High). It now reads the
  Windows LAPS policy roots in the order Windows does (CSP
  `HKLM\Software\Microsoft\Policies\LAPS`, Group Policy
  `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS`, local
  configuration) and uses the first one that holds a value.
- AI step: a CIS rule number preceded by the benchmark name ("CIS Server 2022
  2.3.5.2") was pseudonymized as an IP address in the prompt.
- `null_session_access` no longer flags the LSARPC, NETLOGON and SAMR pipes on
  a domain controller, where CIS (2.3.10.6, DC only) expects them. New
  collector field `hardening.nullSessionPipesNonDcCount` (still a count, never
  the names); older snapshots keep the previous behaviour.

### Changed
- `service_binary_writable` (folder writable, program not): the finding now
  says a planted DLL *can* be loaded if the program looks for one in its
  folder, and that this is not checked, instead of saying it *is* loaded.
  Severity unchanged (Medium, High when non-admins can start the service).
- README "Known limitations": the user rights check is described as it now
  works (judged on every role, against the CIS benchmark of that role), the
  GPO point is renamed "Effective settings only, no GPO comparison", and the
  STIG layer is said to judge registry rules only.
- The analyzer writes its output to a `.\output` folder by default instead of
  the current directory. A new `-OutDir` sets the folder; a `-OutHtml` / `-OutCsv`
  / `-OutJsonl` / `-OutRemediation` given as a bare file name lands there, while a
  name with a folder or an absolute path is used exactly as given (the folder is
  created if missing). The guided menu defaults its report path to `.\output` to
  match. The collector is unchanged: it still defaults to a temporary folder
  (its output describes the machine and must not land in the working tree) and
  already takes `-OutDir`.
- The HTML report has a new look (the "keycap" theme): a warm paper
  background, ink-black 3px borders and hard offset shadows on every panel,
  a red accent and mono uppercase labels. Self-contained as before (system
  fonts, no web fonts or external resources), the layout and every section are
  unchanged, and it prints without the shadows. The chart palette was retuned
  to match.
- `COVERAGE.md` no longer names the external projects its rule data is derived
  from; that attribution lives in `README.md` and `LICENSE`.
- AI step: the default Gemini model is now `gemini-3.8-flash` (stable;
  `gemini-3.7-flash` is no longer listed by Google). `-Model` still picks
  another one.
- CIS Windows 11 Enterprise Benchmark v3.0.0 coverage audit (Phase 1 of a
  broader baseline-expansion effort): five existing checks already judged a
  CIS rule without saying so in the catalog's `Cis` field, so they were missing
  from `COVERAGE.md`'s CIS column and from any gap analysis against the
  benchmark. Annotated `print_point_and_print_weak` (18.7.8, 18.7.10, 18.7.11),
  `defender_protection_features_off` (18.10.42.5.2, 18.10.42.10.1,
  18.10.42.10.4), `cmdline_audit_off` (18.9.3.1), `llmnr_enabled` (18.6.4.3),
  and confirmed `winrm_insecure_auth` already covers all five WinRM rules
  (18.10.88.1.1-.1.3, .2.1, .2.3), not just the two its `Cis` range notation's
  endpoints suggested. No behavior change.
- `service_should_be_disabled` now also recognizes `BTAGService` (CIS 5.1,
  Bluetooth Audio Gateway) and `bthserv` (CIS 5.2, Bluetooth Support) - both
  Level 2, the two services below the already-covered 5.3-5.44 Level 1 range.
  Reuses the existing service-disable check; no new collector field.

## [1.1] - 2026-10-08
### Added
- **DISA STIG layer**: eight checks (`stig_windows10`, `stig_windows11`, `stig_defender`,
  `stig_firewall`, `stig_edge`, `stig_chrome`, `stig_firefox`, `stig_office`)
  that judge 638 registry rules (Windows 10 V3R6, Windows 11 V2R7, Defender V2R8, Firewall V2R2,
  Edge V2R5, Chrome V2R11, Firefox V6R7, Office 365 ProPlus V3R5), one finding
  per rule that differs. A value that is not configured counts. The data is
  `data\stig-catalog.json`, built by `tools\Convert-PowerStigData.ps1` from
  Microsoft PowerSTIG (MIT); the collector has a new `stig` section that reads
  exactly those values (HKLM, and the HKU hives of signed-in users for the
  per-user Office rules). Each Windows version is judged against its own STIG:
  a Windows 10 host against the Windows 10 STIG, a Windows 11 host against the
  Windows 11 one, a server against neither. Browser and Office rules apply only when the product
  is installed. `-SkipStig` leaves them out; the launcher asks.
- Seven more checks: `asr_other_rules_not_blocking` (13 more Microsoft ASR
  rules), `defender_protection_features_off` (behavior monitoring, downloaded
  files, script scanning, cloud protection, block at first sight),
  `hvci_off`, `powershell_module_logging_off`, `schannel_legacy_crypto_enabled`
  (SSL/TLS 1.0/1.1 and RC4/DES/3DES/NULL explicitly enabled),
  `ldap_server_signing_off` (domain controllers) and
  `print_point_and_print_weak` (PrintNightmare condition). New collector
  fields: Defender MAPS / block at first sight / script scanning, SCHANNEL,
  NTDS LDAP signing, Point and Print.
- `tools\New-CoverageDoc.ps1` writes `COVERAGE.md` from the catalog.
- New category "DISA STIG" in the report.
- Compliance pie charts at the top of the report: DISA STIG rules judged versus
  failed, and CIS-based checks applicable versus fired.
- `-HideCis` and `-HideStig` keep those findings out of the HTML listing (the
  charts still count them; CSV and JSON Lines keep them). The launcher asks.
- `-AiIncludeStig`: the STIG findings stay out of the Gemini prompt unless you
  ask for them, because hundreds of findings per host can make the request time
  out. The launcher asks, with that warning.
- Progress cursor (`|/-\`) in the collector and the analyzer for the steps
  that take time (collecting sections, reading snapshots, analyzing hosts,
  writing reports, preparing the AI prompt). It moves at each step, drawn only
  on an interactive console, so an EDR session or a log gets no extra output.
- The compliance charts sit right under the score cards.
- README: new summary and features sections; MooseAlto references removed.
- **Pending Windows updates** (Collect-HostSnapshot.ps1 -CheckUpdates, opt-in): the Windows Update Agent searches for missing software updates (it contacts the WSUS server set by policy or Microsoft Update) and the check updates_pending reports each one, rated by Microsoft severity. The launcher asks and names the address.
- **Installed software** (new collector section software, always collected) listed in the report, with pie charts by publisher.
- **CISA KEV** (-KevFile or -KevOnline): installed software is matched to the Known Exploited Vulnerabilities catalog by vendor and product name (kev_software_match, new category Software). The catalog has no version ranges, so a finding is a lead to verify. -KevOnline makes one GET to www.cisa.gov and keeps a copy next to the report; the launcher asks and names the address. The program name in the finding is tokenized for the AI step.
- Charts: missing updates by severity, software and the KEV catalog.
- `service_binary_writable` is clearer and sharper: a folder-only finding now says the program itself is not writable but a DLL can be planted next to it, and the collector reads who may start the service (the SERVICE_START right in its security descriptor, administrators and SYSTEM only: otherwise it is unknown). A writable service folder that non-admin users can start is High instead of Medium.
- **service_path_ancestor_control**: a service program under a folder that a non-administrator owns or has full control of (the folder itself or any folder above it up to the drive root, outside the Windows directory). High when everyone has that control on a LocalSystem service, Medium otherwise; members of the local Administrators group are not reported. The collector reads the owner and the permission-changing rights of each parent folder (read-only, cached).
- Fix: the text of a service finding under ProgramData contained a drive path, which made the AI leak check refuse to send the prompt. The text no longer has one, and a test covers it.
- Fix: `service_path_ancestor_control` fired on almost every service, with blank text ("...has  on..."). Two bugs: a leading comma on an already-built array in the collector (`return , $res`) wrapped it as a single element instead of returning it as-is, so the analyzer read .kind/.sid/.rights off the wrong object; and an empty array deep inside the snapshot could serialize as a bare `null` instead of `[]`. Both are fixed (the collector now normalizes `writableBy`/`ancestorControl` to `[]` when empty, and `Import-HostSnapshot` does the same for snapshots collected before this fix); members of the local Administrators group are correctly excluded, verified against a real run.
- Fix: a writable-file/folder finding could show an unreadable raw number (e.g. `-536805376`) instead of a permission name, whenever an ACE used the raw GENERIC_READ/WRITE/EXECUTE/ALL bits rather than the specific rights .NET's `FileSystemRights` enum names (seen on a real inherit-only `Authenticated Users` ACE an installer had written). The collector now decomposes those bits into readable names (`GenericRead, GenericWrite, GenericExecute, Delete`); detection and severity were already correct, only the detail text was wrong.

### Changed
- `-PerHost` writes one HTML report per host next to the fleet report
  (`<report>_<HOST>.html`). The guided menu asks for it (default yes) only when
  the snapshot folder holds more than one host.
- Several snapshots of one host now print a single line ("N snapshots, using
  the newest ...") instead of one "using the newer snapshot" line per file.

## [1.0] - 2026-10-07
First release.

### Collecting
- `Collect-HostSnapshot.ps1`, one self-contained, read-only collector for
  Windows PowerShell 5.1 and 7. It is made to be uploaded as an EDR cloud
  script and run through Real Time Response as SYSTEM, and it leaves a zip.
  It reads the host and OS, updates, Microsoft Defender, BitLocker, Secure
  Boot, LSA and credential protection, SMB, LLMNR, NetBIOS, the firewall,
  listening ports, RDP, local accounts and the local Administrators group,
  LAPS, UAC, PowerShell logging, the audit policy (`auditpol /backup`), the
  local security policy (`secedit /export`), a set of registry settings taken
  from the CIS Windows 11 benchmark, services, scheduled tasks and autoruns
  with the ACL of the programs they start.
- Each section is collected on its own, and a failure is recorded instead of
  stopping the run. Arguments that look like passwords are masked.

### Analyzing
- `HostBadger.ps1`, the offline analyzer, for one snapshot, a zip or a folder
  of them (the newest snapshot per host counts). It has 87 checks in ten
  areas, and it knows the role of the host: workstation, server or domain
  controller.
- A check whose data could not be collected, whose Defender is in passive
  mode or whose ACLs were skipped is listed as "not evaluated". A gap is never
  an all-clear.
- 34 checks follow a rule of the CIS Microsoft Windows 11 Enterprise Benchmark
  v3.0.0 and quote the rule number. The rule numbers and expected values come
  from the MIT-licensed ansible-lockdown/Windows-11-CIS role.
- EDR agents are recognised from the services (CrowdStrike Falcon,
  SentinelOne, Defender for Endpoint, Carbon Black, Cortex XDR, Sophos, Trend
  Micro, Trellix, ESET, Symantec, Elastic, Cybereason, Cylance, Bitdefender,
  Huntress). A stopped agent is High, and `-ExpectedEdr` names the product
  every host should run. `-ExtraEdrServices` adds a product HostBadger does
  not know.
- The BitLocker checks understand Windows Home. `updates_stale` uses the
  Windows hotfix list, not the Windows Update history, which also holds
  Defender definitions, .NET and PowerShell updates.
- Windows lifecycle table (Windows 10, Windows 11, Windows Server 2012 to
  2025, by build and edition) for out-of-support and ending-soon findings.

### Reporting
- An HTML report with the hosts, the coverage gaps, the findings grouped by
  check (why it matters, remediation, MITRE technique, CIS rule), a filterable
  table, the comparison with a previous run (`-CompareTo`) and accepted risks
  (`-ExceptionsFile`). Also a findings CSV, and JSON Lines for a SIEM with a
  stable `finding_id` and one summary per host.
- A **Fix script** under each check that has a safe, standard fix: plain
  PowerShell with a Copy button, which prints "old -> new" and changes nothing
  until you set `$Apply = $true`. `-OutRemediation` also writes one file per
  host, with a rollback file. HostBadger never runs any of it.

### Optional AI step
- With `-SendToAI`, Gemini writes an executive summary, a remediation plan,
  quick wins, monitoring ideas, the hosts to work on first and a triage across
  the fleet. It is off unless you ask. Everything that identifies something is
  replaced by a token before sending, the collector's error messages never
  leave the machine, and a leak check refuses to send if a real name is left.
- `-AiDryRun` shows the exact prompt and sends nothing. The prompt and the
  reply are kept next to the report.

### Around it
- `Start-HostBadger.ps1`, a guided menu: collect this machine, analyze
  snapshots (it finds the ones in a `snapshots` folder by itself), collect and
  analyze, add an AI summary, run the safety review.
- `Test-HostBadgerSafety.ps1` reads the scripts without running them and fails
  on any command outside the reviewed list, any system change, `auditpol` or
  `secedit` used for more than reading, hidden code, and network code outside
  `lib/AI.ps1`.
- A synthetic fleet of five hosts, `tests/Run-Regression.ps1` (exact counts,
  every check fires, the "not evaluated" rule, roles, determinism, the safety
  review, the fix scripts run for real in a private registry branch, the AI
  step against a local mock endpoint, the launcher with typed answers) and
  `examples/` with a demo report.
- The README explains how to run the scripts with the execution policy
  bypassed, and how to set the Gemini API key.
