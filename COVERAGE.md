# HostBadger coverage

Every check in `lib\Checks.ps1`, generated from the catalog (248 checks, of which 13 cover the 1475 registry rules of the DISA STIGs listed at the end). Severity is the default; a few findings raise or lower it (the check's description in the report says when). Roles: W workstation, S server, DC domain controller.

The CIS column gives the rule number in the *CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0* and its profile level (L1 corporate, L2 high security); the descriptions are HostBadger's own. A check is a read-only comparison of the host's setting with the rule; it is not a certification of conformity, and the benchmark covers many more settings (most of the administrative templates, for instance) than HostBadger reads. On Windows 10 and on Windows Server 2022, 2019 and 2016 the findings quote the same setting in that version's CIS benchmark instead (CIS Microsoft Windows 10 Enterprise Benchmark v3.0.0; CIS Microsoft Windows Server 2022 Benchmark v4.0.0; CIS Microsoft Windows Server 2019 Benchmark v4.0.0; CIS Microsoft Windows Server 2016 Benchmark v3.0.0). Checks marked *Server* follow a rule that only the server benchmarks have.

The last column says whether HostBadger can write a remediation script for the check (`-OutRemediation`): one setting, the expected value, reversible, previewed by default and with a rollback file. `no` means the fix needs a decision, carries a risk, or is an upgrade: follow the remediation text in the report.

## Credential Protection

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `lsa_not_protected` | Medium | T1003.001 | 18.9.26.2 (L1) | W, S, DC | no | LSASS not running as a protected process |
| `credential_guard_off` | Medium | T1003.001 |  | W, S | no | Credential Guard not running |
| `credential_guard_no_lock` | Low | T1003.001 |  | W, S | no | Credential Guard configured without UEFI lock |
| `wdigest_cleartext` | High | T1003.001 | 18.4.8 (L1) | W, S, DC | yes | WDigest stores cleartext passwords |
| `cached_logons_high` | Low | T1003.005 | 2.3.7.7 (L2) | W, S | yes | Many domain logons cached |
| `lm_hash_stored` | High | T1003 | 2.3.11.5 (L1) | W, S, DC | yes | LM hashes stored |
| `ntlm_weak_lmcompat` | Medium | T1557.001 | 2.3.11.7 (L1) | W, S, DC | yes | LM / NTLMv1 not refused |
| `anonymous_sam_enum` | Medium | T1087.001 | 2.3.10.2 (L1) | W, S, DC | yes | Anonymous enumeration of accounts allowed |
| `ntlm_min_session_security_weak` | Low | T1557.001 | 2.3.11.9, 2.3.11.10 (L1) | W, S, DC | yes | NTLM session security below NTLMv2 with 128-bit encryption |
| `anonymous_shares_enum` | Low | T1135 | 2.3.10.3 (L1) | W, S, DC | yes | Anonymous enumeration of accounts and shares allowed |
| `everyone_includes_anonymous` | Medium | T1087 | 2.3.10.5 (L1) | W, S, DC | yes | Everyone permissions apply to anonymous users |
| `network_credentials_stored` | Low | T1555.004 | 2.3.10.4 (L1) | W, S, DC | yes | Network passwords may be saved in Credential Manager |
| `autologon_enabled` | Medium | T1552.002 | 18.5.1 (L1) | W, S, DC | no | Automatic logon configured |
| `lsa_weak_auth_options` | Medium | T1557 | 2.3.11.2, 2.3.11.3 (L1) | W, S, DC | yes | LocalSystem NULL session fallback or PKU2U online identities allowed |
| `hvci_off` | Low | T1068 |  | W, S | no | Memory integrity (HVCI) not running |
| `dc_security_policy_gaps` | Medium | T1556 | Server 18.9.39.1, 2.3.11.13 (L1) | DC | no | Domain controller is missing a CIS Windows Server security setting |
| `remote_credential_guard_off` | Low | T1550.002 |  | W, S, DC | no | Remote Credential Guard is not in use |
| `unattend_credentials` | High | T1552.001 |  | W, S, DC | no | Password left in a Windows setup answer file |
| `gpp_cpassword_cached` | High | T1552.006 |  | W, S, DC | no | Group Policy Preferences password (cpassword) on the host |
| `powershell_history_secrets` | Medium | T1552.001 |  | W, S, DC | no | PowerShell history holds what looks like a password |
| `service_domain_account` | Medium | T1003.004 |  | W, S, DC | no | Service or task runs as a domain account with a stored password |
| `kerberos_rc4_allowed` | Medium | T1558.003 | 2.3.11.4 (L1) | W, S, DC | no | Kerberos allows RC4 or DES |
| `credssp_encryption_oracle_weak` | High | T1557 | 18.9.4.1 (L1) | W, S, DC | yes | CredSSP accepts unpatched clients and servers (CVE-2018-0886) |
| `credential_delegation_any_server` | High | T1550 |  | W, S, DC | no | Credentials delegated to any server |
| `dsrm_network_logon` | High | T1078.003 |  | DC | no | Directory Services Restore Mode administrator can log on normally |
| `developer_secrets_on_disk` | Medium | T1552.001 |  | W, S, DC | no | Cloud and developer secrets kept in clear in a profile |
| `adcs_ca_weak_config` | High | T1649 |  | S, DC | no | Certification authority settings that allow certificate escalation |
| `restrict_remote_sam_missing` | Low | T1087.001 |  | W, S, DC | yes | Remote calls to the local account database not restricted |
| `credential_manager_saved` | Low | T1555.004 |  | W, S, DC | no | Windows credentials saved in Credential Manager |
| `windows_hello_software_keys` | Medium | T1556 |  | W | no | Windows Hello keys kept without a TPM |
| `local_admin_password_shared` | High | T1550.002 |  | W, S | no | Local account password probably shared with other hosts |

## Antivirus

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `defender_realtime_off` | High | T1562.001 | 18.10.42.10.2 (L1) | W, S, DC | yes | Defender real-time protection off |
| `defender_service_disabled` | High | T1562.001 |  | W, S, DC | no | Defender antimalware service not running |
| `defender_tamper_off` | Medium | T1562.001 |  | W, S, DC | no | Defender tamper protection off |
| `defender_signatures_stale` | Medium | T1562.001 |  | W, S, DC | no | Defender signatures out of date |
| `defender_exclusion` | Low | T1562.001 |  | W, S, DC | no | Defender exclusion |
| `asr_standard_rules_missing` | Medium | T1003.001 | 18.10.42.6.1.1 (L1) | W, S, DC | no | Standard ASR rules not in block mode |
| `smartscreen_off` | Medium | T1204 | 18.10.75.2.1 (L1) | W, S, DC | yes | Microsoft Defender SmartScreen turned off by policy |
| `defender_network_protection_off` | Medium | T1189 | 18.10.42.6.3.1 (L1) | W, S, DC | yes | Defender Network Protection not enabled |
| `defender_pua_off` | Low | T1204.002 | 18.10.42.16 (L1) | W, S, DC | yes | Defender blocking of potentially unwanted apps off |
| `controlled_folder_access_off` | Low | T1486 |  | W | no | Defender Controlled Folder Access off |
| `defender_threat_action_allow` | High | T1562.001 |  | W, S, DC | no | Defender told to allow detected threats |
| `defender_network_blocks_off` | Low | T1110 |  | W, S, DC | no | Defender brute-force or remote encryption protection not blocking |
| `edr_agent_stopped` | High | T1562.001 |  | W, S, DC | no | EDR agent installed but not running |
| `edr_expected_missing` | High | T1562.001 |  | W, S, DC | no | Expected EDR agent not found |
| `edr_not_found` | Low | T1562.001 |  | W, S, DC | no | No EDR or endpoint protection agent found |
| `phishing_protection_off` | Low | T1566 | 18.10.75.1.1 - 18.10.75.1.5 (L1) | W | no | Enhanced Phishing Protection not configured |
| `asr_other_rules_not_blocking` | Low | T1204.002 |  | W, S, DC | no | Other attack surface reduction rules not in block mode |
| `defender_protection_features_off` | Medium | T1562.001 | 18.10.42.5.2, 18.10.42.10.1, 18.10.42.10.4 (L1/L2) | W, S, DC | no | Defender protection feature turned off |
| `defender_server_baseline_gaps` | Low | T1562.001 | Server 18.10.43.13.1, 18.10.43.17 (L1) | S, DC | no | Server Defender policy differs from the CIS Windows Server baseline |
| `defender_recent_detection` | Medium | T1204.002 |  | W, S, DC | no | Defender detected malware, or was switched off, in the last 30 days |
| `defender_asr_exclusion_broad` | Medium | T1562.001 |  | W, S, DC | no | Attack surface reduction rule exclusion |

## Disk and Boot

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `bitlocker_os_volume_off` | High | T1005 |  | W, S, DC | no | Operating system volume not encrypted |
| `bitlocker_tpm_only` | Low | T1005 |  | W | no | BitLocker without pre-boot PIN |
| `bitlocker_data_volume_off` | Low | T1005 |  | W, S, DC | no | Fixed data volume not encrypted |
| `bitlocker_weak_encryption` | Low | T1005 |  | W, S, DC | no | BitLocker volume uses a weak encryption method |
| `bitlocker_policy_weak` | Medium | T1005 | 18.10.9.x (BitLocker profile) | W, S, DC | no | BitLocker policy weakens the protection of the disks |
| `bitlocker_policy_gaps` | Low | T1005 | 18.10.9.1.1 - 18.10.9.3.15 (BitLocker profile) | W, S, DC | no | BitLocker policy differs from the CIS BitLocker profile |
| `secure_boot_off` | Medium | T1542.003 |  | W, S, DC | no | Secure Boot off |
| `winre_bitlocker_exposure` | Low | T1542 |  | W, S, DC | no | Recovery environment reachable on a disk unlocked without a PIN |
| `bitlocker_unlock_exposure` | Low | T1005 | 18.9.33.6.3, 18.9.33.6.4, 2.3.7.3 (BL) | W | no | BitLocker key reachable on an unattended machine |
| `boot_integrity_weakened` | High | T1553.006 |  | W, S, DC | no | Windows started with test signing, integrity checks or DEP off |
| `secure_boot_ca_2023_missing` | Medium | T1542.003 |  | W, S, DC | no | Secure Boot certificates of 2023 not installed |
| `shadow_copies_disabled` | Medium | T1490 |  | W, S, DC | no | Shadow copies or System Restore turned off |

## Network Exposure

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `smb1_server_enabled` | High | T1210 | 18.4.4 (L1) | W, S, DC | yes | SMBv1 server enabled |
| `smb_server_signing_not_required` | Medium | T1557.001 | 2.3.9.2 (L1) | W, S, DC | yes | SMB server signing not required |
| `smb_client_signing_not_required` | Low | T1557.001 | 2.3.8.1 (L1) | W, S, DC | yes | SMB client signing not required |
| `llmnr_enabled` | Medium | T1557.001 | 18.6.4.3 (L1) | W, S, DC | yes | LLMNR not disabled |
| `netbios_enabled` | Low | T1557.001 |  | W, S, DC | no | NetBIOS over TCP/IP enabled |
| `firewall_profile_disabled` | High | T1562.004 |  | W, S, DC | yes | Windows Firewall profile disabled |
| `firewall_default_inbound_allow` | High | T1562.004 |  | W, S, DC | yes | Firewall allows inbound by default |
| `firewall_drop_logging_off` | Low | T1562.004 |  | W, S, DC | yes | Dropped packets not logged |
| `risky_listener` | Medium | T1021 |  | W, S, DC | no | Risky service listening on the network |
| `network_port_proxy` | High | T1090.001 |  | W, S, DC | no | Port forwarding configured on the host |
| `smb_insecure_guest_auth` | Medium | T1021.002 | 18.6.8.1 (L1) | W, S, DC | yes | Insecure SMB guest logons allowed |
| `ldap_client_signing_off` | Medium | T1557 | 2.3.11.8 (L1) | W, S, DC | yes | LDAP client signing disabled |
| `null_session_access` | Medium | T1135 | 2.3.10.6, 2.3.10.9, 2.3.10.11 (L1) | W, S, DC | yes | Shares or pipes reachable without authentication |
| `secure_channel_unprotected` | Medium | T1557 | 2.3.6.1 - 2.3.6.6 (L1) | W, S, DC | yes | Domain secure channel not protected |
| `smb_plaintext_password` | High | T1557 | 2.3.8.3 (L1) | W, S, DC | yes | Unencrypted passwords sent to third-party SMB servers |
| `winrm_insecure_auth` | Medium | T1021.006 | 18.10.88.1.1 - 18.10.88.2.4 (L1/L2) | W, S, DC | yes | WinRM allows Basic, Digest, unencrypted traffic, or an unsafe service configuration |
| `mdns_enabled` | Low | T1557.001 | Server 18.6.4.1 (L1) | W, S, DC | yes | Multicast DNS (mDNS) enabled |
| `firewall_notifications_on` | Low | T1562.004 | 9.1.3, 9.2.3, 9.3.3 (L1) | W, S, DC | yes | Windows Firewall shows notifications when it blocks a program |
| `smb1_client_driver_enabled` | Low | T1210 | 18.4.3 (L1) | W, S, DC | yes | SMBv1 client driver enabled |
| `ip_stack_hardening_gaps` | Low | T1557 | 18.5.2, 18.5.3, 18.5.5 (L1) | W, S, DC | yes | IP stack accepts source routing or ICMP redirects |
| `smb_encryption_off` | Low | T1557 |  | S, DC | yes | SMB server does not require encryption |
| `schannel_legacy_crypto_enabled` | Medium | T1557 |  | W, S, DC | no | Legacy TLS/SSL protocol or weak cipher explicitly enabled |
| `ldap_server_signing_off` | Medium | T1557 | Server 2.3.5.3, 2.3.5.4 (L1) | DC | yes | Domain controller does not require LDAP signing or channel binding |
| `dc_netlogon_policy_weak` | High | T1210 | Server 2.3.5.1, 2.3.5.2, 2.3.5.5 (L1) | DC | yes | Domain controller weakens Netlogon or lets Server Operators schedule tasks |
| `smb_server_hardening_gaps` | Medium | T1557 | Server 18.6.7.1, 18.6.8.2 (L1) | S, DC | no | Server does not mandate a minimum SMB dialect or SMB client encryption |
| `server_network_policy_gaps` | Low | T1557 | Server 18.6.4.3 (L2), 18.10.58.2 (L1) | S, DC | no | Server network setting differs from the CIS Windows Server baseline |
| `ldap_client_encryption_weak` | Medium | T1557 | Server 2.3.11.8 (L1) | S, DC | no | LDAP client does not require encryption |
| `webclient_webdav_enabled` | Low | T1187 |  | W, S, DC | yes | WebClient (WebDAV) service is enabled |
| `wpad_not_disabled` | Low | T1557.001 |  | W, S, DC | yes | WPAD auto-discovery is not disabled |
| `lolbin_outbound_not_blocked` | Low | T1105 |  | W, S, DC | no | System tools used to download payloads can reach the network |
| `hosts_file_redirect` | High | T1562.001 |  | W, S, DC | no | Hosts file blocks or redirects update or security services |
| `winhttp_proxy_set` | Low | T1090 |  | W, S, DC | no | Machine-wide WinHTTP proxy set |
| `trusted_publisher_added` | Medium | T1553 |  | W, S, DC | no | Publisher certificate added to Trusted Publishers |
| `dns_cleartext_resolver` | Medium | T1557 | 18.6.4.1 (L1) | W, S, DC | no | DNS queries go to a public resolver in clear |
| `share_writable_by_everyone` | High | T1080 |  | W, S, DC | no | Shared folder writable by everyone |
| `firewall_inbound_user_program` | Low | T1562.004 |  | W, S, DC | no | Firewall lets in connections to a program in a user folder |
| `root_ca_added` | Medium | T1553.004 |  | W, S, DC | no | Root certificate added outside the Microsoft trusted root program |
| `wifi_profile_insecure` | Medium | T1557 |  | W, S, DC | no | Saved Wi-Fi network without encryption or with WEP |

## Remote Access

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `rdp_nla_disabled` | High | T1021.001 | 18.10.56.3.9.4 (L1) | W, S, DC | yes | RDP without Network Level Authentication |
| `rdp_enabled_workstation` | Low | T1021.001 | 18.10.56.3.2.1 (L2) | W | no | RDP enabled on a workstation |
| `rdp_policy_gaps` | Low | T1021.001 | 18.10.56.3.9.1 - 18.10.56.3.9.5, 18.10.56.3.3.3 (L1) | W, S, DC | yes | Remote Desktop policy weaker than the baseline |
| `winrm_trusted_hosts_any` | Medium | T1021.006 |  | W, S, DC | no | WinRM client trusts every host |
| `remote_session_takeover` | Medium | T1563.002 | 18.9.35.1, 18.9.35.2 (L1) | W, S, DC | no | Sessions can be watched or taken over remotely |
| `remote_registry_running` | Low | T1112 |  | W, S, DC | yes | Remote Registry service running or set to start on its own |
| `remote_access_tool` | Medium | T1219 |  | W, S, DC | no | Remote access tool installed |

## Local Accounts

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `builtin_admin_enabled` | Medium | T1078.003 |  | W, S | no | Built-in Administrator enabled |
| `guest_enabled` | High | T1078.001 | 2.3.1.2 (L1) | W, S, DC | yes | Guest account enabled |
| `local_admin_member` | Medium | T1078.003 |  | W, S | no | Extra member of local Administrators |
| `local_account_password_not_required` | High | T1078.003 |  | W, S | no | Enabled local account allowed an empty password |
| `local_account_password_never_expires` | Low | T1078.003 |  | W, S | no | Local account password never expires |
| `local_account_dormant` | Low | T1078.003 |  | W, S, DC | no | Enabled local account not used for a long time |
| `laps_not_configured` | High | T1078.003 |  | W, S | no | LAPS not configured |
| `uac_disabled` | High | T1548.002 | 2.3.17.6 (L1) | W, S, DC | yes | UAC disabled |
| `uac_admin_no_prompt` | Medium | T1548.002 | 2.3.17.2 (L1) | W, S, DC | yes | UAC elevates administrators without asking |
| `remote_uac_token_filter_off` | Medium | T1550.002 | 18.4.1 (L1) | W, S | yes | Remote UAC filtering disabled for local accounts |
| `blank_password_network_logon` | Medium | T1078.003 | 2.3.1.3 (L1) | W, S, DC | yes | Blank passwords allowed outside the console |
| `force_guest_sharing_model` | High | T1078.001 | 2.3.10.12 (L1) | W, S, DC | yes | Network logons are forced to the Guest account |
| `uac_hardening_gaps` | Low | T1548.002 | 2.3.17.1, 2.3.17.4, 2.3.17.5, 2.3.17.7, 2.3.17.8 (L1) | W, S, DC | yes | UAC settings weaker than the baseline |
| `uac_admin_protection_off` | Low | T1548.002 |  | W | no | Administrator protection not turned on |
| `password_policy_weak` | Medium | T1110 | 1.1.1 - 1.1.5, 1.1.7 (L1) | W, S | no | Local password policy weaker than the baseline |
| `account_lockout_weak` | Medium | T1110 | 1.2.1, 1.2.2, 1.2.4 (L1) | W, S | no | Account lockout missing or too lenient |
| `deny_logon_rights_missing` | Low | T1078.001 | 2.2.16 - 2.2.20 (L1) | W, S, DC | no | Guests or local accounts not denied network or remote logon |
| `local_account_rid_hijack` | High | T1098 |  | W, S, DC | no | Local account carries another account's RID (RID hijacking) |
| `local_account_hidden_name` | Medium | T1564.002 |  | W, S | no | Local account named like a computer account |
| `local_privileged_group_member` | High | T1078.003 |  | W, S, DC | no | Built-in group that equals administrator has members |

## Privilege Escalation

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `always_install_elevated` | High | T1548 |  | W, S, DC | yes | AlwaysInstallElevated enabled |
| `service_unquoted_path` | Medium | T1574.009 |  | W, S, DC | no | Service path with spaces and no quotes |
| `service_binary_writable` | High | T1574.010 |  | W, S, DC | no | Service program writable by users |
| `task_binary_writable` | High | T1053.005 |  | W, S, DC | no | Privileged scheduled task runs a user-writable program |
| `autorun_writable` | High | T1547.001 |  | W, S, DC | no | Machine-wide autorun points to a user-writable program |
| `system_path_writable` | High | T1574.007 |  | W, S, DC | no | Folder of the machine PATH writable by users |
| `program_dir_writable` | Medium | T1574.001 |  | W, S, DC | no | Program installed in a folder users can write |
| `vulnerable_driver_present` | High | T1068 |  | W, S, DC | no | Known vulnerable or malicious driver on the host |
| `driver_blocklist_off` | Medium | T1068 |  | W, S, DC | yes | Microsoft vulnerable driver blocklist turned off |
| `spooler_on_dc` | Medium | T1187 |  | DC | yes | Print Spooler running on a domain controller |
| `user_rights_excessive` | Medium | T1134 | 2.2.1 - 2.2.39, Level 1 rights (L1) | W, S, DC | no | User right granted to more principals than the baseline |
| `service_path_ancestor_control` | Medium | T1574.010 |  | W, S, DC | no | Service program under a folder that a non-administrator controls |
| `service_permissions_weak` | High | T1543.003 |  | W, S, DC | no | Service permissions let non-administrators change or delete it |
| `print_point_and_print_weak` | Medium | T1068 | 18.7.8, 18.7.10, 18.7.11 (L1) | W, S, DC | no | Point and Print allows driver installation without elevation |
| `printer_drivers_by_users` | Low | T1068 | 2.3.4.1 (L2) | W, S, DC | yes | Users may install printer drivers |
| `autostart_target_missing` | High | T1574 |  | W, S, DC | no | Program started automatically is missing, and users may create it |
| `psmodulepath_writable` | Medium | T1574 |  | W, S, DC | no | A folder in the machine PSModulePath is writable by users |
| `print_spooler_no_printers` | Medium | T1068 |  | S | yes | Print Spooler running on a server with no printer |
| `named_pipe_writable_by_everyone` | Low | T1559 |  | W, S, DC | no | Named pipe that everyone can write to |

## Persistence

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `persistence_wmi_subscription` | High | T1546.003 |  | W, S, DC | no | WMI event subscription runs a command or a script |
| `persistence_registry_hijack` | High | T1546.012 |  | W, S, DC | no | Code planted in a Windows load point |
| `persistence_credential_capture` | High | T1556.008 |  | W, S, DC | no | Logon component that sees passwords is not Windows' own |
| `persistence_dll_load_point` | High | T1546 |  | W, S, DC | no | Code started by a lesser-known Windows load point |
| `persistence_service_hook` | High | T1543.003 |  | W, S, DC | no | Service loads a DLL from outside Windows or runs a program when it fails |
| `service_hidden` | High | T1564 |  | W, S, DC | no | Service hidden from the service list |
| `scheduled_task_hidden` | High | T1053.005 |  | W, S, DC | no | Scheduled task hidden from the Task Scheduler |
| `scheduled_task_masquerade` | Medium | T1036.004 |  | W, S, DC | no | Task in a Windows folder was not created by Windows |
| `run_dialog_payload` | High | T1204.004 |  | W, S, DC | no | A command was pasted into the Run dialog or the address bar |
| `persistence_logon_script` | Medium | T1037.001 |  | W, S, DC | no | Logon or startup script set on the host |
| `persistence_powershell_profile` | Low | T1546.013 |  | W, S, DC | no | PowerShell profile for every user |
| `persistence_office_hooks` | High | T1137 |  | W, S, DC | no | Office loads or shows something at every start |
| `persistence_ssh_authorized_keys` | Medium | T1098.004 |  | W, S, DC | no | SSH keys give a logon to this host |
| `persistence_bits_job` | High | T1197 |  | W, S, DC | no | BITS job runs a program when it finishes |
| `accessibility_binary_replaced` | High | T1546.008 |  | W, S, DC | no | Logon screen accessibility program replaced |
| `autostart_suspicious_command` | High | T1059 |  | W, S, DC | no | Something that starts by itself runs a downloader or an encoded command |
| `service_install_suspicious` | High | T1543.003 |  | W, S, DC | no | A service was installed from a place a service does not belong |
| `persistence_startup_hook` | Medium | T1547 |  | W, S, DC | no | Startup hook in cmd AutoRun, a screen saver, Active Setup or the user environment |
| `office_addin_unsigned` | Medium | T1137.006 |  | W, S, DC | no | Office add-in that is not signed |

## Logging

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `audit_policy_gaps` | Medium | T1562.002 | 17.1.1, 17.2.1 - 17.2.3, 17.3.1 - 17.3.2, 17.5.1 - 17.5.6, 17.6.1 - 17.6.4, 17.7.1 - 17.7.5, 17.8.1, 17.9.1 - 17.9.5 (L1) | W, S, DC | no | Audit policy gaps |
| `cmdline_audit_off` | Medium | T1562.002 | 18.9.3.1 (L1) | W, S, DC | yes | Command lines missing from process events |
| `powershell_scriptblock_logging_off` | Medium | T1562.002 | 18.10.86.1 (L2) | W, S, DC | yes | PowerShell script block logging off |
| `powershell_v2_enabled` | Medium | T1562.010 |  | W, S, DC | yes | PowerShell 2.0 engine installed |
| `security_log_small` | Low | T1070.001 | 18.10.25.2.2 (L1) | W, S, DC | yes | Security event log too small |
| `event_logs_small` | Low | T1070.001 | 18.10.25.1.2, 18.10.25.4.2 (L1) | W, S, DC | yes | Application or System event log too small |
| `powershell_transcription_off` | Low | T1562.002 | 18.10.86.2 (L2) | W, S, DC | yes | PowerShell transcription off |
| `ntlm_audit_off` | Low | T1557.001 | 2.3.11.11, 2.3.11.12 (L1) | W, S, DC | no | NTLM traffic not audited |
| `powershell_module_logging_off` | Low | T1059.001 |  | W, S, DC | no | PowerShell module logging off |
| `powershell_module_logging_no_modules` | Low | T1562.002 |  | W, S, DC | no | PowerShell module logging on, with no module named |
| `powershell_transcription_no_dir` | Low | T1070 |  | W, S, DC | yes | PowerShell transcription on, with no output directory |
| `event_logging_suppressed` | High | T1562.002 |  | W, S, DC | no | Event logging switched off underneath |
| `event_log_cleared` | High | T1070.001 |  | W, S, DC | no | An event log was cleared recently |
| `log_forwarding_missing` | Low | T1070.001 |  | W, S, DC | no | Event logs are not sent anywhere |
| `sysmon_missing` | Low | T1562.002 |  | W, S, DC | no | No process telemetry: neither Sysmon nor an EDR |

## Patching

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `os_unsupported` | High | T1190 |  | W, S, DC | no | Windows version out of support |
| `os_support_ending` | Low | T1190 |  | W, S, DC | no | Windows support ends soon |
| `updates_stale` | High | T1190 |  | W, S, DC | no | No update installed recently |
| `wu_auto_updates_disabled` | Medium | T1190 | 18.10.92.2.1 (L1) | W, S, DC | yes | Automatic Windows Update turned off by policy |
| `wsus_insecure_transport` | High | T1072 |  | W, S, DC | no | Updates taken from a WSUS server over http |
| `updates_pending` | Medium | T1190 |  | W, S, DC | no | Windows update available but not installed |
| `reboot_overdue` | Low | T1068 |  | W, S, DC | no | Restart overdue: installed updates are not active |

## System Hardening

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `authenticode_padding_check_off` | Low | T1553.002 |  | W, S, DC | no | Stricter Authenticode signature check not enabled (CVE-2013-3900) |
| `autoplay_enabled` | Low | T1091 | 18.10.7.1 - 18.10.7.3 (L1) | W, S, DC | yes | AutoPlay / AutoRun not fully turned off |
| `inactivity_lock_missing` | Low |  | 2.3.7.4 (L1) | W, S, DC | yes | No machine inactivity lock within 15 minutes |
| `logon_banner_missing` | Low |  | 2.3.7.5, 2.3.7.6 (L1) | W, S, DC | no | No logon warning message |
| `interactive_logon_gaps` | Low | T1087 | 2.3.7.1, 2.3.7.2 (L1) | W, S, DC | yes | Logon screen shows the last user or skips CTRL+ALT+DEL |
| `service_should_be_disabled` | Low | T1021 | 5.1 - 5.44, Level 1 services (L1) | W, S | no | Service the baseline says to disable is running or automatic |
| `sehop_disabled` | Medium | T1203 | 18.4.6 (L1) | W, S, DC | yes | SEHOP exploit mitigation disabled |
| `safe_dll_search_off` | Medium | T1574.001 | 18.5.9 (L1) | W, S, DC | yes | Safe DLL search mode disabled |
| `exploit_protection_off` | Medium | T1203 |  | W, S, DC | no | System-wide exploit protection turned off |
| `vbs_policy_gaps` | Low | T1068 | 18.9.5.4, 18.9.5.6, 18.9.5.7 (L1) | W, S | no | Virtualization-based security policy without the newer protections |
| `amsi_provider_signing_off` | Low | T1562.001 |  | W, S, DC | no | AMSI loads unsigned providers |
| `os_hardening_extras` | Low | T1557.001 |  | W, S, DC | no | Optional Windows protections not turned on |
| `server_baseline_gaps` | Low | T1078 | Server 2.3.7.8, 2.3.13.1, 18.9.25.2 (L1) | S, DC | yes | Server setting differs from the CIS Windows Server baseline |
| `terminal_services_server_gaps` | Low | T1563.002 | Server 18.10.57.3.2.1 (L2), 18.10.57.3.11.2 (L1) | S, DC | no | Remote Desktop session settings differ from the CIS Windows Server baseline |
| `explorer_motw_bypass` | Medium | T1553.005 | Server 18.10.29.2 (L1) | S, DC | no | Mark of the Web is not applied to files copied from insecure sources |
| `app_installer_policy_gaps` | Low | T1059 | Server 18.10.18.4, 18.10.18.6 (L1), 18.10.18.7 (L2) | S, DC | no | App Installer (winget) is not restricted per the CIS Windows Server baseline |
| `brave_policy_gaps` | Medium | T1189 |  | W, S, DC | no | Brave policy weaker than the Chrome STIG |
| `script_files_execute_on_open` | Medium | T1204.002 |  | W, S, DC | yes | Script files run when they are double-clicked |
| `removable_media_execute_allowed` | Low | T1091 |  | W | no | Programs can run from removable disks |
| `app_control_not_enforced` | Medium | T1204.002 |  | W, S, DC | no | No application control enforced |
| `app_control_policy_suspect` | Medium | T1562.001 |  | W, S, DC | no | Application control policy names a security agent |
| `browser_cookie_protection_off` | Medium | T1539 |  | W, S, DC | no | Browser session protection turned off by policy |
| `powershell_clm_off` | Low | T1059.001 |  | W, S, DC | no | PowerShell is not held to Constrained Language Mode |
| `netfx3_enabled` | Low | T1562.010 |  | W, S, DC | no | .NET Framework 3.5 (2.0 and 3.0) is enabled |
| `ie11_enabled` | Medium | T1189 |  | W, S, DC | no | Internet Explorer 11 is enabled |
| `office_macro_settings_weak` | Medium | T1566.001 |  | W, S, DC | no | Office macro settings not enforced by policy |
| `office_vba_object_model_trusted` | Medium | T1137 |  | W, S, DC | no | Office trusts programmatic access to the VBA project |
| `office_trusted_location_risky` | Medium | T1204.002 |  | W, S, DC | no | Office trusted location a user or an attacker can fill |
| `sudo_inline_enabled` | Low | T1548.002 |  | W, S | no | Windows sudo runs elevated commands inline |
| `developer_mode_enabled` | Low | T1553 |  | W, S | no | Developer mode on |
| `recall_snapshots_enabled` | Medium | T1113 |  | W | no | Windows Recall can save snapshots of the screen |
| `kernel_dma_protection_off` | Low | T1200 |  | W, S | no | Kernel DMA Protection not available |
| `wsl_distribution_installed` | Low | T1564.006 |  | W, S, DC | no | Linux distribution installed under WSL |
| `client_hypervisor_enabled` | Low | T1564.006 |  | W | no | Hyper-V or Windows Sandbox turned on on a workstation |
| `machine_sid_duplicate` | Medium | T1078.003 |  | W, S | no | Machine SID shared with other hosts |
| `config_drift` | Low | T1112 |  | W, S, DC | no | Settings differ from the rest of the fleet |

## Software

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `kev_software_match` | Low | T1190 |  | W, S, DC | no | Installed software with vulnerabilities known to be exploited (CISA KEV) |
| `software_eol` | Medium | T1203 |  | W, S, DC | no | Installed software no longer supported by its vendor |
| `software_cve` | Medium | T1203 |  | W, S, DC | no | Installed software version with known vulnerabilities |
| `software_outdated` | Low | T1203 |  | W, S, DC | no | Installed software behind the latest release of its line |
| `bloatware_installed` | Low | T1176 |  | W, S | no | Preinstalled games, consumer apps or antivirus trials |
| `browser_extension_malicious` | High | T1176 |  | W, S, DC | no | Browser extension removed from the store or known to be malicious |
| `browser_extension_sideloaded` | Medium | T1176 |  | W, S, DC | no | Browser extension installed outside the store |
| `browser_extension_not_allowed` | Medium | T1176 |  | W, S, DC | no | Browser extension not on the approved list |
| `browser_extension_broad_access` | Low | T1176 |  | W, S, DC | no | Browser extension can read and change every website |

## Privacy

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `telemetry_active` | Low |  |  | W, S, DC | no | Windows diagnostic data (telemetry) is sent beyond the required level |

## DISA STIG

| ID | Severity | MITRE | CIS | Roles | Fix script | Title |
|---|---|---|---|---|---|---|
| `stig_windows10` | Medium | T1112 |  | W | no | Windows 10 setting differs from the DISA STIG |
| `stig_windows11` | Medium | T1112 |  | W | no | Windows 11 setting differs from the DISA STIG |
| `stig_server2016` | Medium | T1112 |  | S, DC | no | Windows Server 2016 setting differs from the DISA STIG |
| `stig_server2019` | Medium | T1112 |  | S, DC | no | Windows Server 2019 setting differs from the DISA STIG |
| `stig_server2022` | Medium | T1112 |  | S, DC | no | Windows Server 2022 setting differs from the DISA STIG |
| `stig_server2025` | Medium | T1112 |  | S, DC | no | Windows Server 2025 setting differs from the DISA STIG |
| `stig_defender` | Medium | T1562.001 |  | W, S, DC | no | Microsoft Defender Antivirus setting differs from the DISA STIG |
| `stig_firewall` | Medium | T1562.004 |  | W, S, DC | no | Windows Firewall setting differs from the DISA STIG |
| `stig_edge` | Medium | T1189 |  | W, S, DC | no | Microsoft Edge policy differs from the DISA STIG |
| `stig_chrome` | Medium | T1189 |  | W, S, DC | no | Google Chrome policy differs from the DISA STIG |
| `stig_firefox` | Medium | T1189 |  | W, S, DC | no | Mozilla Firefox policy differs from the DISA STIG |
| `stig_office` | Medium | T1204.002 |  | W, S, DC | no | Microsoft 365 Apps policy differs from the DISA STIG |
| `stig_adobe` | Medium | T1204.002 |  | W, S, DC | no | Adobe Acrobat policy differs from the DISA STIG |

## Recent attacks 2022-2026

The vectors behind the attacks and research most reported between 2022 and 2026, the condition each one needs on a Windows host, and the checks that look for that condition. A check in this table does not detect the attack: it reports the setting or the leftover the attack needs, before or after the fact. Only the checks in the Checks column decide whether a host is exposed; the Context column holds checks that make the vector easier or worse but are not the condition itself, so they are reported next to it and never mark a host exposed on their own.

| Attack or vector | Years | What it needs on the host | Checks | Context |
|---|---|---|---|---|
| ClickFix and FileFix paste-and-run lures | 2024-26 | the victim pastes a command into the Run dialog or the Explorer address bar; Windows keeps it in RunMRU / TypedPaths | `run_dialog_payload` | `lolbin_outbound_not_blocked`, `script_files_execute_on_open` |
| Port forwarding for pivoting (netsh portproxy, as in CISA AA24-038A) | 2023-26 | a portproxy rule on a host that may reach the target segment | `network_port_proxy` | `firewall_inbound_user_program`, `risky_listener` |
| Infostealers reading the browser session store | 2024-26 | the browser's app-bound encryption of the session store turned off by policy | `browser_cookie_protection_off` | `credential_manager_saved`, `network_credentials_stored` |
| Malicious or hijacked browser extensions | 2023-26 | an extension with broad permissions, sideloaded or pulled from the store after the fact | `browser_extension_malicious`, `browser_extension_sideloaded`, `browser_extension_broad_access`, `browser_extension_not_allowed` |  |
| Bring your own vulnerable driver (BYOVD) | 2022-26 | a vulnerable signed driver on the host, the Microsoft blocklist off, or driver signing weakened | `vulnerable_driver_present`, `driver_blocklist_off`, `boot_integrity_weakened` | `hvci_off` |
| An application control policy used to stop the security agent (Krueger-style) | 2024-26 | a code integrity policy in force whose rules name the agent's binaries | `app_control_policy_suspect` |  |
| Turning the antivirus off before the payload | 2022-26 | tamper protection off, an exclusion the payload can live in, threats set to allow, or the service stopped | `defender_tamper_off`, `defender_exclusion`, `defender_threat_action_allow`, `defender_service_disabled`, `defender_realtime_off`, `edr_agent_stopped`, `defender_recent_detection` | `defender_asr_exclusion_broad` |
| Event logging silenced so the intrusion leaves no trace | 2022-26 | the event log service or its autologgers stopped while the audit policy still reads as correct | `event_logging_suppressed`, `event_log_cleared` | `audit_policy_gaps`, `security_log_small`, `log_forwarding_missing` |
| LSASS credential dumping | 2022-26 | LSASS not a protected process, Credential Guard off or unlocked, WDigest storing clear text | `lsa_not_protected`, `credential_guard_off`, `credential_guard_no_lock`, `wdigest_cleartext` | `cached_logons_high` |
| Coercion and NTLM relay (PetitPotam and its successors) | 2021-26 | SMB or LDAP accepting unsigned, unbound authentication, which is what a relayed session lands on | `ldap_server_signing_off`, `ldap_client_signing_off`, `smb_server_signing_not_required`, `smb_client_signing_not_required`, `ntlm_weak_lmcompat` | `webclient_webdav_enabled` |
| Name resolution poisoning with Responder or Inveigh | 2022-26 | LLMNR, NBT-NS, mDNS or WPAD still answering on the host | `llmnr_enabled`, `netbios_enabled`, `mdns_enabled`, `wpad_not_disabled` |  |
| PrintNightmare and the driver install path | 2021-26 | Point and Print without the admin restriction, users allowed to install drivers, or a spooler running where nothing prints | `print_point_and_print_weak`, `printer_drivers_by_users`, `spooler_on_dc`, `print_spooler_no_printers` |  |
| Netlogon secure channel weakened (Zerologon family) | 2020-26 | signing, sealing or strong keys not required on the secure channel | `dc_netlogon_policy_weak`, `secure_channel_unprotected` | `dc_security_policy_gaps` |
| Mark of the Web and installer protocol bypasses (Follina, ms-appinstaller) | 2022-26 | the zone marker stripped on copy, the App Installer protocol open, or script types running on open | `explorer_motw_bypass`, `app_installer_policy_gaps`, `script_files_execute_on_open` | `removable_media_execute_allowed` |
| Tarrask hidden scheduled task | 2022-26 | a task or service whose registry entry has no security descriptor, so Windows does not list it | `scheduled_task_hidden`, `service_hidden` |  |
| A task or service parked among Windows' own | 2022-26 | an entry in a Microsoft folder created by someone else, or a service hook pointing elsewhere | `scheduled_task_masquerade`, `persistence_service_hook` | `autostart_suspicious_command` |
| WMI event subscription persistence | 2022-26 | a permanent consumer bound to a filter on the host | `persistence_wmi_subscription` |  |
| DLL load points inside trusted processes (AppInit, COR_PROFILER, IFEO, netsh, LSA, print monitors) | 2022-26 | a load point whose DLL is not Windows' own | `persistence_dll_load_point`, `persistence_registry_hijack`, `persistence_credential_capture`, `persistence_startup_hook` | `amsi_provider_signing_off` |
| DLL hijacking and planting in writable folders | 2022-26 | a program folder, PATH entry, service or task binary a non-administrator can write | `program_dir_writable`, `system_path_writable`, `service_binary_writable`, `task_binary_writable`, `service_unquoted_path`, `service_path_ancestor_control`, `autorun_writable`, `psmodulepath_writable` | `safe_dll_search_off` |
| Office macros as the way in (trusted locations, unsigned macros) | 2022-26 | a trusted location on a share or in a folder the user fills, or macro settings left to the user instead of enforced by policy | `office_trusted_location_risky`, `office_macro_settings_weak` | `office_vba_object_model_trusted`, `persistence_office_hooks`, `office_addin_unsigned` |
| Updates taken over an unauthenticated channel (WSUS attack tooling) | 2015-26 | a WSUS server set by policy over http, or a user-level proxy in front of update detection | `wsus_insecure_transport` |  |
| BitLocker bypass through the recovery environment | 2024-26 | a disk that unlocks itself (TPM only) with WinRE enabled and an unserviced recovery image | `winre_bitlocker_exposure`, `bitlocker_tpm_only`, `bitlocker_unlock_exposure` | `bitlocker_os_volume_off` |
| Remote monitoring tools used for hands-on-keyboard access | 2022-26 | a remote access or RMM tool installed, or RDP open with weak settings | `remote_access_tool`, `rdp_enabled_workstation`, `rdp_nla_disabled`, `remote_session_takeover` | `rdp_policy_gaps`, `winrm_trusted_hosts_any` |
| OpenSSH on Windows as a way back in | 2023-26 | the OpenSSH server installed with keys in administrators_authorized_keys | `persistence_ssh_authorized_keys` | `risky_listener` |
| BITS jobs that fetch and run the payload | 2022-26 | a BITS job with a notify command, retried by Windows for weeks | `persistence_bits_job` |  |
| Logon screen and accessibility backdoors | 2022-26 | a replaced accessibility binary, or a credential provider of someone else's | `accessibility_binary_replaced`, `persistence_credential_capture` | `persistence_registry_hijack` |
| CredSSP and delegation abuse (CVE-2018-0886 and the delegation policies) | 2018-26 | unpatched CredSSP peers accepted, or credentials delegated to any server | `credssp_encryption_oracle_weak`, `credential_delegation_any_server` | `remote_credential_guard_off` |
| SMBv1 and the EternalBlue family | 2017-26 | the SMBv1 server or its client driver still enabled | `smb1_server_enabled`, `smb1_client_driver_enabled` |  |
| Reuse of a local account nobody watches | 2022-26 | an enabled local account unused for months, a local password shared with other hosts, or no LAPS | `local_account_dormant`, `local_admin_password_shared`, `laps_not_configured` | `local_account_password_never_expires`, `builtin_admin_enabled` |
| Credentials left on disk and picked up later | 2022-26 | an answer file, a Group Policy Preferences password, PowerShell history or a saved credential | `unattend_credentials`, `gpp_cpassword_cached`, `powershell_history_secrets`, `credential_manager_saved`, `developer_secrets_on_disk` | `service_domain_account` |
| Ransomware clearing the way back (shadow copies, recovery, restore points) | 2022-26 | shadow copies turned off, so there is nothing on the host to restore from | `shadow_copies_disabled` | `controlled_folder_access_off`, `defender_network_blocks_off`, `asr_standard_rules_missing` |
| Exploitation of a known vulnerability in installed software | 2022-26 | a product on the host with a published, exploited vulnerability, or one out of support | `kev_software_match`, `software_cve`, `software_eol`, `os_unsupported` | `updates_stale`, `updates_pending` |
| Bootkits that run before Windows (BlackLotus and its successors) | 2023-26 | Secure Boot off, or still on the expired 2011 certificate chain that cannot receive the revocations, with test signing or a weak boot configuration on top | `secure_boot_ca_2023_missing`, `secure_boot_off`, `boot_integrity_weakened` | `winre_bitlocker_exposure`, `kernel_dma_protection_off` |
| Active Directory Certificate Services abuse (Certified Pre-Owned, ESC1 to ESC16) | 2021-26 | a certification authority with a flag set that lets a low-privileged account obtain a certificate for an administrator | `adcs_ca_weak_config` | `ldap_server_signing_off`, `dc_netlogon_policy_weak` |
| PsExec-style lateral movement and service installs | 2022-26 | the Remote Registry service on, SAMR open to every user, and the System log holding a service installed from a share or a user folder | `service_install_suspicious`, `remote_registry_running`, `restrict_remote_sam_missing` | `local_admin_password_shared`, `remote_uac_token_filter_off` |
| Cloud keys and tokens stolen from developer profiles (npm worms, infostealers) | 2024-26 | AWS, Azure, Kubernetes, Git, npm or SSH secrets kept in clear in the profile of a user | `developer_secrets_on_disk` | `powershell_history_secrets`, `credential_manager_saved` |

### What these checks do not cover

A host snapshot is a configuration, not a stream of events. These are the vectors of the same years that HostBadger deliberately says nothing about, and why.

| Not covered | Why |
|---|---|
| Process injection and in-memory loaders | runtime behaviour: nothing in a host's configuration shows it. The checks here only remove the conditions (application control, ASR, exploit protection); detection belongs to an EDR. |
| Active Directory attack paths (Kerberoasting, delegation, AD CS templates, dMSA abuse) | the evidence is in the directory, not on the host. HostBadger judges only what a member or a domain controller shows locally (signing, channel binding, RC4, DSRM). |
| Server application vulnerabilities (Exchange, SharePoint, web stacks) | they need the product's own state and logs. HostBadger sees the installed version, so software_cve and kev_software_match can place it, and nothing more. |
| Secure Boot revocation state (bootkits of the BlackLotus family) | the revocation list lives in a UEFI variable the collector does not read. secure_boot_off and boot_integrity_weakened say only whether Secure Boot and driver signing are on. |
| Firmware and hardware implants, Kernel DMA attacks on an unlocked machine | below the operating system. Only the policy side is judged (bitlocker_policy_gaps for the DMA setting, secure_boot_off, hvci_off). |
| Phishing, consent phishing and anything that happens in the identity provider | no local evidence. run_dialog_payload catches only the paste-and-run kind, once it reaches the host. |
| Cloud and token theft after the host (session tokens, OAuth grants, device code flows) | outside the host's configuration. browser_cookie_protection_off and credential_manager_saved cover the local store, not what was done with it. |
| Supply chain compromise of a signed update | a correctly signed package from the real vendor leaves nothing wrong on the host. trusted_publisher_added and root_ca_added catch only a certificate someone added locally. |
| Hands-on-keyboard command execution as it happens | HostBadger reads a snapshot, not a stream. It sees the command lines that persistence leaves behind (autostart_suspicious_command, run_dialog_payload), not the session. |

## Attack paths

The chains in `data\attack-paths.json`, stage by stage, with the checks that look for the condition each stage needs. The report draws one chain per path, for a single host: a stage is filled when a check of it reports that condition there, grey when nothing about it could be judged, plain when every judged check of it is clean. A complete chain means every stage has an enabling condition on that one host; it is evidence, not proof that anyone walked it, and the chains are documentation of what the checks mean together, not a new kind of detection.

### Paste-and-run lure to credential theft

The ClickFix and FileFix lures of 2024-26 need no exploit: the user pastes the command, the script layer runs it, the antivirus is out of the way, and the credentials are read out of LSASS. Judged on: workstation, server.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | the user can be talked into running a pasted command, and Windows does not stop a downloaded script | `run_dialog_payload`, `script_files_execute_on_open`, `explorer_motw_bypass`, `smartscreen_off` |
| Execution | an interpreter that runs unconstrained and can reach the internet | `lolbin_outbound_not_blocked`, `powershell_clm_off`, `powershell_v2_enabled`, `powershell_scriptblock_logging_off` |
| Defence evasion | the antivirus can be blinded or does not cover the drop folder | `defender_tamper_off`, `defender_exclusion`, `defender_realtime_off`, `asr_standard_rules_missing` |
| Credential access | credentials readable in memory or kept in the local cache | `lsa_not_protected`, `wdigest_cleartext`, `credential_guard_off`, `cached_logons_high` |
| Lateral movement | a reusable secret or an unauthenticated path to the next host | `smb_client_signing_not_required`, `local_admin_password_shared`, `winrm_insecure_auth` |

### Macro document to persistence

The oldest chain still in use: an Office document that is allowed to run code, an interpreter that fetches the next stage, and a load point that survives the reboot. Judged on: workstation, server.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | a document can run code without a prompt, or from a folder that is trusted | `office_macro_settings_weak`, `office_trusted_location_risky`, `office_vba_object_model_trusted` |
| Execution | a signed Windows binary can fetch and run the next stage | `lolbin_outbound_not_blocked`, `script_files_execute_on_open`, `powershell_clm_off` |
| Persistence | a load point the payload can write and that starts it again | `persistence_office_hooks`, `persistence_powershell_profile`, `persistence_registry_hijack`, `autostart_suspicious_command`, `autorun_writable`, `office_addin_unsigned` |

### Standard user to SYSTEM

Code running as the logged-on user becomes SYSTEM by writing a file or a registry value that a privileged process reads, and the elevation prompt does not get in the way. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Privilege escalation | a place a non-administrator can write that a privileged process loads or starts | `service_unquoted_path`, `service_binary_writable`, `service_permissions_weak`, `service_path_ancestor_control`, `task_binary_writable`, `system_path_writable`, `program_dir_writable`, `always_install_elevated`, `autorun_writable`, `autostart_target_missing`, `safe_dll_search_off` |
| Defence evasion | elevation happens without a prompt, or the administrator token is handed over unfiltered | `uac_disabled`, `uac_admin_no_prompt`, `uac_admin_protection_off`, `uac_hardening_gaps`, `remote_uac_token_filter_off` |
| Credential access | once elevated, the credentials in memory are readable | `lsa_not_protected`, `wdigest_cleartext`, `credential_guard_off` |
| Persistence | a privileged load point to come back through | `persistence_service_hook`, `persistence_dll_load_point`, `persistence_wmi_subscription`, `service_hidden`, `scheduled_task_hidden` |

### Vulnerable driver to the kernel and the security agent

Bring your own vulnerable driver: a signed driver with a known flaw gives kernel access, and from there the agent that would have reported the rest is stopped. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Privilege escalation | a vulnerable signed driver can be loaded, or the blocklist and the integrity settings are off | `vulnerable_driver_present`, `driver_blocklist_off`, `boot_integrity_weakened`, `hvci_off`, `vbs_policy_gaps` |
| Defence evasion | the security agent is missing or can be turned off, and the event log keeps no trace of it | `edr_agent_stopped`, `edr_expected_missing`, `defender_service_disabled`, `defender_tamper_off`, `app_control_policy_suspect`, `event_logging_suppressed` |
| Credential access | credentials not held in an isolated process | `lsa_not_protected`, `credential_guard_off`, `credential_guard_no_lock` |

### Name resolution relay to lateral movement

A broadcast name lookup nobody needs is answered by the attacker, the authentication that follows is relayed, and the next service accepts it because nothing is signed. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | a broadcast or legacy name lookup an attacker on the segment can answer | `llmnr_enabled`, `netbios_enabled`, `mdns_enabled`, `wpad_not_disabled`, `webclient_webdav_enabled` |
| Credential access | the authentication that follows is weak enough to be used again | `ntlm_weak_lmcompat`, `lm_hash_stored`, `ntlm_min_session_security_weak`, `ntlm_audit_off` |
| Lateral movement | a service that accepts a relayed session because nothing is signed | `smb_server_signing_not_required`, `smb_client_signing_not_required`, `ldap_client_signing_off`, `ldap_server_signing_off`, `ldap_client_encryption_weak`, `smb_encryption_off` |

### Exposed remote service to session takeover

The way in is a service that answers from the network; the way on is the credentials that service is allowed to hand to the next hop, or a session already open on the host. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | a service answering from the network, or a firewall that does not stop it | `rdp_enabled_workstation`, `rdp_nla_disabled`, `rdp_policy_gaps`, `risky_listener`, `firewall_default_inbound_allow`, `firewall_profile_disabled`, `firewall_inbound_user_program`, `remote_access_tool` |
| Credential access | credentials delegated to whatever host asks, or an authentication the host does not pin | `credential_delegation_any_server`, `credssp_encryption_oracle_weak`, `winrm_trusted_hosts_any`, `remote_credential_guard_off` |
| Lateral movement | a session to take over, a pivot to set up, or one password that opens every host | `remote_session_takeover`, `network_port_proxy`, `local_admin_password_shared`, `winrm_insecure_auth` |

### Stolen laptop to the data on the disk

No network is involved: the disk is read in another machine, or the recovery environment and an unattended unlock give the session away. Judged on: workstation.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | the volume can be read without the user, the session is left unlocked, or the boot chain can be changed | `bitlocker_os_volume_off`, `bitlocker_tpm_only`, `bitlocker_weak_encryption`, `bitlocker_data_volume_off`, `secure_boot_off`, `winre_bitlocker_exposure`, `bitlocker_unlock_exposure`, `inactivity_lock_missing` |
| Credential access | secrets kept on that disk: cached logons, a stored password, an automatic logon | `cached_logons_high`, `lm_hash_stored`, `autologon_enabled`, `credential_manager_saved`, `windows_hello_software_keys` |

### Browser extension to the session cookies

The infostealer campaigns of 2024-26 do not need the password: an extension with broad access, or an unprotected cookie store, hands over a session that is already authenticated. Judged on: workstation, server.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | an extension that can read every page, sideloaded or pulled from the store after the fact | `browser_extension_malicious`, `browser_extension_sideloaded`, `browser_extension_broad_access`, `browser_extension_not_allowed` |
| Credential access | a session store or a credential store that can be read from the user's own session | `browser_cookie_protection_off`, `credential_manager_saved`, `network_credentials_stored`, `powershell_history_secrets` |

### Ransomware with the brakes off

What turns an infection into an outage is not the encryption but what is missing around it: no behaviour blocking, no shadow copies to restore from, writable shares to spread into. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Defence evasion | behaviour blocking and folder protection are not in the way | `defender_tamper_off`, `controlled_folder_access_off`, `asr_standard_rules_missing`, `asr_other_rules_not_blocking`, `defender_network_protection_off`, `defender_threat_action_allow`, `defender_protection_features_off` |
| Impact | nothing to restore from, and a share to spread the damage through | `shadow_copies_disabled`, `share_writable_by_everyone`, `event_logging_suppressed`, `smb_insecure_guest_auth` |

### Domain controller taken from the network

The chain that ends a domain: a service on the controller that answers anyone, authentication that can be downgraded or replayed, and a privileged logon nothing restricts. Judged on: dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | a service on the controller that answers from the network, or a channel it does not protect | `spooler_on_dc`, `dc_netlogon_policy_weak`, `ldap_server_signing_off`, `dc_security_policy_gaps`, `secure_channel_unprotected` |
| Credential access | authentication that can be downgraded, accounts that can be listed without credentials, or a recovery account that answers from the network | `kerberos_rc4_allowed`, `lsa_not_protected`, `dsrm_network_logon`, `lsa_weak_auth_options`, `service_domain_account`, `anonymous_sam_enum` |
| Lateral movement | a privileged logon nothing restricts, or a session path onto the controller itself | `user_rights_excessive`, `deny_logon_rights_missing`, `terminal_services_server_gaps`, `winrm_insecure_auth`, `smb_server_signing_not_required` |

### Known-vulnerable software to code on the host

The way in that needs no lure: a browser, a reader, a VPN client or a server component with a published flaw, none of the mitigations that would stop the exploit from becoming code, and an antivirus that can be set aside before the payload lands. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | software with a known flaw, or a version that no longer gets fixes | `software_cve`, `kev_software_match`, `software_eol`, `software_outdated`, `os_unsupported`, `updates_stale`, `updates_pending`, `ie11_enabled` |
| Execution | none of the mitigations that would stop the exploit from turning into code | `exploit_protection_off`, `asr_standard_rules_missing`, `app_control_not_enforced`, `safe_dll_search_off`, `sehop_disabled`, `amsi_provider_signing_off` |
| Defence evasion | an antivirus that can be set aside, does not look where the payload lands, or is told to let it run | `defender_tamper_off`, `defender_exclusion`, `defender_realtime_off`, `defender_threat_action_allow`, `defender_signatures_stale` |

### Anonymous access to a local administrator account

Nothing is exploited: the host answers a request that carries no credentials, says which accounts it has, accepts a password that is weak, missing or replayed, and the account that opens it opens the next host too. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | the host answers a request that carries no credentials | `smb1_server_enabled`, `null_session_access`, `anonymous_shares_enum`, `force_guest_sharing_model`, `guest_enabled`, `smb_insecure_guest_auth` |
| Credential access | the accounts can be listed, and a password guessed, left blank or replayed | `anonymous_sam_enum`, `everyone_includes_anonymous`, `blank_password_network_logon`, `local_account_password_not_required`, `account_lockout_weak`, `password_policy_weak`, `lm_hash_stored`, `smb_plaintext_password` |
| Lateral movement | the account that opens this host is privileged, and not unique to it | `local_admin_password_shared`, `laps_not_configured`, `local_privileged_group_member`, `builtin_admin_enabled`, `winrm_insecure_auth` |

### Print spooler to SYSTEM

PrintNightmare and the point-and-print bypasses after it: a spooler running where nothing prints, a driver a non-administrator is allowed to install, and the print load point it leaves behind starts as SYSTEM at every boot. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Privilege escalation | a spooler that runs where it is not needed, and a driver a non-administrator may install | `print_point_and_print_weak`, `printer_drivers_by_users`, `print_spooler_no_printers`, `spooler_on_dc` |
| Persistence | a load point the spooler itself reads at every boot | `persistence_dll_load_point`, `persistence_registry_hijack`, `autostart_suspicious_command` |
| Defence evasion | nothing that stops an unexpected driver from loading, or records that it did | `defender_tamper_off`, `app_control_not_enforced`, `event_logging_suppressed`, `edr_agent_stopped` |

### Secrets left on the disk to a privileged account

The credentials are not taken out of memory, they are found: an answer file from the deployment, a cached group policy preference, a password in the vault or a key in a profile, belonging to an account that is an administrator here and on the next host. Judged on: workstation, server, dc.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Credential access | a secret written on the disk and readable from a session on this host | `unattend_credentials`, `gpp_cpassword_cached`, `powershell_history_secrets`, `credential_manager_saved`, `network_credentials_stored`, `persistence_ssh_authorized_keys` |
| Privilege escalation | the account that secret belongs to is privileged on this host | `local_privileged_group_member`, `local_admin_member`, `laps_not_configured`, `local_account_password_never_expires` |
| Lateral movement | the same secret is accepted by the next host | `local_admin_password_shared`, `winrm_insecure_auth`, `smb_client_signing_not_required`, `service_domain_account` |

### Removable media to execution

The USB drop and the walk-up: the media runs on insert or the file runs on a double click, the interpreter is unconstrained, and a load point keeps it after the stick is gone. Judged on: workstation, server.

| Stage | What it needs on the host | Checks |
|---|---|---|
| Initial access | media that runs on insert, or a file that runs on a double click with nothing to warn about where it came from | `autoplay_enabled`, `removable_media_execute_allowed`, `script_files_execute_on_open`, `explorer_motw_bypass`, `smartscreen_off` |
| Execution | an interpreter that runs unconstrained, and no list of what may run | `powershell_clm_off`, `powershell_v2_enabled`, `lolbin_outbound_not_blocked`, `app_control_not_enforced` |
| Persistence | a load point the payload can write and that starts it again | `autorun_writable`, `persistence_registry_hijack`, `autostart_suspicious_command`, `persistence_logon_script` |

## DISA STIG rules read by the stig_* checks

The registry rules of the DISA STIGs (STIG content published by DISA). Each rule is one finding when the host differs; the collector reads exactly those values and nothing else. Rules that need an organization decision (a banner text, an approved URL list) are left out. Browser and Office rules are judged only when the product is installed; Office rules are per-user policies and are judged on the user profiles that were loaded when the snapshot was taken.

The catalog (`data\stig-catalog.json`) was built on 2026-10-15 from the PowerSTIG releases below; every release in this table comes from the catalog itself, not from this document.

| Product | STIG release | Rules | CAT I | CAT II | CAT III |
|---|---|---|---|---|---|
| `stig_adobe` | Adobe Acrobat Reader DC Continuous V2R1 | 26 | 0 | 16 | 10 |
| `stig_adobe` | Adobe Acrobat Pro DC Continuous V2R1 | 22 | 0 | 11 | 11 |
| `stig_windows10` | Windows 10 V3R6 | 137 | 17 | 105 | 15 |
| `stig_windows11` | Windows 11 V2R7 | 133 | 16 | 103 | 14 |
| `stig_defender` | Microsoft Defender Antivirus V2R8 | 67 | 4 | 63 | 0 |
| `stig_firewall` | Windows Defender Firewall V2R2 | 38 | 6 | 14 | 18 |
| `stig_edge` | Microsoft Edge V2R5 | 53 | 0 | 48 | 5 |
| `stig_chrome` | Google Chrome V2R11 | 40 | 0 | 39 | 1 |
| `stig_firefox` | Mozilla Firefox V6R7 | 43 | 1 | 40 | 2 |
| `stig_office` | Microsoft Office 365 ProPlus V3R5 | 127 | 1 | 126 | 0 |
| `stig_server2016` | Windows Server 2016 V2R10 (DC + member) | 200 | 25 | 161 | 14 |
| `stig_server2019` | Windows Server 2019 V3R8 (DC + member) | 200 | 25 | 159 | 16 |
| `stig_server2022` | Windows Server 2022 V2R8 (DC + member) | 201 | 25 | 160 | 16 |
| `stig_server2025` | Windows Server 2025 V1R1 (DC + member) | 188 | 21 | 151 | 16 |

## ACSC Essential Eight requirements judged from a host

The requirements of the ASD Essential Eight Maturity Model (November 2023) that a host shows, in the ASD wording, with the checks that judge them. The dashboard gives each strategy the highest maturity level whose requirements here, and those of the levels below, are all met. The other requirements (vulnerability scanning cadence, central logging, multi-factor authentication, backups, processes) need evidence a host does not hold, so the level is an upper bound. Multi-factor authentication and regular backups have no requirement a host shows.

| Strategy | ML | Requirement | Checks | Notes |
|---|---|---|---|---|
| Patch applications | 1 | Patches, updates or other vendor mitigations for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within two weeks of release. | `software_outdated` | judged on the applications HostBadger can place on a release line (needs the release data) |
| Patch applications | 1 | Office productivity suites, web browsers and their extensions, email clients, PDF software, Adobe Flash Player, and security products that are no longer supported by vendors are removed. | `software_eol` |  |
| Patch applications | 2 | Patches, updates or other vendor mitigations for vulnerabilities in applications other than office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within one month of release. | `software_outdated` | judged on the applications HostBadger can place on a release line (needs the release data) |
| Patch applications | 3 | Patches, updates or other vendor mitigations for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist. | `software_cve` | finding matching `in the CISA KEV catalog`; the installed version has a vulnerability in the CISA KEV catalog (working exploits), judged by version (needs the CVE data) |
| Patch applications | 3 | Applications other than office productivity suites, web browsers and their extensions, email clients, PDF software, Adobe Flash Player, and security products that are no longer supported by vendors are removed. | `software_eol` |  |
| Patch operating systems | 1 | Patches, updates or other vendor mitigations for vulnerabilities in operating systems of workstations, non-internet-facing servers and non-internet-facing network devices are applied within one month of release. | `updates_stale`, `updates_pending` | the date of the last Windows update, and the pending updates when the snapshot searched for them |
| Patch operating systems | 1 | Operating systems that are no longer supported by vendors are replaced. | `os_unsupported` |  |
| Restrict administrative privileges | 1 | Privileged users are assigned a dedicated privileged user account to be used solely for duties requiring privileged access. | `local_admin_member` | an account other than the built-in Administrator in the local Administrators group is usually an everyday account with admin rights |
| Restrict administrative privileges | 2 | Credentials for break glass accounts, local administrator accounts and service accounts are long, unique, unpredictable and managed. | `laps_not_configured` | the local administrator account (LAPS), on domain members |
| Restrict administrative privileges | 3 | Memory integrity functionality is enabled. | `hvci_off` |  |
| Restrict administrative privileges | 3 | Local Security Authority protection functionality is enabled. | `lsa_not_protected` |  |
| Restrict administrative privileges | 3 | Credential Guard functionality is enabled. | `credential_guard_off` |  |
| Restrict administrative privileges | 3 | Remote Credential Guard functionality is enabled. | `remote_credential_guard_off` | domain members |
| Application control | 1 | Application control is implemented on workstations. | `app_control_not_enforced` | roles: W |
| Application control | 3 | Application control is implemented on non-internet-facing servers. | `app_control_not_enforced` | roles: S, DC; Maturity Level Two already asks for it on internet-facing servers |
| Application control | 3 | Microsoft's vulnerable driver blocklist is implemented. | `driver_blocklist_off` |  |
| Restrict Microsoft Office macros | 1 | Microsoft Office macros in files originating from the internet are blocked. | `office_macro_settings_weak` | with Microsoft Office; finding matching `Office macros from the internet` |
| Restrict Microsoft Office macros | 1 | Microsoft Office macro antivirus scanning is enabled. | `office_macro_settings_weak` | with Microsoft Office; finding matching `Office macro antivirus scanning` |
| Restrict Microsoft Office macros | 1 | Microsoft Office macro security settings cannot be changed by users. | `office_macro_settings_weak` | with Microsoft Office; finding matching `Office macro security settings`; the macro security level set by policy in Word, Excel and PowerPoint |
| Restrict Microsoft Office macros | 2 | Microsoft Office macros are blocked from making Win32 API calls. | `asr_other_rules_not_blocking` | with Microsoft Office; finding matching `Block Win32 API calls from Office macros`; the attack surface reduction rule |
| Restrict Microsoft Office macros | 3 | Only Microsoft Office macros running from within a sandboxed environment, a Trusted Location or that are digitally signed by a trusted publisher are allowed to execute. | `office_macro_settings_weak` | with Microsoft Office; finding matching `signed or trusted only` |
| User application hardening | 1 | Internet Explorer 11 is disabled or removed. | `ie11_enabled` |  |
| User application hardening | 1 | Web browsers do not process Java from the internet. | `ie11_enabled` | current browsers cannot run Java applets; IE11 was the last one that did |
| User application hardening | 2 | Web browsers are hardened using ASD and vendor hardening guidance, with the most restrictive guidance taking precedence when conflicts occur. | `stig_edge`, `stig_chrome`, `stig_firefox` | judged against the DISA STIG of each installed browser, not the ASD guide |
| User application hardening | 2 | Microsoft Office is blocked from creating child processes. | `asr_other_rules_not_blocking` | with Microsoft Office; finding matching `Block all Office applications from creating child processes`; the attack surface reduction rule |
| User application hardening | 2 | Microsoft Office is blocked from creating executable content. | `asr_other_rules_not_blocking` | with Microsoft Office; finding matching `Block Office applications from creating executable content`; the attack surface reduction rule |
| User application hardening | 2 | Microsoft Office is blocked from injecting code into other processes. | `asr_other_rules_not_blocking` | with Microsoft Office; finding matching `Block Office applications from injecting code into other processes`; the attack surface reduction rule |
| User application hardening | 2 | Microsoft Office is configured to prevent activation of Object Linking and Embedding packages. | `office_macro_settings_weak` | with Microsoft Office; finding matching `Office OLE packages` |
| User application hardening | 2 | Office productivity suites are hardened using ASD and vendor hardening guidance, with the most restrictive guidance taking precedence when conflicts occur. | `stig_office` | with Microsoft Office; judged against the DISA Microsoft 365 Apps STIG, not the ASD guide |
| User application hardening | 2 | PDF software is blocked from creating child processes. | `asr_other_rules_not_blocking` | finding matching `Block Adobe Reader from creating child processes`; the attack surface reduction rule (Adobe Reader) |
| User application hardening | 2 | PDF software is hardened using ASD and vendor hardening guidance, with the most restrictive guidance taking precedence when conflicts occur. | `stig_adobe` | Adobe Acrobat, judged against its DISA STIG |
| User application hardening | 2 | PowerShell module logging, script block logging and transcription events are centrally logged. | `powershell_scriptblock_logging_off`, `powershell_module_logging_off` | only the local side: the logging is turned on (central collection is not visible from a host) |
| User application hardening | 2 | Command line process creation events are centrally logged. | `cmdline_audit_off` | only the local side: the command line is recorded (central collection is not visible from a host) |
| User application hardening | 3 | .NET Framework 3.5 (includes .NET 2.0 and 3.0) is disabled or removed. | `netfx3_enabled` |  |
| User application hardening | 3 | Windows PowerShell 2.0 is disabled or removed. | `powershell_v2_enabled` |  |
| User application hardening | 3 | PowerShell is configured to use Constrained Language Mode. | `powershell_clm_off` |  |

## NIS2: ACN basic measures judged from a host

The requirements of the basic security measures of the Italian National Cybersecurity Agency (ACN Determinazione 379907/2025, D.Lgs. 138/2024: Allegato 1 for soggetti importanti, Allegato 2 for soggetti essenziali) that a host shows, in ACN's wording (`data\acn-nis2-measures.json`), with the checks that give evidence about them. The dashboard lists those with a finding against them. The other requirements (governance, risk and vulnerability plans, inventories, backups, multi-factor authentication, training, incident handling, documented procedures) need evidence a host does not hold: no contrary evidence on a host is not compliance.

| Measure | Point | Requirement (ACN) | Checks | Notes |
|---|---|---|---|---|
| ID.AM-02 | 1 | È mantenuto un inventario aggiornato dei servizi, dei sistemi e delle applicazioni software che compongono i sistemi informativi e di rete, ivi incluse le applicazioni commerciali, open-source e custom, anche accessibili tramite API, approvati da attori interni al soggetto NIS. | `remote_access_tool` | judged only with -AllowedRemoteTools; finding matching `not in -AllowedRemoteTools`; remote access tools outside -AllowedRemoteTools |
| ID.AM-02 | 1 | È mantenuto un inventario aggiornato dei servizi, dei sistemi e delle applicazioni software che compongono i sistemi informativi e di rete, ivi incluse le applicazioni commerciali, open-source e custom, anche accessibili tramite API, approvati da attori interni al soggetto NIS. | `browser_extension_not_allowed` | judged only with -AllowedExtensions; browser extensions outside -AllowedExtensions |
| ID.RA-08 | 2 | Le vulnerabilità, ivi comprese quelle identificate ai sensi della misura ID.RA-01, sono prontamente risolte attraverso aggiornamenti di sicurezza o misure di mitigazione, ove disponibili, ovvero accettando e documentando il rischio in accordo al piano di trattamento dei rischi di cui alla misura ID.RA-06. | `kev_software_match`, `software_cve`, `vulnerable_driver_present` | installed software with known exploited or published vulnerabilities, vulnerable drivers (needs the KEV or CVE data) |
| PR.AA-01 | 1 | Tutte le utenze, ivi incluse quelle con privilegi amministrativi e quelle utilizzate per l’accesso remoto, sono censite, approvate da attori interni al soggetto NIS e, fatte salve motivate e documentate ragioni tecniche, in accordo agli esiti della valutazione del rischio di cui alla misura ID.RA-05, sono individuali per gli utenti. | `guest_enabled`, `builtin_admin_enabled` | shared built-in accounts enabled |
| PR.AA-01 | 2 | Le credenziali (ad esempio nome utente e password) relative alle utenze sono robuste e aggiornate in accordo agli esiti della valutazione del rischio di cui alla misura ID.RA-05. | `password_policy_weak`, `account_lockout_weak`, `local_account_password_never_expires`, `local_account_password_not_required`, `blank_password_network_logon`, `laps_not_configured`, `local_admin_password_shared`, `lm_hash_stored`, `autologon_enabled`, `unattend_credentials`, `gpp_cpassword_cached` | the local password policy and local accounts, passwords left on disk |
| PR.AA-03 | 1 | Le modalità di autenticazione delle utenze per accedere ai sistemi informativi e di rete sono commisurate al rischio. A tal fine sono valutati almeno i rischi connessi: a) ai privilegi delle utenze; b) alla criticità dei sistemi informativi e di rete; c) alla tipologia di operazioni che le utenze possono effettuare sui sistemi informativi e di rete. | `rdp_nla_disabled`, `winrm_insecure_auth`, `ntlm_weak_lmcompat`, `kerberos_rc4_allowed`, `smb_insecure_guest_auth` | the authentication methods the host accepts |
| PR.AA-05 | 1 | I permessi sono assegnati alle utenze in accordo ai principi del minimo privilegio e della separazione delle funzioni, tenuto anche conto della necessità di conoscere (need to know). | `user_rights_excessive`, `uac_disabled`, `uac_admin_no_prompt`, `remote_uac_token_filter_off`, `always_install_elevated`, `service_binary_writable`, `task_binary_writable`, `autorun_writable`, `system_path_writable`, `program_dir_writable`, `service_permissions_weak`, `service_unquoted_path`, `service_path_ancestor_control` | user rights, UAC, and the ways a standard user gains administrator rights on the host |
| PR.AA-05 | 2 | È assicurata la completa distinzione tra utenze con e senza privilegi amministrativi degli amministratori di sistema alle quali debbono corrispondere credenziali diverse. | `local_admin_member` | an account other than the built-in Administrator in the local Administrators group is usually an everyday account with admin rights |
| PR.DS-01 | 1 | Per almeno i sistemi informativi e di rete rilevanti, in accordo agli esiti della valutazione del rischio di cui alla misura ID.RA-05, fatte salve motivate e documentate ragioni normative o tecniche, i dati memorizzati sui dispositivi portatili, ivi inclusi laptop, smartphone e tablet, e sui supporti removibili, sono cifrati con protocolli e algoritmi allo stato dell’arte e considerati sicuri. | `bitlocker_os_volume_off`, `bitlocker_data_volume_off`, `bitlocker_tpm_only`, `bitlocker_weak_encryption` | roles: W; BitLocker on every workstation (HostBadger does not tell a laptop from a desktop); removable media are not seen |
| PR.DS-01 | 2 | Fatte salve motivate e documentate ragioni normative o tecniche, è disabilitata l'auto esecuzione dei supporti rimovibili ed è effettuata la loro scansione al fine di rilevare codici malevoli prima che siano utilizzati nei sistemi informativi e di rete. | `autoplay_enabled`, `removable_media_execute_allowed` | autorun and execution from removable media; the scan is part of DE.CM-09 |
| PR.DS-02 | 1 | Per almeno i sistemi informativi e di rete rilevanti, ivi inclusi quelli di comunicazione vocale, video e testuale, in accordo agli esiti della valutazione del rischio di cui alla misura ID.RA-05, fatte salve motivate e documentate ragioni normative o tecniche, sono utilizzati, per la trasmissione dei dati da e verso l’esterno del soggetto NIS, protocolli e algoritmi di cifratura allo stato dell’arte e considerati sicuri. | `schannel_legacy_crypto_enabled`, `smb_plaintext_password`, `ldap_client_encryption_weak`, `wifi_profile_insecure` | the protocols and ciphers the host offers; the traffic itself is not seen |
| PR.PS-01 | 1 | Per almeno i sistemi informativi e di rete rilevanti, sono definite, e documentate in un elenco aggiornato, le loro configurazioni di riferimento sicure (hardened). | `config_drift` | Allegato 2 only (soggetti essenziali); hosts of the same role that differ in their settings (needs several hosts); a documented reference configuration is not seen |
| PR.PS-02 | 1 | Fatte salve motivate e documentate ragioni normative o tecniche, in accordo agli esiti della valutazione del rischio di cui alla misura ID.RA-05, è installato esclusivamente software, ivi compresi i sistemi operativi, per il quale è garantita la disponibilità di aggiornamenti di sicurezza. | `os_unsupported`, `software_eol` | Windows and the software HostBadger can place on a support calendar |
| PR.PS-02 | 2 | Fatte salve motivate e documentate ragioni normative o tecniche, sono installati, senza ingiustificato ritardo, gli ultimi aggiornamenti di sicurezza rilasciati dal produttore in coerenza con il piano di gestione delle vulnerabilità di cui alla misura ID.RA-08. | `updates_stale`, `updates_pending`, `wu_auto_updates_disabled`, `reboot_overdue`, `software_outdated` | Windows updates, and the applications HostBadger can place on a release line (needs the release data) |
| PR.PS-04 | 1 | Tutti gli accessi eseguiti da remoto e quelli effettuati con utenze con privilegi amministrativi sono registrati. | `audit_policy_gaps` | the local audit policy: logon, privilege use and account management events |
| PR.PS-04 | 2 | Per almeno i sistemi informativi e di rete rilevanti, sono acquisiti e, in modo sicuro e possibilmente centralizzato, conservati almeno i log necessari ai fini del monitoraggio degli eventi di sicurezza, ivi compresi quelli relativi agli accessi di cui al punto 1. | `log_forwarding_missing`, `security_log_small`, `event_logs_small`, `cmdline_audit_off`, `powershell_scriptblock_logging_off`, `powershell_module_logging_off` | only the local side: what the host records, how much it keeps, whether it forwards |
| PR.IR-01 | 1 | Per almeno i sistemi informativi e di rete rilevanti, sono definite e documentate le eventuali attività consentite da remoto e implementate adeguate misure di sicurezza per l’accesso. | `rdp_nla_disabled`, `rdp_policy_gaps`, `rdp_enabled_workstation`, `winrm_insecure_auth`, `remote_access_tool` | Remote Desktop, WinRM and remote access tools on the host |
| PR.IR-01 | 3 | Sono presenti, aggiornati, mantenuti e configurati in modo adeguato sistemi perimetrali, quali firewall. | `firewall_profile_disabled`, `firewall_default_inbound_allow` | the Windows firewall of the host; perimeter firewalls are not seen |
| DE.CM-01 | 1 | Per almeno i sistemi informativi e di rete rilevanti, sono presenti, aggiornati, mantenuti e configurati in modo adeguato strumenti tecnici per rilevare tempestivamente gli incidenti significativi. | `edr_not_found`, `edr_agent_stopped`, `edr_expected_missing` | an EDR agent on the host, running |
| DE.CM-01 | 5 | Per almeno i sistemi informativi e di rete rilevanti, ai fini di cui al punto 1, sono monitorati gli accessi da remoto, le attività dei sistemi perimetrali (ad esempio router e firewall), gli eventi amministrativi di rilievo, nonché gli accessi eseguiti o falliti alle risorse di rete, ai punti terminali (endpoint) e agli applicativi al fine di rilevare gli eventi di sicurezza informatica. | `audit_policy_gaps`, `log_forwarding_missing` | Allegato 2 only (soggetti essenziali); only the local side: the events the host records and forwards |
| DE.CM-09 | 1 | Fatte salve motivate e documentate ragioni normative o tecniche, sono presenti, aggiornati, mantenuti e configurati in modo adeguato, sistemi di protezione dei punti terminali (endpoint) per il rilevamento del codice malevolo. | `defender_realtime_off`, `defender_signatures_stale`, `defender_tamper_off`, `defender_protection_features_off`, `defender_exclusion`, `edr_not_found`, `edr_agent_stopped` | Microsoft Defender (or the EDR that replaces it): on, up to date, without broad exclusions |

