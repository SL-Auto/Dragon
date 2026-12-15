# Metasploit Framework telemetry requirements

Scope: victim-side effects of Metasploit at revision `0cb61395ce76dbc5e286b20308cb152b308c4571`.

## Consolidated collection plan

| Capability ID | Provider / product | Event types or IDs | Required fields | Enablement / configuration | Retention / correlation | Known gaps | Rules / procedures |
| --- | --- | --- | --- | --- | --- | --- | --- |
| MSF-TEL-01 | Service installation | Windows System 7045; Security 4697 | service name, display name, image path, host | Collect the System log; enable Security System Extension auditing | 1 hour per host | Overridable names (MSF-DR-02) | getsystem service and psexec rules; MSF-P04, MSF-P12 |
| MSF-TEL-02 | Process creation | Sysmon Event ID 1, Security 4688, auditd EXECVE, EDR `PROCESS_LAUNCH` | parent and child image and command line | Command-line capture | 15 to 30 minutes | none | adapter, exploited-parent, interpreter-child and getsystem process rules; MSF-P02 to MSF-P04, MSF-P12 |
| MSF-TEL-03 | Process access and injection | Sysmon Event ID 10 (`PROCESS_OPEN`) and Event ID 8 (CreateRemoteThread) | source and target images and process IDs, granted access | Enable ProcessAccess for LSASS and CreateRemoteThread | 5 to 30 minutes | Non-thread injection techniques (MSF-DR-05) | LSASS and migration rules; MSF-P03 to MSF-P05, MSF-P09 |
| MSF-TEL-04 | Process-attributed network and flows | Sysmon Event ID 3 / `NETWORK_CONNECTION`; NDR or firewall `NETWORK_FLOW` | host, process ID, destination IP and port, signer | Unfiltered network logging; retain denied flows | 5 minutes to 1 hour | Raw scans not attributed | transport, pivot, Linux temp-binary, scanner rules; MSF-P01, MSF-P08, MSF-P12, MSF-P13 |
| MSF-TEL-05 | Registry | Sysmon Event ID 12 and 13 / `REGISTRY_MODIFICATION` | key, value name and data, process | Monitor `HKCU\Software\Classes`, Run keys and `Terminal Server` | 1 hour per host | none | UAC bypass, Run-key and RDP rules; MSF-P10, MSF-P11 |
| MSF-TEL-06 | Event log integrity | Security 1102; System 104 | channel, subject, host | Forward the Security and System logs centrally | 2 minutes per host | Local-only logs are lost | `msf_event_log_clear_burst`; MSF-P07 |
| MSF-TEL-07 | File time changes | Sysmon Event ID 2 (FILE_CREATION_TIME) | file, process ID | Enable FileCreateTime | 15 minutes | none | timestomp rule; MSF-P07 |
| MSF-TEL-08 | PowerShell | Script-block logging 4104 | ScriptBlockText, host | Enable script-block logging | 1 hour | Disabled by default | Meterpreter PowerShell rule; MSF-P03, MSF-P05, MSF-P09 |
| MSF-TEL-09 | Authentication and accounts | Security 4625, 4771, 4720, 4732; normalized `USER_LOGIN` | source, account, host | Logon-failure and account-management auditing | 10 to 30 minutes | NAT sources | auth fan-out and RDP-account rules; MSF-P10, MSF-P13 |
| MSF-TEL-10 | Name-resolution responses | Zeek or NDR LLMNR and NBNS responses (`NETWORK_DNS`) | responder, queried name, requester | Deploy a sensor on user segments | 10 minutes | Few sensors parse responses (MSF-DR-07) | `msf_name_resolution_poisoning`; MSF-P14 |

## Rule-by-rule requirements

| YARA-L rule | Procedures | Capability IDs | Minimum viable telemetry | Optional enrichment | Failure mode if absent |
| --- | --- | --- | --- | --- | --- |
| `msf_auth_failure_fanout` | MSF-P13 | MSF-TEL | Windows Security 4625 and 4771, and normalized USER_LOGIN failures with source IP, account and target host. | allowlists per false positives | Misconfigured services and shared NAT sources. |
| `msf_event_log_clear_burst` | MSF-P07 | MSF-TEL | Windows Security 1102 and System 104 with host and subject. | allowlists per false positives | Scripted log maintenance during system rebuilds. |
| `msf_exploited_parent_spawns_shell` | MSF-P02, MSF-P12 | MSF-TEL | PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line, auditd EXECVE or EDR) with parent and child image paths and command lines. | allowlists per false positives | Applications that legitimately invoke shells (build servers, admin consoles, Office macros sanctioned by policy). |
| `msf_getsystem_named_pipe_service` | MSF-P04 | MSF-TEL | Windows System 7045 and Security 4697 normalized with service name in target.resource.name, display name in additional.fields['displayName'] and image path in target.process.command_line. | allowlists per false positives | None expected. |
| `msf_getsystem_pipe_echo_process` | MSF-P04 | MSF-TEL | PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line) with image and command line. | allowlists per false positives | None expected. |
| `msf_hidden_encoded_powershell` | MSF-P02 | MSF-TEL | PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line, auditd EXECVE or EDR) with parent and child image paths and command lines. | allowlists per false positives | Management agents and installers that run hidden encoded PowerShell. |
| `msf_linux_temp_binary_egress` | MSF-P01 | MSF-TEL | Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. | allowlists per false positives | Installers and package managers executing helpers from /tmp. |
| `msf_lsass_memory_access` | MSF-P04, MSF-P05, MSF-P09 | MSF-TEL | Sysmon Event ID 10 (PROCESS_OPEN) with target image, granted access and source image. | allowlists per false positives | EDR, antivirus and backup agents; approve by signer. |
| `msf_meterpreter_powershell_extension_classes` | MSF-P03, MSF-P05, MSF-P09 | MSF-TEL | PowerShell script-block logging (Event 4104) normalized with ScriptBlockText in additional.fields['ScriptBlockText'] and host. | allowlists per false positives | Security research and authorized testing. |
| `msf_name_resolution_poisoning` | MSF-P14 | MSF-TEL | NDR or Zeek telemetry for LLMNR and NBNS responses normalized with responder in principal.ip, queried name in network.dns.questions.name and requester in target.ip. | allowlists per false positives | Legitimate NBNS servers and misconfigured name services. |
| `msf_network_process_spawns_interpreter` | MSF-P03, MSF-P09 | MSF-TEL | Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line, auditd EXECVE or EDR) with parent and child image paths and command lines. | allowlists per false positives | Unsigned installers and developer tools. |
| `msf_psexec_random_service` | MSF-P12 | MSF-TEL | Windows System 7045 and Security 4697 normalized with service name in target.resource.name, display name in additional.fields['displayName'] and image path in target.process.command_line. | allowlists per false positives | Software installers that generate random service names of the same lengths. |
| `msf_rdp_enable_and_account_add` | MSF-P10 | MSF-TEL | REGISTRY_MODIFICATION (Sysmon Event ID 13) with value name and data; Security 4720 and 4732 with host. | allowlists per false positives | Administrators enabling RDP during server setup. |
| `msf_recurrent_unsigned_egress` | MSF-P01 | MSF-TEL | Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. | allowlists per false positives | Unsigned updaters and telemetry agents. |
| `msf_low_and_slow_unsigned_egress` | MSF-P15 | MSF-TEL-04 | Process-attributed NETWORK_CONNECTION with destination, host, stable PID, retained 24 hours | signer, destination prevalence | Retention shorter than 24 hours or PID churn; polling slower than four distinct hours per day is missed (accepted_gap) |
| `msf_remote_thread_then_target_egress` | MSF-P03 | MSF-TEL | Sysmon Event ID 8 (CreateRemoteThread) with source and target process IDs, plus Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. | allowlists per false positives | Debuggers, accessibility and security tools that inject into processes. |
| `msf_run_key_script_persistence` | MSF-P10, MSF-P11 | MSF-TEL | REGISTRY_MODIFICATION telemetry (Sysmon Event ID 13) with key, value data and process. | allowlists per false positives | Login scripts and helper scripts installed by software. |
| `msf_scanner_flow_breadth` | MSF-P12, MSF-P13 | MSF-TEL | NDR, firewall or flow telemetry (NETWORK_CONNECTION or NETWORK_FLOW) with source and destination IP and port. | allowlists per false positives | Approved vulnerability scanners and monitoring. |
| `msf_session_pivot_internal_fanout` | MSF-P08 | MSF-TEL | Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. | allowlists per false positives | Unsigned management agents with internet egress. |
| `msf_timestomp_by_network_process` | MSF-P07 | MSF-TEL | Sysmon Event ID 2 (FILE_CREATION_TIME / FILE_MODIFICATION) with process ID, plus Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. | allowlists per false positives | Installers, archive extractors and file-sync tools. |
| `msf_uac_bypass_shell_open_command` | MSF-P11 | MSF-TEL | REGISTRY_MODIFICATION telemetry (Sysmon Event ID 12/13 or EDR) with key path, value and process. | allowlists per false positives | Software that registers per-user file associations under these classes (rare for ms-settings and mscfile). |

## Deployment order

1. Service, process-creation and registry telemetry (MSF-TEL-01, 02, 05).
2. Process access and injection (MSF-TEL-03) and script-block logging (MSF-TEL-08).
3. Network, flow and name-resolution sensors.

## Validation checklist

- [x] Every current YARA-L rule appears in the rule matrix.
- [ ] Sysmon Event ID 8 and 10 collection and script-block logging were confirmed.

## Unresolved telemetry gaps

- In-session API-only post modules (MSF-DR-03) and non-thread injection (MSF-DR-05) are inherent limits; compensating signals are named in the review.
