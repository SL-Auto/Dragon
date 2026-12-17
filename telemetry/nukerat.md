# NukeRat telemetry requirements

Scope: the victim-side Windows, Linux and macOS implants (stageless and loader) at revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`. Server, operator console and armory payloads are excluded. All rules are experimental and need tenant field mapping.

## Consolidated collection plan

| Capability ID | Provider / product | Event types or IDs | Required fields | Enablement / configuration | Retention / correlation | Known gaps | Rules / procedures |
| --- | --- | --- | --- | --- | --- | --- | --- |
| NR-TEL-01 | Process-attributed network | Sysmon Event ID 3 / `NETWORK_CONNECTION` (OUTBOUND, INBOUND, LISTEN; TCP and UDP) and EDR `NETWORK_LISTEN` | host, platform (`principal.platform`), stable process ID (Sysmon ProcessGuid or EDR entity), image, signer status (Windows), direction, protocol, destination IP and port, local port | Log all destinations without port or protocol filtering, including loopback-excluded internal ranges; enable LISTEN and INBOUND where the sensor supports them | 6 hours per process for recurrence; 15 to 30 minutes for the other joins | Linux and macOS carry no signer data, so the rules there rely on executable paths (NR-DR-18); network filtering in Sysmon configs; missing process attribution on perimeter logs; bare PIDs reused across time | recurrence, listener, fan-out, RWX, RW to RX, child-process, injection, collection, registry and file rules; NR-P01 to NR-P08, NR-P10 to NR-P13, NR-P17 to NR-P20, NR-P24 |
| NR-TEL-02 | Named pipes and SMB | Sysmon Event ID 17 (`NAMED_PIPE_CREATION`) and 18 (`NAMED_PIPE_CONNECTION`); Windows Security 5145 | pipe name normalized to the bare name, creating image, source address, share name (IPC$), target host | Enable Sysmon PipeEvent; enable Audit Detailed File Share and capacity-test | 30 minutes per host and pipe | Name normalization differs between Event ID 17 (`\name`) and 5145 (`name`); 5145 volume (NR-DR-05) | `nukerat_named_pipe_server_with_network_peer`; NR-P03 |
| NR-TEL-03 | Process creation | Sysmon Event ID 1 / `PROCESS_LAUNCH`; Windows Security 4688 | new process image and command line, parent process ID, image and command line, user | Enable command-line capture (Sysmon ProcessCreate; Security command-line auditing) | 15 to 30 minutes | Parent command line missing in some 4688 configurations (NR-DR-14) | child-process, seclogon and CMSTPLUA rules; NR-P07 to NR-P09, NR-P13 |
| NR-TEL-04 | Remote thread creation | Sysmon Event ID 8 (`CreateRemoteThread`) | source and target process ID and image, start module and address | Enable CreateRemoteThread with no source exclusions for unsigned processes | 15 minutes | Threads created by kernel or from within the same process are not logged; configs that filter by target | `nukerat_network_process_remote_thread_injection`; NR-P09, NR-P12, NR-P13 |
| NR-TEL-05 | Registry events | Sysmon Event ID 12 (`REGISTRY_CREATION`, `REGISTRY_DELETION`) and 13 (`REGISTRY_MODIFICATION`) | process image and ID, key path with value name, operation | Add RegistryEvent rules for autorun, service, Winlogon, IFEO, Active Setup, logon-script and COM-hijack keys | 30 minutes | Only keys matched by Sysmon rules are logged (NR-DR-11) | `nukerat_network_process_autorun_registry_write`; NR-P19 |
| NR-TEL-06 | File creation | Sysmon Event ID 11 (`FILE_CREATION`) and EDR `FILE_MOVE` | full path, creating process ID | Enable FileCreate for user-writable, temp and ProgramData locations; enable rename reporting in the EDR | 15 minutes | Sysmon does not log renames (NR-DR-12) | `nukerat_network_process_writes_executable_content`; NR-P20 |
| NR-TEL-07 | EDR memory telemetry | Vendor `MEMORY_PROTECTION`, `MEMORY_PROTECTION_CHANGE` or `VIRTUAL_ALLOC` events | process ID, image, new protection, old protection, region type (private or image), host | Vendor-specific; enable memory-protection and allocation telemetry with old and new protection and region type | 10 minutes | Not available in Sysmon; if old protection or region type is missing the RW to RX rule cannot fire (NR-DR-01) | `nukerat_rwx_memory_in_network_process`, `nukerat_private_rw_to_rx_in_network_process`; NR-P06, NR-P10, NR-P11, NR-P24 |
| NR-TEL-08 | EDR collection APIs | Vendor `SCREEN_CAPTURE` and `SET_WINDOWS_HOOK` (with hook type such as `WH_KEYBOARD_LL`) | process ID, image, hook type, host | Vendor-specific; enable with privacy review | 10 minutes | Polling (`GetAsyncKeyState`) and X11 collection produce no event (NR-DR-10) | `nukerat_screen_or_keyboard_capture_then_egress`; NR-P17, NR-P18 |
| NR-TEL-09 | Unix module-mapping telemetry | Vendor, eBPF or macOS Endpoint Security-derived `PROCESS_MODULE_LOAD` (library mapped into a process) | mapped file path (for example `/memfd:name (deleted)` or a temporary `ld-<digits>.dylib`), process ID and image, host | Enable mmap or dlopen tracing in the Linux sensor and Endpoint Security mapping events on macOS | 15 minutes | Not available in default auditd, Sysmon for Linux or Windows logs; paths may be rewritten by the sensor (NR-DR-13) | `nukerat_unix_transient_library_load`; NR-P23 |

Optional compensating collection (not required by any rule): Sysmon Event ID 10 process access with granted access, Sysmon Event ID 7 image load (CLR loaded into a non-.NET process), Windows Security 4624 logon type 3 from the local host (`tokens forge`), and System 7036 for the TrustedInstaller service start (`getsystem token`).

## Rule-by-rule requirements

| YARA-L rule | Procedures | Capability IDs | Minimum viable telemetry | Optional enrichment | Failure mode if absent |
| --- | --- | --- | --- | --- | --- |
| `nukerat_recurrent_unsigned_process_egress` | NR-P01, P02 | NR-TEL-01 | Outbound connections per process and destination | signer, proxy logs | none; low-and-slow beacons exceed the 6 hour window (NR-DR-04) |
| `nukerat_named_pipe_server_with_network_peer` | NR-P03 | NR-TEL-02 | Pipe creation and 5145 with normalized names | Sysmon Event ID 18 | Name normalization (NR-DR-05) |
| `nukerat_tcp_relay_listener_with_internal_peer` | NR-P04 | NR-TEL-01 | LISTEN and INBOUND events | signer | LISTEN or INBOUND not logged |
| `nukerat_internal_fanout_from_network_process` | NR-P05 | NR-TEL-01 | Outbound connections to internal destinations | signer | Internal destinations filtered |
| `nukerat_rwx_memory_in_network_process` | NR-P06, P24 | NR-TEL-01, NR-TEL-07 | EDR RWX events and egress | signer | No vendor event |
| `nukerat_private_rw_to_rx_in_network_process` | NR-P10, P11, P24 | NR-TEL-01, NR-TEL-07 | EDR protection-change events with old protection and region type, and egress | signer | Missing old protection or region type |
| `nukerat_network_process_spawns_child` | NR-P07, P13 | NR-TEL-01, NR-TEL-03 | Egress and child launch by process ID | signer | none |
| `nukerat_network_process_remote_thread_injection` | NR-P09, P12, P13 | NR-TEL-01, NR-TEL-04 | Sysmon Event ID 8 and egress | Sysmon Event ID 10 | CreateRemoteThread filtered |
| `nukerat_secondary_logon_token_child` | NR-P08 | NR-TEL-03 | Parent command line | none | No parent command line |
| `nukerat_icmluautil_com_elevation_child` | NR-P09 | NR-TEL-03 | Parent image and command line | none | No parent command line (NR-DR-14) |
| `nukerat_screen_or_keyboard_capture_then_egress` | NR-P17, P18 | NR-TEL-01, NR-TEL-08 | EDR capture and hook events and egress | signer | No vendor event |
| `nukerat_network_process_autorun_registry_write` | NR-P19 | NR-TEL-01, NR-TEL-05 | Sysmon Event ID 12 and 13 on autorun keys and egress | signer | Keys not covered by Sysmon rules |
| `nukerat_network_process_writes_executable_content` | NR-P20 | NR-TEL-01, NR-TEL-06 | File creation of executable content and egress | EDR rename events | Renames not logged |
| `nukerat_unix_transient_library_load` | NR-P23 | NR-TEL-09 | Mapped library path per process | none | No module-mapping sensor |

## Deployment order

1. Unfiltered process-attributed network logging (NR-TEL-01) and process creation with command lines (NR-TEL-03).
2. Remote thread, registry and file telemetry (NR-TEL-04 to NR-TEL-06) and pipe and share auditing with name normalization (NR-TEL-02).
3. EDR memory, collection and Unix module-mapping telemetry (NR-TEL-07 to NR-TEL-09), which are vendor-specific.

## Validation checklist

- [x] Every current YARA-L rule appears in the rule matrix.
- [ ] Vendor EDR field mappings and pipe-name normalization were verified in a tenant (not performed by this pipeline; the labels stay `needs_validation`).

## Documented telemetry limits

- NR-P14, NR-P15, NR-P16, NR-P21, NR-P22 and NR-P25 are `not_observable`; compensating signals are named in `coverage/nukerat.yml` and the detection review.
