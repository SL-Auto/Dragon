# NukeRat adversarial detection-logic review

## Review scope

- Revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`, procedures NR-P01 to NR-P25 in `reports/nukerat/source-analysis.md` (victim-side Windows, Linux and macOS implants only).
- 14 rules under `detections/nukerat/yaral/`: 13 written as v1, reviewed here, revised to v2, and one (`nukerat_private_rw_to_rx_in_network_process`) created by a split during the review. Two further findings (NR-DR-18, NR-DR-19) were added when the public-rule comparisons were prepared; the revised rules are v3 and are the canonical text.
- Method: every v1 rule was assumed wrong until supported. Each branch, join, window, field mapping and exclusion was traced against the implant source (what the code actually does at the OS interface) and against the telemetry that would record it. Findings were used to revise the rules in the same run, and the revised rules were reviewed again (see Re-review).

## Overall assessment

Strongest signals sit closest to the security effect and resist the mutable profile: a named pipe served to a remote peer (NR-P03), remote thread creation by a network-active process (NR-P09, NR-P12, NR-P13), the CMSTPLUA elevation surrogate launching a child (NR-P09), memfd and temporary-library loads (NR-P23), and internal fan-out (NR-P05). Channel recurrence (NR-P01, NR-P02) is moderate because every profile value (host, URI, headers, cookies, user agent, pipe names, ports) is operator-defined and the fixed `Mozilla/5.0` agent string is not a safe indicator. The largest v1 weakness was assuming the stageless implant allocates RWX memory; the source shows it flips private RW memory to RX, which v1 missed (NR-DR-01). The second was dependence on `verification_status != VERIFIED`, which hides the implant when it runs inside a signed host such as `rundll32.exe` or `notepad.exe`, the code's own defaults (NR-DR-03). No blocker remains. Six procedures resolve to `not_observable` with compensating signals, and the rules remain experimental.

## Findings

### NR-DR-01 - stageless in-memory execution does not use RWX

- Severity: `high`
- Rules: `nukerat_rwx_memory_in_network_process` (v1)
- Assumption challenged: that in-memory shellcode, BOF, .NET and manual PE execution is visible as private RWX allocation (the AdaptixC2 precedent).
- Gap or failure mode: `execution/shellcode.nim` allocates RW, copies and calls `NtProtectVirtualMemory` to `PAGE_EXECUTE_READ`; `coffloader/lib/memory.nim` allocates RW and protects each section by its flags; `load_dll.nim` finalizes section protections. Only the loader (`allocRwx`, protection 0x40) and the Linux trampoline are RWX. The v1 rule therefore detected almost none of NR-P10 and NR-P11.
- Resolution: `fixed`. Split into two rules because the signals differ materially: `nukerat_rwx_memory_in_network_process` (loader and trampoline) and new `nukerat_private_rw_to_rx_in_network_process` (private RW to RX transition). The Unix RW to RX shellcode path has no standard telemetry and is an `accepted_gap` (NR-DR-17).

### NR-DR-02 - injection rule depended on a mutable default and on two event types

- Severity: `high`
- Rule: `nukerat_network_process_remote_thread_injection` (v1)
- Assumption challenged: that injection always opens the target with full access (0x1FFFFF) and that both Sysmon Event ID 10 and 8 are collected.
- Gap or failure mode: 0x1FFFFF is only the implant's default (`processVmAll`), the `getsystem inject` method opens the host with duplicate-handle access and duplicates the handle (`system/utils.nim` L414-426), and Sysmon configurations commonly filter Event ID 10 because of volume. The conjunction produced false negatives for those cases.
- Resolution: `fixed`. v2 keys on Sysmon Event ID 8 (remote thread) with prior egress from the same process and a source that differs from the target. Event ID 10 is retained as optional enrichment and as a compensating signal, not a rule dependency.

### NR-DR-03 - the unverified-signer predicate fails open for hosted implants

- Severity: `high`
- Rules: all rules that use `verification_status != "VERIFIED"`
- Assumption challenged: that the implant process is unsigned.
- Gap or failure mode: the implant can run as a DLL started on a thread (`dllsafe`), inside a spawned sacrificial host (default `notepad.exe`), as a BOF spawn-to (default `rundll32.exe`), or as injected shellcode in any signed process (default getsystem host `spoolsv.exe`). The signer predicate hides every such case.
- Resolution: `fixed` for the defaults, `accepted_gap` for arbitrary hosts. v2 adds the default sacrificial hosts `rundll32`, `regsvr32` and `notepad` to the process predicate in the ten network-joined rules. This depends on mutable defaults, so it is a heuristic. Injection into an arbitrary signed host is observable on the injector through `nukerat_network_process_remote_thread_injection`, which is the compensating signal.

### NR-DR-04 - one-hour recurrence window misses low-and-slow beacons

- Severity: `medium`
- Rule: `nukerat_recurrent_unsigned_process_egress`
- Assumption challenged: that a beacon delay and jitter fit in one hour.
- Gap or failure mode: delay and jitter are operator-defined (`beaconDelay`, `jitter`); a 15-minute or longer delay yields fewer than five connections per hour.
- Resolution: `fixed` partially. Window 6 hours with the same count and distinct-minute thresholds. Beacons slower than about 70 minutes with fewer than five contacts per 6 hours are an `accepted_gap`; the compensating signals are the injection, child-process and memory rules.

### NR-DR-05 - System32 exclusion on pipe servers was fail-open

- Severity: `medium`
- Rule: `nukerat_named_pipe_server_with_network_peer` (v1)
- Assumption challenged: that a process running from System32 is a benign pipe server.
- Gap or failure mode: the SMB relay can run inside `C:\Windows\System32\rundll32.exe` (BOF spawn-to) or any injected System32 host, which v1 excluded by path.
- Resolution: `fixed`. The path exclusion is replaced by an exclusion of well-known Windows service pipe names, so a System32 process serving a custom pipe to a remote peer is reported. Pipe names are normalized: Sysmon Event ID 17 records `\name` and Security 5145 records the relative name (`accepted_gap`: tenant parsers must normalize both to the bare name in `target.resource.name`; compensating signal is `nukerat_tcp_relay_listener_with_internal_peer` for TCP links).

### NR-DR-06 - missing event ordering in the correlations

- Severity: `medium`
- Rules: pipe, TCP listener, RWX, child-process
- Assumption challenged: that co-occurrence in a window implies cause and effect.
- Gap or failure mode: without ordering, a child launched before any egress, a pipe connection before the pipe was created, or an INBOUND event before LISTEN still matched.
- Resolution: `fixed`. v2 adds `<=` timestamp predicates (pipe creation before share access, egress before child or allocation, LISTEN before INBOUND). Same-second events pass because the comparison is inclusive; events with coarse or skewed timestamps may be missed (`accepted_gap`).

### NR-DR-07 - fan-out required external egress

- Severity: `medium`
- Rule: `nukerat_internal_fanout_from_network_process` (v1)
- Assumption challenged: that the proxy and scanner process also holds an external C2 channel.
- Gap or failure mode: an implant using the SMB or TCP channel reaches the server only through a parent, so it has no external connection and v1 never matched; the scanner can also run before any egress.
- Resolution: `fixed`. The external leg is removed and severity lowered to medium because unsigned scanners and management agents overlap. Slow scans spread over longer than 15 minutes are an `accepted_gap`.

### NR-DR-08 - child-process set is narrower than the implant's reach

- Severity: `medium`
- Rule: `nukerat_network_process_spawns_child` (v1)
- Assumption challenged: that implant commands spawn a short list of interpreters.
- Gap or failure mode: `lolbins` and `spawn` run any binary path, including LOLBAS utilities (`certutil`, `msbuild`, `mshta`) and Unix tools; the v1 list contained seven names.
- Resolution: `fixed` for common LOLBIN and Unix utilities. A binary with an arbitrary benign name is an `accepted_gap` because matching any child of an unsigned network process would be too noisy; the compensating signals are the injection, memory and recurrence rules.

### NR-DR-09 - seclogon rule restricted children to interpreters

- Severity: `medium`
- Rule: `nukerat_secondary_logon_token_child` (v1)
- Assumption challenged: that token and credential execution launches an interpreter.
- Gap or failure mode: `runas` launches the operator-chosen `--path` target (`runas.nim` L128-149).
- Resolution: `fixed`. Any seclogon-parented child is reported except console-host and error-reporting helpers. Legitimate `runas` remains a false positive. `tokens forge` uses `LogonUserW` network logon with in-process impersonation and creates no child, so it is `accepted_gap` here; the compensating signal is Security 4624 logon type 3 from the local host, collected but not turned into a rule because of volume.

### NR-DR-10 - keyboard capture was not covered

- Severity: `medium`
- Rule: `nukerat_screen_or_keyboard_capture_then_egress` (v1 was screen capture only)
- Assumption challenged: that the collection rule covers NR-P17 and NR-P18.
- Gap or failure mode: v1 had no keyboard branch. The `keystate` method installs a `WH_KEYBOARD_LL` hook (`SetWindowsHookExW`) that EDR products can report; the `boardstate` method polls `GetAsyncKeyState` and Linux uses X11 polling, which produce no event.
- Resolution: `fixed` for hook installation, `accepted_gap` for polling. No compensating signal exists beyond egress and the child and memory rules.

### NR-DR-11 - registry rule ignored creation and deletion

- Severity: `medium`
- Rule: `nukerat_network_process_autorun_registry_write` (v1)
- Gap or failure mode: `reg create` and `reg delete` map to key creation and deletion events (Sysmon Event ID 12) and v1 matched only value modification (Event ID 13); cleanup went unobserved. Sysmon only logs keys matched by its registry rules.
- Resolution: `fixed`. v2 covers creation, modification and deletion. `accepted_gap`: Sysmon must include the autorun key classes in its RegistryEvent rules.

### NR-DR-12 - file-extension heuristic and rename blind spot

- Severity: `low`
- Rule: `nukerat_network_process_writes_executable_content` (v1)
- Gap or failure mode: file names and extensions are operator-chosen, so a payload written with a benign extension and renamed (`ren`, `mv`) escapes; Sysmon Event ID 11 does not log renames.
- Resolution: `fixed` partially (FILE_MOVE added for EDRs that report renames). Residual `accepted_gap` for Sysmon-only collection; the compensating signal is the memory and child rules for the staged tool when it runs.

### NR-DR-13 - Unix library-load rule required network telemetry and omitted macOS

- Severity: `medium`
- Rule: `nukerat_unix_transient_library_load` (v1)
- Gap or failure mode: Linux process-attributed network telemetry is uncommon, so the v1 join made the rule fragile; v1 covered only the Linux memfd branch, but `load-dylib` writes `ld-<digits>.dylib` in the temporary directory, loads it and removes it (`load_dylib.go` L10-30).
- Resolution: `fixed`. The join is removed (a memfd or file-descriptor library load is rare by itself) and a macOS temporary-dylib branch is added. The temporary name pattern is a Go standard-library behavior (`os.CreateTemp`), not an operator setting, but a rebuilt implant could change it (`accepted_gap`).

### NR-DR-14 - CMSTPLUA parent signal depends on parent command lines

- Severity: `low`
- Rule: `nukerat_icmluautil_com_elevation_child`
- Assumption challenged: that the surrogate command line is available and unique to NukeRat.
- Gap or failure mode: Security 4688 without command-line auditing and some EDRs omit the parent command line; the CLSID is public and used by other tools, so the rule detects the technique, not NukeRat specifically. The implant's `ShellExec` target and the surrogate lifetime are variable.
- Resolution: `accepted_gap` for missing parent command lines (compensating signal: `nukerat_network_process_remote_thread_injection`, because the implant then injects into the elevated process). Benign helper children are excluded in v2.

### NR-DR-15 - mutable defaults and entity ambiguity

- Severity: `medium`
- Rules: all
- Gap or failure mode: PID reuse and per-boot PIDs break joins when `product_specific_process_id` is a bare PID; default hosts (`notepad.exe`, `rundll32.exe`, `spoolsv.exe`) and the default access mask can be changed at build time; distributed activity across several hosts is not correlated.
- Resolution: `accepted_gap`. Prerequisites require a stable process entity ID (Sysmon ProcessGuid or EDR entity). No primary branch depends on a default except the default-host alternative predicate and the CLSID rule.

### NR-DR-16 - procedures with no observable

- Severity: `medium`
- Procedures: NR-P14, NR-P15, NR-P16, NR-P21, NR-P22, NR-P25
- Gap or failure mode: AMSI, ETW and PE-header modification, indirect syscalls, sleep masking, file reads, discovery and tasking leave no standard log.
- Resolution: `accepted_gap`. Each is recorded `not_observable` in `coverage/nukerat.yml` with the closest compensating telemetry. Kernel-callback sources (Sysmon 8, 10) stay valid despite the user-mode syscall evasion.

### NR-DR-17 - Unix in-memory execution is partly unobservable

- Severity: `low`
- Procedure: NR-P24
- Gap or failure mode: Linux shellcode uses `mmap` RW then `mprotect` RX, which only an EDR with memory-protection telemetry reports and which auditd syscall logging would record with high noise.
- Resolution: `accepted_gap`. The ELF/COFF trampoline (RWX) is covered by `nukerat_rwx_memory_in_network_process`, and RW to RX transitions are covered where the EDR reports them.

### NR-DR-18 - the signer predicate degenerates on Linux and macOS

- Severity: `high`
- Rules: the ten rules that use `verification_status != "VERIFIED"`
- Assumption challenged: that signature status exists and discriminates on every platform the implants run on.
- Gap or failure mode: Linux and macOS telemetry normally carries no signer information, so `!= "VERIFIED"` is true for every process. On those platforms the v2 rules would match any listener, any beacon-like client and any shell parent (for example `sshd` or a package manager), which makes the Unix branches of NR-P01 to NR-P07 and NR-P17 to NR-P20 unusable. Found while mapping the Unix branches during the public-rule comparison step.
- Resolution: `fixed` (v3). The predicate is now platform-aware: Windows keeps the signature-status test (`principal.platform = "WINDOWS"`), and any platform also matches the default sacrificial hosts, and Unix matches executables running from temporary or user-writable paths (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/Users`, `/var/folders`, `/private/tmp`). The Unix path list is a heuristic; an implant installed in a system path is an `accepted_gap` with the injection, library-load and child-process rules as compensating signals. Prerequisites now require `principal.platform`.

### NR-DR-19 - name-based helper exclusions were fail-open

- Severity: `medium`
- Rules: `nukerat_secondary_logon_token_child`, `nukerat_icmluautil_com_elevation_child`
- Assumption challenged: that a child whose path ends in `\WerFault.exe` or `\conhost.exe` is the Windows helper.
- Gap or failure mode: the v2 regex matched those file names in any directory, so a payload with such a name in a writable path escapes the rule. The public ICMLuaUtil rule keys the same exclusion on the PE original file name instead of the path. Found during the public-rule comparison.
- Resolution: `fixed` (v3). The exclusion is anchored to `\Windows\System32\` and `\Windows\SysWOW64\`. A renamed or copied binary elsewhere now matches.

## Revision: exact changes (v1 to v2)

| Rule | v1 SHA-256 (first 12) | v2 SHA-256 (first 12) | Exact change |
| --- | --- | --- | --- |
| `nukerat_recurrent_unsigned_process_egress` | 122eb2da6cb7 | f9eb8bcac3c9 | Window 1h to 6h (NR-DR-04); signer predicate widened with default sacrificial hosts rundll32, regsvr32 and notepad (NR-DR-03). |
| `nukerat_named_pipe_server_with_network_peer` | af15997cd1ec | bb9ed2882b9a | System32 path exclusion replaced by a Windows service pipe-name exclusion (NR-DR-05); pipe-creation-before-share-access ordering added (NR-DR-06). |
| `nukerat_tcp_relay_listener_with_internal_peer` | 81382e66bf5c | 11fd1450e6b1 | LISTEN-before-INBOUND ordering added (NR-DR-06); listener predicate widened with default hosts (NR-DR-03); listen port added to outcome. |
| `nukerat_internal_fanout_from_network_process` | 812860f17f58 | e00fd1f22c97 | External-egress leg removed, default-host predicate added, severity High to Medium (NR-DR-07, NR-DR-03). |
| `nukerat_rwx_memory_in_network_process` | d1e2293303b9 | 16c82dcdb238 | Egress-before-allocation ordering (NR-DR-06); default-host predicate (NR-DR-03); narrowed to the loader and Linux trampoline, with stageless coverage split into the new RW to RX rule (NR-DR-01). |
| `nukerat_private_rw_to_rx_in_network_process` | none | e2837ef2b937 | New rule created by the NR-DR-01 split; no v1. |
| `nukerat_network_process_spawns_child` | 4ca926815502 | 2f714549d519 | Child set widened to LOLBIN and Unix utilities (NR-DR-08); egress-before-child ordering (NR-DR-06); default-host predicate (NR-DR-03). |
| `nukerat_network_process_remote_thread_injection` | 945f27b75eb8 | ab7235f1cc93 | Sysmon 10 full-access leg removed; Sysmon 8 plus prior egress with source differing from target (NR-DR-02); default-host predicate (NR-DR-03). |
| `nukerat_secondary_logon_token_child` | 721b911a2959 | a81fa773b756 | Interpreter allow-list replaced by any child except conhost and WerFault (NR-DR-09). |
| `nukerat_icmluautil_com_elevation_child` | fce27ab68795 | ecdc860d1f26 | Benign helper children excluded; users added to outcome (NR-DR-14). |
| `nukerat_screen_or_keyboard_capture_then_egress` | 649f2a651d80 | e4b45b460636 | Keyboard-hook branch added (NR-DR-10); default-host predicate (NR-DR-03). |
| `nukerat_network_process_autorun_registry_write` | c551348fda13 | c806fb8a4a16 | Registry creation and deletion added to modification (NR-DR-11); default-host predicate (NR-DR-03). |
| `nukerat_network_process_writes_executable_content` | 404b13a91700 | 5fc907887dc4 | FILE_MOVE added (NR-DR-12); default-host predicate (NR-DR-03); distinct file count added. |
| `nukerat_unix_transient_library_load` | 61e8c46e2710 | 3dafbdd5730b | Network join removed (NR-DR-13); macOS temporary dylib branch added. |

## Re-review of the revised rules

- **Recurrence (6h):** traced the count and distinct-minute outcome; the sacrificial-host alternative adds false positives only for `rundll32`, `regsvr32` and `notepad` making five or more connections to one address in six hours, which is rare. Residual: low-and-slow beacons (NR-DR-04).
- **Pipe:** pipe name exclusions are an allow-list of well-known Windows pipes; a custom pipe in a System32 process now matches. Residual: name normalization (NR-DR-05).
- **Listener:** ordering added; peers outside RFC 1918 are intentionally not matched because an internet-facing listener attracts scanners (`accepted_gap`).
- **Fan-out:** thresholds unchanged (10 hosts or 10 ports in 15 minutes) and, without the egress leg, one unsigned scanner on a laptop will match; severity is medium and the rule is a hunting-grade signal.
- **RWX and RW to RX:** the two rules are independent; RW to RX requires the vendor to expose old protection, new protection and region type. Without those fields the RW to RX rule never fires (documented as the failure mode in telemetry).
- **Child process:** the broader list raises noise for unsigned build and installer tools; the egress-before-child ordering and the unsigned or default-host predicate keep it bounded.
- **Remote thread:** traced vanilla, section and stomp allocation and `getsystem` inject and token methods; all end in `NtCreateThreadEx` against another process, reported by Sysmon Event ID 8. A thread hijack or APC injection variant would bypass it, but the source uses only thread creation (`injection/core.nim` L22). Sysmon Event ID 8 does not fire for a thread created inside the same process, so in-process execution relies on the memory rules.
- **Seclogon and CMSTPLUA:** single-event rules; verified they match the process creator chain of `CreateProcessWithTokenW` and `ShellExec` respectively. No new unresolved issue.
- **Collection, registry, file, library:** field mappings checked against `schemas/chronicle-udm.yml` conventions; vendor event names remain assumptions.
- No new `blocker` or `high` finding was introduced. Final rule hashes are recorded in `dependencies/nukerat/` and `manifests/nukerat.yml`.

## Revision: post-comparison changes (v2 to v3, canonical)

Made in the same run after the public-rule comparisons (`public-rules/comparisons/nukerat/`) and the Unix platform check (NR-DR-18). The v3 text is the canonical rule.

| Rule | v2 SHA-256 (first 12) | v3 SHA-256 (first 12) | Exact change |
| --- | --- | --- | --- |
| `nukerat_recurrent_unsigned_process_egress` | f9eb8bcac3c9 | dc0ced0fa9cd | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_tcp_relay_listener_with_internal_peer` | 11fd1450e6b1 | bbd19b211a70 | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_internal_fanout_from_network_process` | e00fd1f22c97 | 8b317e7616e1 | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_rwx_memory_in_network_process` | 16c82dcdb238 | 3e0e2b4bffe2 | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_private_rw_to_rx_in_network_process` | e2837ef2b937 | 8a8fc6e98a89 | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_network_process_spawns_child` | 2f714549d519 | 1d243c6254f0 | Child set extended with executables launched from user-writable locations, narrowing the arbitrary-binary gap of NR-DR-08 (comparison decision `modify`); platform-aware signer predicate (NR-DR-18). |
| `nukerat_network_process_remote_thread_injection` | ab7235f1cc93 | 273f89ae987f | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_secondary_logon_token_child` | a81fa773b756 | 96a93e5d69c3 | Helper exclusion anchored to System32 and SysWOW64 (NR-DR-19; comparison decision `modify`). |
| `nukerat_icmluautil_com_elevation_child` | ecdc860d1f26 | 0e0524657ec0 | Helper exclusion anchored to System32 and SysWOW64 (NR-DR-19; comparison decision `modify`). The public second CLSID was not adopted (see the comparison). |
| `nukerat_screen_or_keyboard_capture_then_egress` | e4b45b460636 | 69ae790910ab | Platform-aware signer predicate: Windows signature status, default sacrificial hosts, or a Unix temporary or user-writable path (NR-DR-18). |
| `nukerat_network_process_autorun_registry_write` | c806fb8a4a16 | 002a83a1c8e8 | `RunOnceEx` added to the autorun key set (comparison decision `modify`); platform-aware signer predicate (NR-DR-18). |
| `nukerat_network_process_writes_executable_content` | 5fc907887dc4 | 2dacaf877d73 | Any file in a Startup folder now matches regardless of extension (comparison decision `modify`); platform-aware signer predicate (NR-DR-18). |

## Re-review of the v3 rules

- **Platform predicate:** traced Windows (status test unchanged), default sacrificial hosts (unchanged) and Unix (path test). A Unix implant run from `/usr/local/bin` or `/opt` is missed (`accepted_gap`); an unrelated developer binary in `/home` that beacons recurrently or listens is a false positive and is the main Unix noise source. `principal.platform` unset on a Windows sensor makes the unsigned branch silently miss, which the prerequisites now name.
- **Helper exclusions:** a copy of `WerFault.exe` or `conhost.exe` outside System32 and SysWOW64 is now reported; a legitimate helper at the standard path is still excluded, so a payload injected into or masquerading as those helpers at the standard location is not reported by these two rules (compensating signal: `nukerat_network_process_remote_thread_injection`).
- **Child-process path branch:** the user-writable child branch reports any executable launched from AppData, Downloads, Desktop, Documents, ProgramData, Windows Temp or Unix temporary directories by an unsigned network-active parent; self-updaters overlap, which is why the parent predicate and egress ordering stay mandatory.
- **Autorun and startup:** the `RunOnceEx` and Startup-folder branches add benign overlap only for unsigned network-active writers. The Startup branch matches any extension, which includes non-executable files, accepted because the folder itself is the persistence effect.
- No new `blocker` finding. The earlier `high` findings remain fixed.

## Required follow-up

- Tenants must map the vendor EDR events (`MEMORY_PROTECTION` with old and new protection and region type, `SET_WINDOWS_HOOK`, `SCREEN_CAPTURE`, `PROCESS_MODULE_LOAD`) before the dependent rules can fire; this is a permanent, documented property of the output.
- Public-rule comparisons (`public-rules/comparisons/nukerat/`) must be re-run when any rule changes.
