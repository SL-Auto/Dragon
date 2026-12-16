# Metasploit Framework adversarial detection-logic review

## Review scope

- Revision `fa68d9cca90702cb1ae86dbae72d53d0738f7a12`, procedures MSF-P01 to MSF-P14 in `reports/metasploit-framework/source-analysis.md` (victim-side scope).
- 20 rules under `detections/metasploit-framework/yaral/`, including two added after public comparison (MSF-DR-08, MSF-DR-09).
- Method: every rule was assumed wrong until supported. Service naming, pipe commands, registry paths, injection-to-egress sequences and fan-out logic were traced against module and library source, and the native-stage limits were recorded.

## Overall assessment

The highest-confidence rules target implementation constants:
- getsystem pipe services and processes
- psexec service naming
- UAC-bypass class keys
- Meterpreter PowerShell class names
- event-log clear bursts

The behavioral rules (migration to egress, LSASS access, pivots, interpreter children) are tool-agnostic. Post modules that use only in-session APIs have limited host visibility. No blocker remains.

## Findings

### MSF-DR-01 — Meterpreter native stages are outside this repository

- Severity: `medium`
- Procedures: MSF-P03 to MSF-P07.
- Assumption challenged: that native extension behavior can be cited at line level.
- Gap or failure mode: the C sources live in `metasploit-payloads` and `mettle`.
- Resolution: `accepted_gap`. Behaviors are taken from the framework interface (`priv.rb` technique IDs and service naming) and long-standing documentation. They are labeled medium confidence in the report. A future pinned analysis of `metasploit-payloads` would raise confidence.

### MSF-DR-02 — module defaults are operator-overridable

- Severity: `medium`
- Rules: `msf_psexec_random_service`, `msf_getsystem_named_pipe_service`
- Gap or failure mode: `SERVICE_NAME` and `SERVICE_DISPLAY_NAME` override the psexec defaults. The getsystem pipe command is fixed in the stage.
- Resolution: `accepted_gap`. The psexec rule is high severity when the defaults match. The service-spawned shell and interpreter rules compensate for renamed services.

### MSF-DR-03 — in-session post modules leave little host evidence

- Severity: `high`
- Procedure: MSF-P09.
- Gap or failure mode: many gather modules use Meterpreter API reads (registry, files, WMI) without child processes, so standard telemetry sees nothing distinctive.
- Resolution: `accepted_gap`. Coverage relies on LSASS access, the interpreter-child rule, the Meterpreter PowerShell class rule and transport rules. Registry and file read auditing (SACLs) would improve this branch.

### MSF-DR-04 — the exploited-parent rule overlaps sanctioned automation

- Severity: `medium`
- Rule: `msf_exploited_parent_spawns_shell`
- Gap or failure mode: build servers, admin consoles and macros legitimately spawn shells.
- Resolution: `accepted_gap`, at medium severity with parent allowlisting. Per-exploit IDS signatures complement it for MSF-P12.

### MSF-DR-05 — the remote-thread rule depends on stable process IDs

- Severity: `medium`
- Rule: `msf_remote_thread_then_target_egress`
- Gap or failure mode: other migration techniques (APC or thread hijacking) do not emit Sysmon Event ID 8, and the target process ID must be logged consistently.
- Resolution: `accepted_gap`. The LSASS and RWX-style behaviors are compensating signals. The 5-minute window limits PID-reuse collisions.

### MSF-DR-06 — LSASS access masks

- Severity: `low`
- Rule: `msf_lsass_memory_access`
- Gap or failure mode: other read-capable masks exist.
- Resolution: `fixed` in design. The anchored mask set covers the common memory-read combinations. System binaries are excluded, and the signer filter fails open.

### MSF-DR-07 — name-poisoning telemetry needs response parsing

- Severity: `medium`
- Rule: `msf_name_resolution_poisoning`
- Gap or failure mode: few sensors parse LLMNR and NBNS responses.
- Resolution: `accepted_gap`. The prerequisites state the Zeek or NDR need.

## Comparison-driven additions (2026-11-21)

### MSF-DR-08 — getsystem process branch

- Severity: `medium`
- Rule: new `msf_getsystem_pipe_echo_process`
- Gap or failure mode: the service rule needs 7045 or 4697 collection.
- Resolution: `compensating_signal`. The public rules detect the cmd process that writes into the pipe. Adopted as a process-creation rule with the same anchored pipe-redirection regex.

### MSF-DR-09 — Meterpreter PowerShell extension

- Severity: `medium`
- Rule: new `msf_meterpreter_powershell_extension_classes`
- Gap or failure mode: no rule covered the PowerShell extension.
- Resolution: `compensating_signal`. A 4104 script block containing the extension's `MSF.Powershell` class names.

## Not observable or excluded

- Excluded as operator infrastructure or offline generation: the console, handler, RPC and database, msfvenom, encoders, NOPs, evasion generators and `auxiliary/server`.
- Incognito token impersonation is API-only, with compensating coverage from the interpreter-child and LSASS rules.

## Re-review

- All 20 rules were re-traced after the meta-string sanitization and MSF-DR-08 and MSF-DR-09.
- Ports use integer equality, joins carry host and process ID, ordered sequences enforce order, and exclusions fail open.
- No unresolved `blocker` remains.

## Required follow-up

- Pin and analyze `metasploit-payloads` and `mettle` to raise native-stage confidence.
- Enable script-block logging, Sysmon Event ID 8 and service auditing.
- Baseline approved scanners and automation.
- Keep all rules experimental.

### MSF-DR-delta-2026-12-15 (`fa68d9c` to `0cb6139`)

- `high` (gap found): `msf_recurrent_unsigned_egress` requires five connections in four distinct minutes within one hour, so async polling with long intervals, jitter and work-hour windows falls outside it. New `msf_low_and_slow_unsigned_egress` (LOW, 24 hour window, six connections across four hours). Challenges: weak signal with broad benign overlap (no exclusions added, signer is the only filter and it is mutable); work-day masks create multi-day silence (`accepted_gap`); PID changes on restart break the join (`accepted_gap`, compensating signal `msf_recurrent_unsigned_egress` on active days); retention below 24 hours disables it.
- `low`: the new macOS post module falls in the MSF-P09 file-read class; no macOS-specific rule exists, and file-read telemetry on macOS is vendor-dependent (`accepted_gap`).
- `low`: remote modules add target effects of classes already inventoried; no change.
- Re-review: no blocker; the new rule reuses the field mapping of the one-hour rule.

### MSF-DR-delta-2 (2026-12-16)

- `low`: upstream delta reviewed (see report); no new procedure, rule, telemetry or translation change required. `no_change_needed`.
