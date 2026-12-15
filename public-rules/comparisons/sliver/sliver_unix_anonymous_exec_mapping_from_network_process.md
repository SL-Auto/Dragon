# Public-rule comparison: sliver_unix_anonymous_exec_mapping_from_network_process

## Identity and independence gate

- Internal tool: `sliver`
- Internal canonical rule: `detections/sliver/yaral/sliver_unix_anonymous_exec_mapping_from_network_process.yaral`
- Internal SHA-256: `371d1b3f40118a2d28bda378870d1de006820f83f7070f3e8d52b881edef9896`
- Internal review completed before public comparison: `yes` (`reviews/sliver/detection-review.md`, SL-DR-delta-2026-12-15)
- Public source/revision/path: `public-rules/snapshots/elastic-security/e80a9c7b9a57ba10f165ed15608933ad91e7b2cc/rules/linux/execution_netcon_from_rwx_mem_region_binary.toml`
- Public SHA-256: `e3af883f5dbe6f807b1fe8786500dbe6d19178ea556ef8e44e0b5c4ac0428549`
- Scope mapping rationale: mapped by procedure PROC-027 (executable memory transition then network egress) and T1620, not by name; both rules join a memory-protection event to network activity.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Image mapped anonymous read-write, then flipped to read-execute | covered (anonymous mapping gains execute) | not covered (requires read-write-execute permissions) | memory protection transition: moderate | same-process egress | ours_stronger for this loader | `memory_unix.go` forbids write plus execute |
| Writable and executable region (other loaders, shellcode stagers) | not covered (RWX is not required) | covered (mprotect with RWX arguments) | RWX region: moderate | network connection | public_stronger for RWX stagers | rule body |
| Same-process outbound egress | covered | covered (network event after the mprotect) | process-attributed connection: moderate | recurrence rules | equivalent | both |
| Mapping backing (anonymous versus file) | covered when telemetry provides it | not covered (auditd arguments only) | backing flag: strong where present | none | ours_stronger where EDR exists | telemetry notes |
| Dlopen of imported libraries | not covered | not covered | module load: weak | PROCESS_MODULE_LOAD rule | neither | `memmod_elf.go` |
| Cleanup (munmap) | not covered | not covered | none | none | neither | `memory_unix.go` close |

## Missing detection branches

- Missing from ours: RWX stager branch and auditd-only deployments.
- Missing from public rule: the write-xor-execute (read-execute) transition used by the analyzed loader, and mapping backing.
- Missing from both: unmap and cleanup, and file-backed ELF loads.

## Detection edge cases and blind spots

JIT runtimes make the same transition; auditd lacks mapping backing and the mprotect rule needs an extra audit rule and generates high volume; loaders running inside JIT-heavy hosts blend in; 30 minute window vs low-and-slow loading after a long idle; PID reuse; macOS telemetry availability; mprotect arguments are raw integers that differ by architecture.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Anonymous mapping becomes executable plus same-process egress | moderate | ours | close to the loader's observable effect, independent of names | JIT runtimes overlap |
| RWX mprotect then network event | moderate | public | covers one stager class | misses write-xor-execute loaders |
| Raw auditd mprotect protection argument | weak | public | no backing, architecture-dependent values | very high benign volume |

## Public-rule weaknesses

Requires read-write-execute permissions, which the analyzed loader explicitly refuses; needs an extra auditd rule and cannot tell anonymous from file-backed memory.

## Internal-rule weaknesses

Depends on EDR or eBPF memory-protection telemetry with a backing flag that the repository cannot verify; JIT overlap is not excluded; RWX stagers are outside the rule.

## Decision trail

- Candidate improvement: add an auditd mprotect (read-execute or read-write-execute argument) variant for hosts without EDR memory telemetry.
- Independent verification: auditd `mprotect` records carry only the raw protection argument and no mapping backing, so the variant cannot distinguish JIT activity from loaders; source analysis shows the loader's transition is read-execute, so the public RWX logic would not fire; no authorized telemetry is available to size the volume.
- Decision: `reject`
- Reason: the proposal would be dominated by benign JIT and plugin activity with no discriminating field, and the public RWX condition misses the analyzed loader; the gap is recorded as `accepted_gap` in the review. Canonical YARA-L is unchanged.
- Required regeneration: none.

## Unmatched scope

The public rule also targets RWX stagers outside Sliver's loader; these are outside this procedure.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: auditd-only hosts without mapping backing
- Required telemetry: auditd mprotect events normalized as SYSCALL with the third argument, plus process-attributed outbound connections
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_sliver_unix_rx_mprotect_from_network_process {
  meta:
    status = "experimental"
    validation_status = "unvalidated_proposal"
  events:
    $m.metadata.product_event_type = "SYSCALL"
    $m.additional.fields["syscall"].value.string_value = "mprotect"
    $m.additional.fields["a2"].value.string_value = /^(5|7)$/
    $m.principal.hostname = $host
    $m.principal.process.product_specific_process_id = $pid
    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
  match:
    $host, $pid over 30m
  condition:
    $m and $n
}
```

Rejected: no mapping-backing field means benign JIT dominates, and the rule would fire on most network-facing runtimes.
