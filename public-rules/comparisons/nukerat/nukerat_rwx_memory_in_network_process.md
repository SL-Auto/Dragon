# Public-rule comparison: nukerat_rwx_memory_in_network_process

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_rwx_memory_in_network_process.yaral`
- Internal SHA-256: `3e0e2b4bffe246e8f1827519afcc098b63208e787fa98c2e13b1c39bd6f7e2a7`
- Internal SHA-256 before this comparison (v2, reviewed): `16c82dcdb238e5ce7fc4e2c9eb9849af3ca025f03f9ef071d241f3fba3ec2f9b`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/defense_evasion_posh_process_injection.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/defense_evasion_posh_process_injection.toml) (Elastic Potential Process Injection via PowerShell (KQL on script-block text)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `50397c04f92fdeb93f4c50b5f09aa82e06adefde1a7bb3dc154b514bf1f6a183`
- Scope mapping rationale: Both detect in-memory code execution primitives (T1055, T1620) but the public rule inspects PowerShell script blocks for API names such as `VirtualAlloc`; the NukeRat loader is a compiled implant whose RWX allocation appears only in EDR memory telemetry.
- Procedures: NR-P06,NR-P24

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Loader allocates RWX and runs the stage (NR-P06) | covered | not covered (no script block) | RWX private allocation in a network process - moderate | RW to RX rule | ours_stronger | `utils/winapi/handlers.nim` L172-174; `loader/utils/stage.nim` |
| Linux ELF BOF trampoline RWX (NR-P24) | covered | not covered | RWX mmap - moderate | none | ours_stronger | `linux/.../trampoline.nim` L18 |
| Script-block injection API combination | not covered | covered | script-block API names - moderate | none | different_scope | public query |
| Preceding download of the stage | covered (egress before allocation, v2 ordering) | not covered | network ordering - moderate | recurrence rule | ours_stronger | `loader/utils/network/http.nim` |
| Cleanup | not covered | not covered | none | none | insufficient_evidence | no cleanup event |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: PowerShell reflective loaders are not a NukeRat branch.
- Missing from public rule: none.
- Missing from both: stage cleanup.

## Detection edge cases and blind spots

- EDR products differ on whether they report allocations or protection changes.
- JIT runtimes allocate RWX; signer and egress filters bound but do not remove this.
- A DLL build runs the loader inside any host process.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Private RWX allocation after egress | moderate | ours | effect-near, JIT overlap | JIT-compiling runtimes |
| PowerShell script-block API co-occurrence | moderate | public | specific text, evadable by encoding | admin scripts |

## Public-rule weaknesses

- Only PowerShell; blind to compiled loaders.

## Internal-rule weaknesses

- Vendor-specific event; misses the stageless RW to RX path (handled by the split rule).

## Decision trail

- Candidate improvement: CLR hosting in a process that is unverified or a default host, with prior egress (compensating signal for the .NET execution branch). The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P06, NR-P10 and NR-DR-01.
- Decision: `reject`.
- Reason:
  - The public logic is scoped to script-block text and has no equivalent for compiled implants.
  - The real gap in the RWX rule (RW to RX transitions) was found by source review and fixed by a split before this comparison.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: PowerShell injection. Internal: loader RWX and Unix trampoline. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: CLR hosting in a process that is unverified or a default host, with prior egress (compensating signal for the .NET execution branch).
- Required telemetry: Sysmon Event ID 7 or EDR module-load events for `mscoree.dll` and `clr.dll` with process image and signer.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_clr_load_in_network_process {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $m.metadata.event_type = "PROCESS_MODULE_LOAD"
    $m.principal.hostname = $host
    $m.principal.process.product_specific_process_id = $pid
    re.regex($m.target.file.full_path, `(?i)\\(mscoree|clr)\.dll$`)
    $m.principal.process.file.signature_info.verification_status != "VERIFIED"

    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
  match:
    $host, $pid over 10m
  outcome:
    $images = array_distinct($m.principal.process.file.full_path)
  condition:
    $m and $n
}
```

Unsigned .NET applications load the CLR constantly, so the signal has no discriminating power without a managed-code indicator; rejected.
