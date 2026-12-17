# Public-rule comparison: nukerat_unix_transient_library_load

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_unix_transient_library_load.yaral`
- Internal SHA-256: `3dafbdd5730b124bdf9f2efc089764fef15470534ee7d97cd5643a468e3ec416`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/linux/defense_evasion_fileless_execution_via_unusual_memfd_create.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/linux/defense_evasion_fileless_execution_via_unusual_memfd_create.toml) (Elastic Fileless Execution via Unusual memfd_create (KQL; `memfd_create` process events from unusual executable paths)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `2b8ee3155028c671898339d77a69fe54a8ae1541e656b2f448b000f10034b41c`
- Scope mapping rationale: Both address memfd-based fileless execution (T1620). The public rule alerts on a `memfd_create` event for a process whose executable sits in unusual paths; NukeRat's `load-so` creates a memfd from the implant (path unremarkable) and then maps it as a library, so the effect is the library mapping, not the process path.
- Procedures: NR-P23

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Library written to a memfd and `dlopen`ed (NR-P23) | covered (module mapped from `/memfd:` or `/proc/*/fd/*`) | not covered (memfd_create event with an unusual implant path only) | anonymous-file library mapping - strong | none | ours_stronger | `linux/.../load_so.nim` L10-51 |
| `memfd_create` call by an implant in an unusual path | not covered | covered | memfd_create from /tmp, /dev/shm and similar paths - moderate | none | public_stronger | public query |
| macOS temporary dylib load and removal | covered (ld-<digits>.dylib) | not covered | temporary library mapping - moderate | none | ours_stronger | `mac/.../load_dylib.go` L10-30 |
| Preceding network activity | not required (v2) | not required | none | none | equivalent | rule events |
| Cleanup (temp file removal) | not covered | not covered | none | none | insufficient_evidence | `load_dylib.go` removes the file |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: `memfd_create` events by implants in unusual paths.
- Missing from public rule: none.
- Missing from both: macOS file removal.

## Detection edge cases and blind spots

- Many sensors do not export library mappings, so the rule may be inactive on Linux without eBPF or EDR support.
- Container runtimes and browsers use memfd for benign reasons.
- Library file names for macOS follow Go `CreateTemp`, which a rebuilt implant could change.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Library mapped from memfd or a descriptor path | strong | ours | kernel mapping, no benign common case | container runtimes |
| memfd_create by a process in /tmp or /dev/shm | moderate | public | path dependent | browsers and package tools |

## Public-rule weaknesses

- Alerts on the call by process path, not on the loaded library; blind when the implant path is ordinary.

## Internal-rule weaknesses

- Requires mapping telemetry; the macOS name pattern is a default.

## Decision trail

- Candidate improvement: memfd_create events from processes running out of unusual paths. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P23 and NR-DR-13.
- Decision: `reject`.
- Reason:
  - The public predicate depends on the implant's own executable path, a mutable property, and has no source support for NukeRat.
  - `memfd_create` alone is common (browsers, runtimes); the library-mapping effect is stronger.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: memfd execution of ELF programs. Internal: library mapping on Linux and macOS. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: memfd_create events from processes running out of unusual paths.
- Required telemetry: Linux EDR or auditd `memfd_create` events with process executable path.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_unix_memfd_create_unusual_path {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $m.metadata.product_event_type = "memfd_create"
    $m.principal.hostname = $host
    $m.principal.process.product_specific_process_id = $pid
    re.regex($m.principal.process.file.full_path, `^/(tmp|var/tmp|dev/shm|home|run/user)/`)
  match:
    $host, $pid over 15m
  outcome:
    $process = array_distinct($m.principal.process.file.full_path)
  condition:
    $m
}
```

It adds a latency branch on the call but with more benign noise; rejected.
