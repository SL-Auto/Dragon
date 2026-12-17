# Public-rule comparison: nukerat_network_process_autorun_registry_write

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_network_process_autorun_registry_write.yaral`
- Internal SHA-256: `002a83a1c8e845204a35c4c69560d389f09451d34d42fdfb34e71a2d8a0144ed`
- Internal SHA-256 before this comparison (v2, reviewed): `c806fb8a4a163638e23cc984e142cfe13ae783a097077e2a3c24ec2f9ca94404`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/persistence_run_key_and_startup_broad.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/persistence_run_key_and_startup_broad.toml) (Elastic Startup or Run Key Registry Modification (EQL; Run, RunOnce, RunOnceEx, Policies Explorer Run, Winlogon Shell)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `d6a04c9dc88a9cf762cc6a519f0f1ab3371d348db80c9649386b2a7e93cea64a`
- Scope mapping rationale: Same persistence effect (T1547.001). The public rule watches HKLM and HKU key sets for any process with long data and benign-data exclusions; ours watches a wider key-class set for unverified network-active processes.
- Procedures: NR-P19

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Run and RunOnce value writes (NR-P19) | covered | covered | autorun write - moderate | none | equivalent | `reg.nim` `reg_create`, `reg_edit` |
| `RunOnceEx` key | not covered in v2 (regex required a trailing separator after RunOnce) | covered | autorun write - moderate | none | public_stronger | public `RunOnceEx`; our regex |
| Services, IFEO, logon-script, AppInit and COM-hijack keys | covered | not covered | autorun-class key write - moderate | none | ours_stronger | `reg.nim` |
| Writer identity and egress | covered | not covered (any process) | unverified network-active writer - strong | none | ours_stronger | rule events |
| Deletion and cleanup | covered (REGISTRY_DELETION) | not covered (change only) | key deletion - weak | none | ours_stronger | `reg_delete` |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: `RunOnceEx` (closed by this comparison).
- Missing from public rule: none for NukeRat.
- Missing from both: Startup folder file writes handled by the file rule.

## Detection edge cases and blind spots

- Sysmon must have RegistryEvent rules for each key class or no event exists.
- The public benign-data exclusions (`Program Files`, `AppData\\Local`) are fail-open for an implant staged in those paths and were not adopted.
- `reg edit` of an existing value is a modification, `reg create` a creation; both are covered.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Autorun-class registry write by an unverified network-active process | moderate | ours | effect-near, writer-aware | installers |
| Run-key change with long data | weak | public | benign exclusions are path-based | many installers |

## Public-rule weaknesses

- Any process qualifies; exclusions on path text are evadable.

## Internal-rule weaknesses

- v2 missed `RunOnceEx` because the key regex required a separator after `RunOnce`.

## Decision trail

- Candidate improvement: Missing `RunOnceEx` autorun key. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P19 and our regex (`RunOnceEx` is not matched by `RunOnce\\`).
- Decision: `modify`.
- Reason:
  - Adopted: add `RunOnceEx` to the autorun key set; verified by reading our regex and by the implant's registry commands accepting any key path (`reg.nim`).
  - Not adopted: the data-based benign exclusions, which would let a staged implant in `AppData\\Local` or `Program Files` avoid the rule.
- Canonical result: canonical rule `nukerat_network_process_autorun_registry_write` changed (v3); the proposed code matches the adopted branch.
- Regeneration: detection review (v3 table), translations regenerated (spec AUTORUN updated), dependency and manifest hashes, comparison re-run.

## Re-comparison after adoption

- The revised canonical rule (SHA-256 above) was re-run against this public rule's branches: the adopted branch now shows `equivalent` or `ours_stronger` in the matrix, no new missing branch was introduced, and the rejected parts of the proposal stay rejected.
- Preserved original proposal and final divergence: see the code below and the Canonical result line.

## Unmatched scope

Public: broad Run-key abuse by any process. Internal: operator registry commands from the implant. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: Missing `RunOnceEx` autorun key.
- Required telemetry: Sysmon Event ID 12 and 13 (REGISTRY_CREATION, REGISTRY_MODIFICATION, REGISTRY_DELETION) with key path and process; process-attributed NETWORK_CONNECTION.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_network_process_autorun_registry_write_runonceex {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $r.metadata.event_type = /^(REGISTRY_CREATION|REGISTRY_MODIFICATION|REGISTRY_DELETION)$/
    re.regex($r.target.registry.registry_key, `(?i)\\CurrentVersion\\RunOnceEx\\`)
    $r.principal.hostname = $host
    $r.principal.process.product_specific_process_id = $pid
    $r.principal.process.file.signature_info.verification_status != "VERIFIED"

    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
  match:
    $host, $pid over 30m
  outcome:
    $keys = array_distinct($r.target.registry.registry_key)
  condition:
    $r and $n
}
```

It isolates the missing key; the canonical rule adopted it by extending the existing key pattern rather than adding a rule.
