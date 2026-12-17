# Public-rule comparison: nukerat_network_process_spawns_child

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_network_process_spawns_child.yaral`
- Internal SHA-256: `1d243c6254f024dd65725b5deff49189d69090987cd7dc0fe87af88b421e009b`
- Internal SHA-256 before this comparison (v2, reviewed): `2f714549d51972e2541ef93b4ca53fd946f6cbd33da31738bc831596016953b9`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/defense_evasion_communication_apps_suspicious_child_process.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/defense_evasion_communication_apps_suspicious_child_process.toml) (Elastic Suspicious Child Process of Communication Apps (EQL; parent allow-list, child path exclusions)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `39b42d6979f12f0cc0b3208f8b8c2879ae8e1a218b39c82024f9f7c477f018a0`
- Scope mapping rationale: Both detect an unexpected child process of a network-active application (T1059, T1204). The public rule fixes a list of chat-application parents and excludes child paths under Program Files and common signed browsers; ours treats any unverified network-active process or default host as the parent.
- Procedures: NR-P07

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Implant runs `cmd`, `powershell` or LOLBIN children (NR-P07) | covered | not covered (parent list) | child image from unsigned network parent - moderate | none | ours_stronger | `capabilities/shell.nim` L114-133; `lolbins/core.nim` |
| Child launched from a user-writable location | covered after this comparison (v3 branch) | covered (child path outside Program Files) | child path classification - moderate | none | equivalent | public `process.executable` exclusions |
| Parent identity | covered (egress plus signer) | covered (fixed parent names) | parent prevalence - weak for names | none | ours_stronger | public parent list |
| Exclusions for benign paths | none for Program Files | excludes `?:\\Program Files\\*.exe` | path exclusion - fail-open: an implant placed in Program Files is excluded | none | ours_stronger | public query |
| Cleanup | not covered | not covered | none | none | insufficient_evidence | no cleanup event |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Child path branch (closed by this comparison).
- Missing from public rule: none for NukeRat.
- Missing from both: cleanup.

## Detection edge cases and blind spots

- Child path classification fits NukeRat `spawn` and `runas` of staged tools (NR-P07, NR-P20).
- Path exclusions for Program Files are fail-open for implants installed there and were not adopted.
- Unix children of shells launched by the implant are covered by the Unix path regexes.
- Benign self-updaters launch children from AppData and overlap the new branch.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Interpreter or LOLBIN child of an unverified network process | moderate | ours | profile-independent | installers and build agents |
| Executable launched from a user-writable path by an unverified network process | moderate | ours (v3) | staging effect, mutable path | self-updaters |
| Fixed chat-app parent names | weak | public | mutable names | legitimate app features |

## Public-rule weaknesses

- Parent allow-list and Program Files exclusion are evadable and mutable.

## Internal-rule weaknesses

- v2 child set could not see an arbitrary staged binary in a user-writable path (NR-DR-08).

## Decision trail

- Candidate improvement: Arbitrary staged binary launched from a user-writable path by an unverified network-active parent. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P07 and NR-P20 in `reports/nukerat/source-analysis.md` (`spawn.nim` launches an operator-chosen path; `upload.nim` stages files) and against `reviews/nukerat/detection-review.md` NR-DR-08.
- Decision: `modify`.
- Reason:
  - Adopted from the public logic only the idea of classifying the child by path: an executable launched from AppData, Downloads, Desktop, Documents, ProgramData, Windows Temp or a Unix temporary directory by an unverified network-active parent.
  - Not adopted: the parent allow-list and the Program Files path exclusion, which are fail-open for the implant.
- Canonical result: canonical rule `nukerat_network_process_spawns_child` changed (child-path branch added, v3); the proposed code differs from the final code by keeping the egress ordering and signer predicate.
- Regeneration: detection review (NR-DR-08 narrowed, v3 table), telemetry file (no new capability), five translations regenerated, dependency and manifest hashes, and this comparison re-run against the revised rule.

## Re-comparison after adoption

- The revised canonical rule (SHA-256 above) was re-run against this public rule's branches: the adopted branch now shows `equivalent` or `ours_stronger` in the matrix, no new missing branch was introduced, and the rejected parts of the proposal stay rejected.
- Preserved original proposal and final divergence: see the code below and the Canonical result line.

## Unmatched scope

Public: chat-application abuse. Internal: implant execution on three platforms. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: Arbitrary staged binary launched from a user-writable path by an unverified network-active parent.
- Required telemetry: PROCESS_LAUNCH (Sysmon Event ID 1 or Security 4688) with image path and parent process ID; process-attributed NETWORK_CONNECTION.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_network_process_spawns_writable_child {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
    $n.principal.process.file.signature_info.verification_status != "VERIFIED"

    $c.metadata.event_type = "PROCESS_LAUNCH"
    $c.principal.hostname = $host
    $c.principal.process.product_specific_process_id = $pid
    re.regex($c.target.process.file.full_path, `(?i)(\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\\ProgramData\\|\\Windows\\Temp\\|^/tmp/|^/var/tmp/|^/dev/shm/)`)

    $c.metadata.event_timestamp.seconds >= $n.metadata.event_timestamp.seconds
  match:
    $host, $pid over 15m
  outcome:
    $children = array_distinct($c.target.process.file.full_path)
  condition:
    $n and $c
}
```

It closes the arbitrary staged-binary branch; the canonical rule adopted it as an alternative inside the existing child predicate instead of a separate rule, and kept the platform-aware parent predicate.
