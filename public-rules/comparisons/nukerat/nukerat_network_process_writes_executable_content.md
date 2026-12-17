# Public-rule comparison: nukerat_network_process_writes_executable_content

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_network_process_writes_executable_content.yaral`
- Internal SHA-256: `2dacaf877d73ae6ab7e6b61dac449573ef3035af7e687f39ed70b4ec9aabf423`
- Internal SHA-256 before this comparison (v2, reviewed): `5fc907887dc4f701c45865926ec1e8fee250baf34694d71742a5d328b5cc1db9`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/persistence_startup_folder_file_written_by_unsigned_process.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/persistence_startup_folder_file_written_by_unsigned_process.toml) (Elastic Startup Folder File Written by Unsigned Process (EQL; unsigned process from writable path, then a file in a Startup folder within 5 seconds)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `966c99b33d13266ad5079875a0ece56f4b75cae9ff1c9787d1626763cc50bda2`
- Scope mapping rationale: Both detect a non-trusted process writing persistence or staging files (T1547.001, T1105). The public rule limits writes to the two Startup folders and requires the writer to have been launched from a fixed set of writable paths; ours requires a network-active unverified writer and executable content in user-writable paths.
- Procedures: NR-P20

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Upload or copy of an executable into a user path (NR-P20) | covered | not covered | executable extension in writable path - moderate | none | ours_stronger | `upload.nim`; `filesystem.nim` |
| Any file written to a Startup folder | not covered in v2 (extension list) | covered (any extension) | Startup folder write - strong persistence effect | none | public_stronger | public `file.path` list |
| Writer identity | covered (unverified network-active) | covered (untrusted, writable launch path) | signer plus path - moderate | none | equivalent | public sequence by entity |
| Rename after write | covered when the EDR reports renames | not covered | FILE_MOVE - moderate | none | ours_stronger | `filesystem.nim` rename commands |
| Cleanup | not covered | not covered | none | none | insufficient_evidence | `rm` command |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Any-extension Startup folder writes (closed by this comparison).
- Missing from public rule: none.
- Missing from both: write-then-delete cleanup.

## Detection edge cases and blind spots

- A Startup-folder shortcut or `.url` file has no executable extension in our list.
- The public five-second launch-to-write span is too tight for operator-driven uploads, so it was not adopted.
- `NT AUTHORITY` user exclusion is fail-open for SYSTEM-context implants.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Startup folder file by an unverified network-active process | strong | ours (v3) and public | directly the persistence effect | installers |
| Executable content in a user-writable path | moderate | ours | staging effect, mutable name | installers and updaters |

## Public-rule weaknesses

- Five-second sequence and `NT AUTHORITY` exclusion miss operator-driven and SYSTEM-context writes.

## Internal-rule weaknesses

- v2 required an executable extension, missing `.url`, `.wsf` and other Startup-folder content.

## Decision trail

- Candidate improvement: Any-extension write to a Startup folder. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P20 and NR-DR-12; `upload.nim` accepts an operator-chosen path and name.
- Decision: `modify`.
- Reason:
  - Adopted: any file written to a Startup folder by an unverified or default-host network-active process.
  - Not adopted: the five-second launch-to-write sequence, the `NT AUTHORITY` exclusion and the fixed launch-path list, which are fail-open for implants.
- Canonical result: canonical rule `nukerat_network_process_writes_executable_content` changed (Startup-folder branch, v3); the proposed code is the adopted branch.
- Regeneration: detection review (v3 table), translations regenerated (spec STARTUP branch), dependency and manifest hashes, comparison re-run.

## Re-comparison after adoption

- The revised canonical rule (SHA-256 above) was re-run against this public rule's branches: the adopted branch now shows `equivalent` or `ours_stronger` in the matrix, no new missing branch was introduced, and the rejected parts of the proposal stay rejected.
- Preserved original proposal and final divergence: see the code below and the Canonical result line.

## Unmatched scope

Public: Startup-folder persistence. Internal: tool staging and renames. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: Any-extension write to a Startup folder.
- Required telemetry: FILE_CREATION (Sysmon Event ID 11) or EDR FILE_MOVE with full path and creating process; process-attributed NETWORK_CONNECTION.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_network_process_writes_startup_folder_file {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $f.metadata.event_type = /^(FILE_CREATION|FILE_MOVE)$/
    re.regex($f.target.file.full_path, `(?i)\\Start Menu\\Programs\\Startup\\[^\\]+$`)
    $f.principal.hostname = $host
    $f.principal.process.product_specific_process_id = $pid
    $f.principal.process.file.signature_info.verification_status != "VERIFIED"

    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
  match:
    $host, $pid over 15m
  outcome:
    $files = array_distinct($f.target.file.full_path)
  condition:
    $f and $n
}
```

It isolates the Startup-folder branch; the canonical rule adopted it as an alternative inside the existing file predicate.
