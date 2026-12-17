# Public-rule comparison: nukerat_secondary_logon_token_child

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_secondary_logon_token_child.yaral`
- Internal SHA-256: `96a93e5d69c35020aa37a8932b6da05056de6a601ecdf533e92daff81f032f7e`
- Internal SHA-256 before this comparison (v2, reviewed): `a81fa773b7568c376564cf0dd5a36e826aa46d4e4de6afcf7f04759a33cc35bd`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/privilege_escalation_create_process_as_different_user.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/privilege_escalation_create_process_as_different_user.toml) (Elastic Privilege Escalation via Create Process as Different User (EQL; seclogon logon 4624 joined to a process by TargetLogonId)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `0e3ce13d7657e22af2d22d59588acce374f48b31266e2868f9e8f2f942a9934c`
- Scope mapping rationale: Both detect Secondary Logon abuse (T1134.002). The public rule needs a new logon event created by `svchost` with LogonProcessName `seclogo*` and a process started in that logon; ours uses seclogon as the creating parent in process creation.
- Procedures: NR-P08

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| `CreateProcessWithTokenW` from a stolen token (NR-P08) | covered (seclogon parent) | not covered (no new logon) | seclogon-parented child - moderate | injection rule | ours_stronger | `runas.nim` L99-127; `tokens/utils.nim` |
| `CreateProcessWithLogonW` fallback | covered if parent command line exists | covered (4624 plus process on logon ID) | logon-ID join - strong | none | complementary | `runas.nim` L91-97, L192 |
| `CreateProcessAsUserW` fallback (parent is the implant) | not covered by seclogon rule | not covered | child of the implant - covered by the child rule | child rule | insufficient_evidence | `runas.nim` L115-127 |
| `LogonUserW` network and interactive logons by the implant | not covered | not covered | 4624 LogonProcessName Advapi - weak: high volume | none | insufficient_evidence | `runas.nim` L75-89 |
| Helper exclusions | path anchored after this comparison | original file name used in sibling rule | anchored path - moderate | none | equivalent | sibling `...icmluautil.toml` uses `process.pe.original_file_name` |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Logon-ID attribution when the parent command line is missing.
- Missing from public rule: none.
- Missing from both: CreateProcessAsUserW parent is the implant, not seclogon.

## Detection edge cases and blind spots

- The 4624 plus 4688 join needs TargetLogonId on both events and local source `::1`, which parsers may not preserve.
- Token-based creation produces no new logon, so the public rule misses the implant's primary path.
- Legitimate runas and elevated installers match both rules.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| seclogon parent of the new process | moderate | ours | covers token and credential paths | runas by administrators |
| seclogon logon joined to a process by logon ID | strong | public | identity-precise but only for credential logons | runas by administrators |

## Public-rule weaknesses

- Misses token-based creation; requires logon ID parsing.

## Internal-rule weaknesses

- Needs the parent command line; v2 exclusions were name-based and fail-open (NR-DR-19).

## Decision trail

- Candidate improvement: Logon-ID attribution for the CreateProcessWithLogonW fallback when the parent command line is missing. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P08 in `reports/nukerat/source-analysis.md` and `reviews/nukerat/detection-review.md` (NR-DR-09, NR-DR-19).
- Decision: `modify`.
- Reason:
  - Adopted: the helper exclusion is anchored to System32 and SysWOW64 (a hardening verified by reading the v2 regex, prompted by the sibling public rule that keys the same exclusion on the PE original name).
  - Not adopted: the 4624 plus process join as a replacement or extra rule, because it covers only the `CreateProcessWithLogonW` fallback, requires logon-ID fields that most tenants do not parse, and the canonical parent-command-line logic already covers the same child.
- Canonical result: canonical rule `nukerat_secondary_logon_token_child` changed (anchored exclusion, v3); the proposal below is preserved unchanged and was not adopted.
- Regeneration: detection review (NR-DR-19, v3 table), translations regenerated, dependency and manifest hashes, comparison re-run.

## Re-comparison after adoption

- The revised canonical rule (SHA-256 above) was re-run against this public rule's branches: the adopted branch now shows `equivalent` or `ours_stronger` in the matrix, no new missing branch was introduced, and the rejected parts of the proposal stay rejected.
- Preserved original proposal and final divergence: see the code below and the Canonical result line.

## Unmatched scope

Public: logon-ID attribution. Internal: parent-command-line detection of token-based creation. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Logon-ID attribution for the CreateProcessWithLogonW fallback when the parent command line is missing.
- Required telemetry: Windows Security 4624 with LogonProcessName and TargetLogonId, and process creation (Sysmon Event ID 1 or Security 4688) with the logon ID.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_seclogon_logon_correlated_process {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $l.metadata.event_type = "USER_LOGIN"
    $l.metadata.product_event_type = "4624"
    $l.principal.hostname = $host
    $l.additional.fields["logon_process_name"] = "seclogo"
    $l.target.logon_id = $logon_id

    $p.metadata.event_type = "PROCESS_LAUNCH"
    $p.principal.hostname = $host
    $p.principal.user.userid = $user
    $p.additional.fields["logon_id"] = $logon_id
  match:
    $host, $logon_id over 1m
  outcome:
    $children = array_distinct($p.target.process.file.full_path)
  condition:
    $l and $p
}
```

It adds identity precision for one branch only and needs fields most tenants lack; not adopted.
