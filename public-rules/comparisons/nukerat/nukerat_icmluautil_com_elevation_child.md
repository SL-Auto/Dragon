# Public-rule comparison: nukerat_icmluautil_com_elevation_child

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_icmluautil_com_elevation_child.yaral`
- Internal SHA-256: `0e0524657ec0ceea92311d227a150550f208812928cd9c6394c47f2d7fb8ff21`
- Internal SHA-256 before this comparison (v2, reviewed): `ecdc860d1f269dd58931ee37e7351a5b85f140d801dc0e2c6d1386b5d42b3cfc`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/privilege_escalation_uac_bypass_com_interface_icmluautil.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/privilege_escalation_uac_bypass_com_interface_icmluautil.toml) (Elastic UAC Bypass via ICMLuaUtil Elevated COM Interface (EQL; dllhost parent with two CLSIDs, WerFault excluded by original file name)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `7c3af0f1de2ce8b03c1b0ff51528526ab96ee1844cf3b46c78805cba2f91810f`
- Scope mapping rationale: Same behavior (T1548.002): a child of the `dllhost.exe` COM surrogate hosting the ICMLuaUtil elevation class. The public rule lists two CLSIDs; NukeRat's source uses one (`system/methods.nim` L75, L89).
- Procedures: NR-P09

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Elevated COM server launches a child (NR-P09 com method) | covered | covered | child of CMSTPLUA surrogate - strong | injection rule | equivalent | `system/methods.nim` L89-110 |
| Second CLSID `{D2E7041B-...}` | not covered | covered | same class family - strong if used | none | public_stronger | public `process.parent.args` |
| Helper exclusions | anchored after this comparison | by PE original file name | original-name exclusion - moderate; path exclusion - moderate if anchored | none | equivalent | public `process.pe.original_file_name != WerFault.exe` |
| Injection into the elevated process | not covered here | not covered | remote-thread rule | remote thread rule | insufficient_evidence | `system/methods.nim` L111-137 |
| Product-specific exclusion (WireGuard installer) | not covered | excluded by path | path exclusion - fail-open | none | ours_stronger | public query |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Second CLSID (not used by the pinned source).
- Missing from public rule: none.
- Missing from both: elevation through classes other than ICMLuaUtil.

## Detection edge cases and blind spots

- Missing parent command line (4688 without command-line auditing) blinds both rules.
- Anchoring the helper exclusion to System32 and SysWOW64 closes the renamed-binary escape found in NR-DR-19.
- A rebuilt implant could use the second class; the pinned source does not.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| dllhost with the CMSTPLUA CLSID launching a child | strong | both | COM elevation effect | rare installers |
| Second CLSID variant | strong | public | same technique | none known |

## Public-rule weaknesses

- Product-specific path exclusion and extra CLSID are not tied to the implant.

## Internal-rule weaknesses

- v2 helper exclusion matched any directory (fixed).

## Decision trail

- Candidate improvement: Second ICMLuaUtil CLSID and a hardened helper exclusion. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P09 and `reviews/nukerat/detection-review.md` NR-DR-14 and NR-DR-19.
- Decision: `modify`.
- Reason:
  - Adopted: anchored helper exclusion (verified against our own regex, which matched `WerFault.exe` or `conhost.exe` in any directory).
  - Not adopted: the second CLSID, because the pinned NukeRat source never uses it and a NukeRat rule should not claim coverage the source does not support; not adopted: the WireGuard exclusion, which is fail-open and tool-unrelated.
- Canonical result: canonical rule `nukerat_icmluautil_com_elevation_child` changed (anchored exclusion, v3); the proposal below includes the second CLSID, which diverges from the final code.
- Regeneration: detection review (NR-DR-19, v3 table), translations regenerated, dependency and manifest hashes, comparison re-run.

## Re-comparison after adoption

- The revised canonical rule (SHA-256 above) was re-run against this public rule's branches: the adopted branch now shows `equivalent` or `ours_stronger` in the matrix, no new missing branch was introduced, and the rejected parts of the proposal stay rejected.
- Preserved original proposal and final divergence: see the code below and the Canonical result line.

## Unmatched scope

Public: generic ICMLuaUtil use. Internal: the NukeRat injection that follows. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: Second ICMLuaUtil CLSID and a hardened helper exclusion.
- Required telemetry: PROCESS_LAUNCH (Sysmon Event ID 1 or Security 4688 with command-line auditing) with parent image and command line.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_icmluautil_com_elevation_child_variants {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $c.metadata.event_type = "PROCESS_LAUNCH"
    $c.principal.hostname = $host
    re.regex($c.principal.process.file.full_path, `(?i)\\dllhost\.exe$`)
    re.regex($c.principal.process.command_line, `(?i)/Processid:\{(3E5FC7F9-9A51-4367-9063-A120244FBEC7|D2E7041B-2927-42FB-8E9F-7CE93B6DC937)\}`)
    not re.regex($c.target.process.file.full_path, `(?i)\\Windows\\(System32|SysWOW64)\\(conhost|WerFault)\.exe$`)
  match:
    $host over 15m
  outcome:
    $children = array_distinct($c.target.process.file.full_path)
    $command_lines = array_distinct($c.target.process.command_line)
  condition:
    $c
}
```

It closes the exclusion escape and adds a class variant; only the exclusion was adopted because the variant has no source support in the pinned implant.
