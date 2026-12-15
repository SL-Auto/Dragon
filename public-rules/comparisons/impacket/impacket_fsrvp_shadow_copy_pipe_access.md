# Public-rule comparison: impacket_fsrvp_shadow_copy_pipe_access

## Identity and independence gate

- Internal tool: `impacket`
- Internal canonical rule: `detections/impacket/yaral/impacket_fsrvp_shadow_copy_pipe_access.yaral`
- Internal SHA-256: `1b14d6f197232cd2d472f64bbbce14c3a3793e90544dc621dc68d8f679635391`
- Internal review completed before public comparison: `yes` (`reviews/impacket/detection-review.md`, REVIEW-016 to REVIEW-019)
- Public source/revision/path: `public-rules/snapshots/elastic-security/e80a9c7b9a57ba10f165ed15608933ad91e7b2cc/rules/cross-platform/credential_access_forced_authentication_pipes.toml`
- Public SHA-256: `ba0ca6f03e436bb82634c402f84e5511958d86df721eaed9d2124ac232e459d3`
- Scope mapping rationale: mapped by procedure IMP-25 (FSRVP over FssagentRpc) and T1003.003/T1187, not by name; the public rule lists the same pipe among coercion pipes.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Pipe access on target | covered (5145 FssagentRpc) | covered (5145 among eight pipes) | 5145 pipe name: moderate | source IP | equivalent | rule bodies |
| Shadow copy actually created | covered (VSS 8222 same host) | not covered | VSS 8222: strong for the effect | backup baseline | ours_stronger | `fsrvp.py` Start/Commit |
| Probe or coercion without creating a copy (`IsPathSupported`) | not covered by this rule | covered only when preceded by a Linux outbound 445 connection | pipe access: weak alone | Linux 445 connection: moderate | public_stronger for Linux-origin | `fsrvp.py` L241 |
| Cross-host origin | not covered | covered (Linux endpoint telemetry, 15 s sequence) | cross-host sequence: moderate | source IP | different_scope | rule body |

## Missing detection branches

- Missing from ours: pipe-only probe branch and Linux-origin sequence.
- Missing from public rule: the shadow-copy effect.
- Missing from both: caller identity continuity across 5145 and 8222.

## Detection edge cases and blind spots

FSRVP exists only where the File Server VSS Agent is present; backup orchestration uses it; the Linux-origin precondition assumes the attacker host is monitored; 15 second window fails for slow tooling; 5145 volume is high.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| 5145 FssagentRpc | moderate | both | direct interface access | Backup overlap |
| VSS 8222 after access | strong | ours | actual effect | Backup overlap |
| Linux outbound 445 then pipe | moderate | public | origin context | Requires Linux telemetry |

## Public-rule weaknesses

Fires on seven other pipes, so it is not FSRVP-specific; needs Linux endpoint telemetry for the sequence.

## Internal-rule weaknesses

Cannot see the probe or coercion branch; identity continuity is not provable.

## Decision trail

- Candidate improvement: pipe-only branch without shadow-copy creation.
- Independent verification: `IsPathSupported` and `GetSupportedVersion` exist in the pinned library; this is a real branch.
- Decision: `modify`
- Reason: adopted as a separate LOW compensating rule; the Linux-origin sequence and multi-pipe list are rejected because they depend on endpoint telemetry outside our prerequisites and widen scope to unrelated pipes.
- Canonical change: new `impacket_fsrvp_pipe_access_by_unexpected_source`; downstream artifacts regenerated.
- Required regeneration: done.

## Unmatched scope

Linux-origin sequencing is outside our telemetry assumptions.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: FSRVP probe without shadow copy
- Required telemetry: 5145 IPC$ detailed share auditing
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_impacket_fsrvp_pipe_access_by_unexpected_source {
 meta:
  author = "Detection Research Agent"
  description = "Detects remote access to the FssagentRpc named pipe over IPC$ without requiring a shadow copy to be created, covering MS-FSRVP calls such as path-support probes that cause the target to authenticate outward or enumerate shadow-copy state"
  date = "2026-12-15"
  status = "experimental"
  severity = "LOW"
  severity_rationale = "Pipe access alone shows the File Server VSS Agent interface was reached but not what was done; legitimate backup and storage management use the same pipe."
  procedure_ids = "IMP-25"
  log_source_prerequisites = "Windows Security 5145 detailed file share auditing including IPC$ relative target names"
  false_positives = "Backup and snapshot orchestration, storage management consoles, and vulnerability scanners that probe RPC pipes"
  references = "reports/impacket/source-analysis.md, reviews/impacket/detection-review.md"
  validation_status = "needs_validation"
  review_status = "reviewed_with_gaps"
  review_reference = "reviews/impacket/detection-review.md"
 events:
  $e.metadata.product_event_type = "5145"
  re.regex($e.target.resource.name, `(?i)\\IPC\$\\FssagentRpc$`)
  $e.principal.ip = $src
  $e.target.hostname = $host
 match: $src, $host over 15m
 condition: $e
}
```

Adopted as the canonical compensating rule.
