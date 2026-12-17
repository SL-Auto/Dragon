# Public-rule comparison: nukerat_named_pipe_server_with_network_peer

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_named_pipe_server_with_network_peer.yaral`
- Internal SHA-256: `bb9ed2882b9a28ef722599e5bf6777df4efe217f99bf71b9b61353f64f252e2e`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/privilege_escalation_named_pipe_impersonation.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/privilege_escalation_named_pipe_impersonation.toml) (Elastic Privilege Escalation via Named Pipe Impersonation (EQL; shell `echo > \\.\pipe\*` marker write)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `7a5a8c639c6a797f0c9c1c10b840b620ae6ccdfa3a07614cc5f153b17b4779de`
- Scope mapping rationale: Both involve named pipes and SYSTEM or relay privilege (T1134, T1021.002), but the public rule detects a shell writing a marker into a pipe as the client side of a token-impersonation handoff. NukeRat uses pipes as a transport (`CreateNamedPipeA` server and `CreateFileA` client) and never impersonates through a pipe (`system/core.nim` methods are inject, token and com).
- Procedures: NR-P03

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Pipe server created by a non-service process (NR-P03) | covered (Sysmon 17) | not covered | pipe creation by non-service image - moderate: custom pipe name is operator-defined | 5145 correlation | ours_stronger | `utils/network/smb.nim` L11-22 |
| Remote peer opens the pipe over IPC$ | covered (5145 join) | not covered | IPC$ access to the same pipe - strong | none | ours_stronger | `capabilities/relay/smb.nim` L54 |
| Shell writes a marker to a pipe for impersonation | not covered (not a NukeRat behavior) | covered | command-line marker - moderate: well known technique, mutable syntax | none | different_scope | public query; NukeRat `getsystem` methods |
| Child implant connection to the parent pipe | partial (via 5145 on the parent) | not covered | Sysmon 18 - weak alone | pipe rule | ours_stronger | `utils/network/smb.nim` L28-56 |
| Cleanup | not covered | not covered | none | none | insufficient_evidence | no pipe cleanup event |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: the shell pipe-write marker is not a NukeRat branch.
- Missing from public rule: none for NukeRat.
- Missing from both: pipe teardown.

## Detection edge cases and blind spots

- Sysmon 17 and Security 5145 record different name forms; normalization is mandatory (NR-DR-05).
- A relay that runs inside a System32 host is covered only because the v2 path exclusion was replaced with a pipe-name allow-list.
- 5145 volume can force sampling, losing the join.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Pipe created then opened from a remote host over IPC$ | strong | ours | near the relay effect | IPC$ pipe traffic by management software |
| Shell echo to a pipe path | moderate | public | specific syntax | impersonation tools use other syntax |

## Public-rule weaknesses

- Does not apply to transport pipes; depends on literal shell syntax.

## Internal-rule weaknesses

- Needs 5145 (high volume) and name normalization; a child implant that connects locally has no remote peer.

## Decision trail

- Candidate improvement: Shell-driven named-pipe marker write (public branch, not a NukeRat branch). The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against `reports/nukerat/source-analysis.md` NR-P03 and NR-P09 and `telemetry/nukerat.md`.
- Decision: `reject`.
- Reason:
  - NukeRat's `getsystem` methods (inject, token, com) do not use pipe impersonation, so the public branch has no source support.
  - Adding a shell-syntax branch would detect another tool rather than a NukeRat procedure.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: pipe impersonation. Internal: SMB transport and relay pipes. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `new_rule`
- Addresses branches: Shell-driven named-pipe marker write (public branch, not a NukeRat branch).
- Required telemetry: Process creation with command line (Sysmon Event ID 1 or Security 4688).
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_shell_pipe_marker_write {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $c.metadata.event_type = "PROCESS_LAUNCH"
    $c.principal.hostname = $host
    re.regex($c.target.process.file.full_path, `(?i)\\(cmd|powershell)\.exe$`)
    re.regex($c.target.process.command_line, `(?i)echo\s.*>\s*\\\\\.\\pipe\\`)
  match:
    $host over 5m
  outcome:
    $commands = array_distinct($c.target.process.command_line)
  condition:
    $c
}
```

It would detect a different technique; kept only as a record.
