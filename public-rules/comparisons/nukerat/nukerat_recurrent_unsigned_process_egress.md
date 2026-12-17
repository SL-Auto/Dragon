# Public-rule comparison: nukerat_recurrent_unsigned_process_egress

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_recurrent_unsigned_process_egress.yaral`
- Internal SHA-256: `dc0ced0fa9cd461f43778c64f07f513d14779bb3abefe7c4bad2bf216b2023cd`
- Internal SHA-256 before this comparison (v2, reviewed): `f9eb8bcac3c9d53003c1925b54ceef56586546ec874a32d2e9141f3ce5a09ef0`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/defense_evasion_unusual_process_network_connection.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/defense_evasion_unusual_process_network_connection.toml) (Elastic Unusual Process Network Connection (EQL; process start then network by one entity within the rule's default span)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `2cb8430f8241b8a99f3e937f8f828389e77067f3bce8639d71f51d95fd173d9f`
- Scope mapping rationale: Both detect process-attributed network activity from a process that has no business making it (T1071, T1218). The Elastic file in the snapshot matches an explicit list of developer-utility binaries; the closer behavior for NukeRat is the sibling rule `defense_evasion_unusual_network_connection_via_rundll32.toml` (argument-less `rundll32.exe` start, then an external connection within one minute), which is also compared here because the implant's default BOF spawn-to host is `rundll32.exe` (`reports/nukerat/source-analysis.md` NR-P10).
- Procedures: NR-P01,NR-P02

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Implant polls its listener on a delay and jitter loop (NR-P01, NR-P02) | covered (count and distinct minutes over 6h) | not covered | process-attributed recurrence - moderate: behavioral but profile-independent only in shape | none | ours_stronger | source `utils/network/http.nim` L84-200; public rule has no recurrence |
| Process start of an implant host with no arguments (default `rundll32.exe` spawn-to) | not covered (no launch event) | covered for `rundll32.exe` only (`args_count == 1`) | argument-less rundll32 start - weak: mutable default, benign control-panel and installer starts | Sysmon 8 rule `nukerat_network_process_remote_thread_injection` | public_stronger | `coffloader/lib/beacon.nim` default process name; public `...via_rundll32.toml` |
| First external connection shortly after launch | partial (needs 5 connections over 4 minutes) | covered (one external connection within 1 minute) | time-to-first-egress - moderate: low latency, low specificity | recurrence rule | public_stronger | public sequence maxspan 1m |
| Internal-only or relay C2 (SMB or TCP child implants) | covered if destination is internal and recurs | not covered (private ranges excluded) | internal destination recurrence - moderate | pipe and listener rules | ours_stronger | public `cidrmatch` exclusion list |
| Cleanup or follow-on behavior | not covered | not covered | none | child-process and injection rules | insufficient_evidence | no cleanup event in either rule |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Latency: an alert before five connections accumulate; the arg-less default-host start.
- Missing from public rule: a source-code basis for the arg-less rundll32 shape beyond the BOF default.
- Missing from both: implants that run inside signed hosts other than rundll32, regsvr32 and notepad.

## Detection edge cases and blind spots

- Argument count is a mutable shape: a build or BOF API can launch the spawn-to host with arguments.
- Legitimate arg-less `rundll32.exe` launches occur (shell extensions, control panel hosts), so a one-minute first-egress rule needs a prevalence baseline.
- Both rules depend on a stable process entity ID; bare PIDs break the join across reuse.
- Long delays defeat the one-minute rule and push the recurrence rule past its 6 hour window.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Recurring outbound connections from an unverified process | moderate | ours | profile-independent but shared by updaters | unsigned updaters and agents overlap |
| Arg-less rundll32 start then external connection in 1 minute | weak | public | mutable default; benign overlap unknown | shell and installer behavior; single event |
| Default sacrificial host making recurrent connections | strong | ours (alt predicate) | notepad and rundll32 do not normally beacon | depends on the default host name, which a build can change |

## Public-rule weaknesses

- Fires on one connection, so benign rundll32 activity with an external destination alerts; private destinations are excluded, so SMB or TCP relay children are invisible.
- Depends on the argument count, a mutable launch shape.

## Internal-rule weaknesses

- Needs five connections and four distinct minutes, so the first minutes of a session are unalerted.
- Does not see the launch event, so the arg-less shape is not used.

## Decision trail

- Candidate improvement: Low-latency first external egress of an argument-less default sacrificial host. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against `reports/nukerat/source-analysis.md` NR-P01, NR-P02 and NR-P10, `telemetry/nukerat.md` and `reviews/nukerat/detection-review.md` (NR-DR-03, NR-DR-04).
- Decision: `reject`.
- Reason:
  - The proposed first-egress sequence rests on a launch shape (no arguments) that the source shows only for a BOF-API default, not for the implant's own transports.
  - An alert on one external connection from `rundll32.exe` adds benign noise; the injection rule (Sysmon 8) already covers the effect that follows a spawn-to host, and the recurrence rule already treats the default hosts as unsigned.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: generic LOLBIN network use. Internal: SMB and TCP relay recurrence, Unix paths. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Low-latency first external egress of an argument-less default sacrificial host.
- Required telemetry: Process creation with command line (Sysmon Event ID 1 or Security 4688) and process-attributed NETWORK_CONNECTION with a stable process entity ID.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_default_host_first_external_egress {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $p.metadata.event_type = "PROCESS_LAUNCH"
    $p.principal.hostname = $host
    $p.target.process.product_specific_process_id = $pid
    re.regex($p.target.process.file.full_path, `(?i)\\(rundll32|regsvr32|notepad)\.exe$`)
    re.regex($p.target.process.command_line, `(?i)^"?[a-z]:\\windows\\(system32|syswow64)\\(rundll32|regsvr32|notepad)\.exe"?$`)

    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
    not net.ip_in_range_cidr($n.target.ip, "10.0.0.0/8")
    not net.ip_in_range_cidr($n.target.ip, "172.16.0.0/12")
    not net.ip_in_range_cidr($n.target.ip, "192.168.0.0/16")
    not net.ip_in_range_cidr($n.target.ip, "127.0.0.0/8")

    $n.metadata.event_timestamp.seconds >= $p.metadata.event_timestamp.seconds
  match:
    $host, $pid over 2m
  outcome:
    $destinations = array_distinct($n.target.ip)
  condition:
    $p and $n
}
```

It closes the latency branch and uses the launch event, at the cost of the benign overlap described above; it was rejected, so no artifact changes.
