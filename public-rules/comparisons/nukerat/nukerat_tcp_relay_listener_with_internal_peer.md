# Public-rule comparison: nukerat_tcp_relay_listener_with_internal_peer

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_tcp_relay_listener_with_internal_peer.yaral`
- Internal SHA-256: `bbd19b211a701fb6d59456878cbf12bc52edc5422dd7323da0d7532cfb973fdd`
- Internal SHA-256 before this comparison (v2, reviewed): `11fd1450e6b170729035a94650b020d9a9f6239f698a0d2ae18809020c183040`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/linux/execution_file_transfer_or_listener_established_via_netcat.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/linux/execution_file_transfer_or_listener_established_via_netcat.toml) (Elastic File Transfer or Listener Established via Netcat (EQL; nc process with listener arguments)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `0514a9e63d297ccea814a33a43f7b134bed174c6d3e82fce48cd5d22cc221a29`
- Scope mapping rationale: Both address a host process that listens and exchanges data with peers (T1095, T1090). The public rule keys on a named utility's arguments; NukeRat opens its own socket (`tcpListen`, `utils/network/tcp.nim` L189-221) so no utility or argument exists.
- Procedures: NR-P04

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Process binds a TCP listener (NR-P04) | covered (LISTEN event) | covered for `nc` arguments only | LISTEN by unverified process - moderate | none | ours_stronger | `tcp.nim` L189-221; public args `-l` |
| Internal peer connects | covered (INBOUND from RFC 1918) | not covered | inbound internal peer - moderate | none | ours_stronger | `relay/tcp.nim` |
| Utility argument shape | not covered (no utility) | covered | argument match - weak: mutable and binary-name dependent | none | different_scope | public query |
| Peer forwarding to a destination (relay) | not covered directly | not covered | outbound fan-out - moderate | fan-out rule | insufficient_evidence | `relay/core.nim` |
| Linux and macOS implant listener | covered by path predicate (v3) | covered if `nc` | Unix path + LISTEN - weak without peer | INBOUND peer | ours_stronger | `linux/stageless/capabilities/relay/tcp.nim` |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Utility-based listeners are not a NukeRat branch.
- Missing from public rule: none for NukeRat.
- Missing from both: relay forwarding hop.

## Detection edge cases and blind spots

- External peers are intentionally not matched (internet-facing listeners attract scans).
- LISTEN and INBOUND events are often not logged by Sysmon configurations.
- The HTTP and custom relay destinations (chat services) are visible only through egress.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| LISTEN then INBOUND internal peer by one process | moderate | ours | binds plus peer evidence | development servers |
| nc with listener arguments | weak | public | mutable binary and arguments | admin use of nc |

## Public-rule weaknesses

- Binary-name and argument dependent; absent for native sockets.

## Internal-rule weaknesses

- Needs LISTEN telemetry; ports are not constrained.

## Decision trail

- Candidate improvement: Listener by a Unix process from a temporary or user-writable path without requiring an internal peer. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P04 in `reports/nukerat/source-analysis.md`: NukeRat never launches `nc`.
- Decision: `reject`.
- Reason:
  - The proposal is a utility-argument branch with no counterpart in the pinned source.
  - The Unix path predicate (NR-DR-18) already extends the canonical listener rule to Linux and macOS processes.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: netcat. Internal: native relay and port-forward listeners. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Listener by a Unix process from a temporary or user-writable path without requiring an internal peer.
- Required telemetry: Process-attributed LISTEN events (EDR or eBPF) with executable path and stable process ID.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_unix_writable_path_listener {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $l.metadata.event_type = "NETWORK_CONNECTION"
    $l.network.direction = "LISTEN"
    $l.principal.hostname = $host
    $l.principal.process.product_specific_process_id = $pid
    re.regex($l.principal.process.file.full_path, `^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/`)
  match:
    $host, $pid over 30m
  outcome:
    $ports = array_distinct($l.principal.port)
    $process = array_distinct($l.principal.process.file.full_path)
  condition:
    $l
}
```

It trades the peer evidence for lower latency and more developer-tool noise.
