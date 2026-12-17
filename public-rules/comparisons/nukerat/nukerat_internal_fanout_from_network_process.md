# Public-rule comparison: nukerat_internal_fanout_from_network_process

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_internal_fanout_from_network_process.yaral`
- Internal SHA-256: `8b317e7616e1d3fa3e682c6809092caee0273c3c06d2ad6fb7d4fe79383ffd52`
- Internal SHA-256 before this comparison (v2, reviewed): `e00fd1f22c97141ecb753134309eac8204d1714348d64d0f979be0d5dad638fd`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/splunk-security-content/723186a3467ae284b48c43a64b6526a994fd351b/detections/network/internal_horizontal_port_scan.yml`](../../../public-rules/snapshots/splunk-security-content/723186a3467ae284b48c43a64b6526a994fd351b/detections/network/internal_horizontal_port_scan.yml) (Splunk Internal Horizontal Port Scan (SPL; network-flow data, 250 or more destination IPs on one port per hour)); source `splunk-security-content`, commit `723186a3467ae284b48c43a64b6526a994fd351b`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `09e390e97ad1ae537ee72b15ca6b04072efd76d53732e23e00ab48e93d59c263`
- Scope mapping rationale: Both detect one internal source contacting many destinations (T1046, T1090). The Splunk analytic uses flow data without process attribution and a 250 destination, same-port, one-hour threshold; ours uses process-attributed endpoint connections and a 10 host or 10 port, 15 minute threshold.
- Procedures: NR-P05

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Port scan of many hosts (NR-P05) | covered (10 hosts) | covered (250 hosts, one port) | distinct destination count - moderate | other rule | complementary | `portscan/utils.nim` L168-216 |
| Port scan of many ports on one host | covered (10 ports) | not covered | distinct port count - moderate | none | ours_stronger | `portscan/core.nim` |
| SOCKS-style proxied connects | covered if above threshold | not covered (flow data without process) | process-attributed fan-out - moderate | none | ours_stronger | `capabilities/socks.nim` |
| Process attribution of the scanner | covered | not covered | process ID and image - strong | none | ours_stronger | public data model fields |
| Low-and-slow scan beyond the window | not covered (15m) | partial (1h bins) | none | public longer bin | public_stronger | public `span=1h` |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: hour-long low-rate scanning.
- Missing from public rule: process attribution when only flow logs exist.
- Missing from both: scans to 250 or more hosts within an hour on one port.

## Detection edge cases and blind spots

- Slow scanning (jittered delays) spreads connections beyond 15 minutes.
- Thresholds of 10 are low; scanners and management agents overlap.
- Flow logs without process identity cannot join to the implant.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Distinct internal destinations or ports per process in 15 minutes | moderate | ours | process attributed, threshold heuristic | management agents and scanners |
| 250 destinations on one port per hour | moderate | public | high threshold, low noise, no process | legitimate discovery services |

## Public-rule weaknesses

- No process attribution; a 250 destination threshold misses small-scope scans and proxy use.

## Internal-rule weaknesses

- Window of 15 minutes and a low threshold; no horizontal same-port specificity.

## Decision trail

- Candidate improvement: Same-port horizontal fan-out by one process over a longer window. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P05 and `telemetry/nukerat.md`; the public threshold is flow-data based and is not derived from the implant's behavior.
- Decision: `reject`.
- Reason:
  - The Splunk logic needs no-process flow data and a threshold chosen for network-wide scanning; adopting it would remove the process attribution that makes the canonical rule specific.
  - A same-port horizontal variant is a compensating signal, preserved below, not a correction of the canonical branch.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: network-wide scanning from flow logs. Internal: process-attributed proxy and scan fan-out. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Same-port horizontal fan-out by one process over a longer window.
- Required telemetry: Process-attributed outbound NETWORK_CONNECTION with destination IP and port and a stable process entity ID.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_same_port_horizontal_fanout {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $in.metadata.event_type = "NETWORK_CONNECTION"
    $in.network.direction = "OUTBOUND"
    $in.principal.hostname = $host
    $in.principal.process.product_specific_process_id = $pid
    $in.target.port = $port
    net.ip_in_range_cidr($in.target.ip, "10.0.0.0/8")
  match:
    $host, $pid, $port over 1h
  outcome:
    $hosts = count_distinct($in.target.ip)
  condition:
    $in and $hosts >= 25
}
```

It adds a longer same-port window but also unsigned-agnostic noise; rejected.
