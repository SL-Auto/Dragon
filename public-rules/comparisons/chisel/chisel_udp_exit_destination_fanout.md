# Public-rule comparison: chisel_udp_exit_destination_fanout

## Identity and independence gate

- Internal tool: `chisel`
- Internal canonical rule: `detections/chisel/yaral/chisel_udp_exit_destination_fanout.yaral`
- Internal SHA-256: `09c032c62ae0374e6ffa6c50a45a7a9ee360dd7e4c55b67c61e0159e1b6d58c6`
- Internal review completed before public comparison: `yes` (`reviews/chisel/detection-review.md`, CH-DR-07)
- Public source/revision/path: `public-rules/snapshots/elastic-security/12d3035101cf1716ae900f196ccee4ac937b96c7/rules/_deprecated/command_and_control_proxy_port_activity_to_the_internet.toml`
- Public SHA-256: `375db773db4160bdcfa8d776c4c2b2453669916757f60438a7c6f61bb4373756`
- Scope mapping rationale: mapped by procedure CH-P11 observables (SOCKS UDP exit fanout) and T1090/T1572, not by names; the public rule is a generic Linux tunneling/proxy command-line rule.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Entry process shares one local port across TCP listen and UDP bind | n/a | not covered (command-line tokens only) | same-port socket ownership — moderate | tunnel egress recurrence | n/a | `reports/chisel/source-analysis.md` CH-P11 |
| Exit process sends datagrams to many destinations | covered by UDP destination fanout with TCP peer | not covered | per-destination UDP fanout — moderate | NDR/firewall flows | ours_stronger | CH-P11 source facts |
| Tool launch / command-line tokens | not covered (behavior-first) | covered for known tool names and arguments | process arguments — weak (mutable, wrapper-dependent) | process lineage | public_stronger for launch-time naming only | public rule text |
| Cleanup / idle expiry | not covered | not covered | none | none | different_scope | CH-P11 |

## Missing detection branches

- Missing from ours: launch-time attribution; cross-host entry-to-exit linkage.
- Missing from public rule: all socket-level and fanout branches of CH-P11.
- Missing from both: cross-host session linkage; unconnected UDP on connect()-only sensors.

## Detection edge cases and blind spots

DNS resolvers and forwarders share same-port TCP and UDP ownership and fan out; QUIC clients fan out over UDP; low-and-slow relays fall below thresholds; bind events occur once so long windows or reference state are needed; PID reuse; distributed reverse mode places entry and exit on different hosts.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Same-port TCP+UDP socket ownership with egress | moderate | ours | close to the SOCKS UDP relay shape, independent of names | DNS servers overlap |
| Per-destination UDP fanout with TCP peer | moderate | ours | exit-side effect | resolvers, QUIC overlap |
| Command-line tokens | weak | public | mutable | renamed or wrapped binaries |

## Public-rule weaknesses

Depends on arguments and process names; does not model socket ownership or fanout; none of CH-P11 is observable through it.

## Internal-rule weaknesses

Thresholds are environmental, provider mapping of ports and UDP events is unvalidated, and benign DNS and QUIC overlap is not excluded because exclusions would introduce new false-negative paths.

## Decision trail

- Candidate improvement: Exclude system binary directories from the fanout rule.
- Independent verification: pinned Chisel source facts (socks_udp.go, remote.go), telemetry requirements in `telemetry/chisel.md`, and review CH-DR-07.
- Decision: `reject`
- Reason: the public rule is argument-based and offers no branch our canonical rule lacks; its only distinct signal (launch-time tokens) is weak and mutable. The proposal below only restates the already-canonical logic and is therefore not adopted; canonical YARA-L unchanged.
- Required regeneration: none.

## Unmatched scope

The public candidate covers one Linux command-line slice; our rule covers socket-level behavior across platforms where telemetry exists.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: add an uncommon-process-path guard to reduce resolver and QUIC overlap.
- Required telemetry: process image path and prevalence enrichment in addition to rule prerequisites.
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_chisel_udp_exit_destination_fanout {
  meta:
    status = "experimental"
    validation_status = "unvalidated_proposal"
  events:
    $u.metadata.event_type = "NETWORK_CONNECTION"
    $u.network.direction = "OUTBOUND"
    $u.network.ip_protocol = "UDP"
    $u.principal.hostname = $host
    $u.principal.process.product_specific_process_id = $pid
    $u.target.ip = $destination
    $t.metadata.event_type = "NETWORK_CONNECTION"
    $t.network.ip_protocol = "TCP"
    $t.principal.hostname = $host
    $t.principal.process.product_specific_process_id = $pid
    not $u.principal.process.file.full_path = /\/(usr\/sbin|usr\/bin)\//
  match:
    $host, $pid over 10m
  condition:
    $t and #u >= 8 and count_distinct($destination) >= 6
}
```

Rejected: a path or prevalence exclusion creates a false-negative path for relays run from common locations and depends on enrichment not guaranteed by the prerequisites.
