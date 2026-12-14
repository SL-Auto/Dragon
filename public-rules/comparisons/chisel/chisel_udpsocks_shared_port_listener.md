# Public-rule comparison: chisel_udpsocks_shared_port_listener

## Identity and independence gate

- Internal tool: `chisel`
- Internal canonical rule: `detections/chisel/yaral/chisel_udpsocks_shared_port_listener.yaral`
- Internal SHA-256: `8873559d7a63f9c9c5ee0bd308765c8522e281b97312cd119fbe65fe8d9a52e3`
- Internal review completed before public comparison: `yes` (`reviews/chisel/detection-review.md`, CH-DR-07)
- Public source/revision/path: `public-rules/snapshots/elastic-security/12d3035101cf1716ae900f196ccee4ac937b96c7/rules/linux/command_and_control_linux_tunneling_and_port_forwarding.toml`
- Public SHA-256: `afbd464dd6ddca435cac0ded5ff26ad2672511fe710e8bfa80bcc098721878e9`
- Scope mapping rationale: mapped by procedure CH-P11 observables (SOCKS UDP entry socket shape) and T1090/T1572, not by names; the public rule is a generic Linux tunneling/proxy command-line rule.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Entry process shares one local port across TCP listen and UDP bind | covered by same-port listen, UDP bind and egress join | not covered (command-line tokens only) | same-port socket ownership — moderate | tunnel egress recurrence | ours_stronger | `reports/chisel/source-analysis.md` CH-P11 |
| Exit process sends datagrams to many destinations | n/a | not covered | per-destination UDP fanout — moderate | NDR/firewall flows | n/a | CH-P11 source facts |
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

- Candidate improvement: Exclude system binary directories from the listener rule.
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
rule proposed_chisel_udpsocks_shared_port_listener {
  meta:
    status = "experimental"
    validation_status = "unvalidated_proposal"
  events:
    $l.metadata.product_event_type = "NETWORK_LISTEN"
    $l.principal.hostname = $host
    $l.principal.process.product_specific_process_id = $pid
    $l.principal.port = $port
    $u.metadata.product_event_type = "UDP_BIND"
    $u.principal.hostname = $host
    $u.principal.process.product_specific_process_id = $pid
    $u.principal.port = $port
    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
    not $l.principal.process.file.full_path = /\/(usr\/sbin|usr\/bin)\//
  match:
    $host, $pid over 15m
  condition:
    $l and $u and $n
}
```

Rejected: a path or prevalence exclusion creates a false-negative path for relays run from common locations and depends on enrichment not guaranteed by the prerequisites.
