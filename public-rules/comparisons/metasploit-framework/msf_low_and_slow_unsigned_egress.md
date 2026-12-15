# Public-rule comparison: msf_low_and_slow_unsigned_egress

## Identity and independence gate

- Internal tool: `metasploit-framework`
- Internal canonical rule: `detections/metasploit-framework/yaral/msf_low_and_slow_unsigned_egress.yaral`
- Internal SHA-256: `aa2dc9354b517f4fbf642ac43b0176745afcf1c49b8c5e0e33eebb215acdd7f0`
- Internal review completed before public comparison: `yes` (`reviews/metasploit-framework/detection-review.md`, MSF-DR-delta-2026-12-15)
- Public source/revision/path: `public-rules/snapshots/microsoft-sentinel/85acd79b4f3790a877de83db8ffde06e7452e981/Solutions/Network Session Essentials/Analytic Rules/PossibleBeaconingActivity.yaml`
- Public SHA-256: `79afcb5436bcdf401e654c7e867addf621cdd70a899a955e62f7deb891cd3484`
- Scope mapping rationale: mapped by procedure MSF-P15 (periodic C2 polling) and T1071/T1573, not by name; both detect recurrent outbound connections.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Short-interval polling (seconds to minutes) | not covered here (see `msf_recurrent_unsigned_egress`) | covered when more than 15 events per hour with 80 percent identical spacing | regular spacing: moderate | process attribution | public_stronger for high-frequency regular beacons across processes it cannot name | rule body |
| Long-interval windowed polling (async mode) | covered (6+ connections across 4+ hours per process and destination) | not covered (needs more than 15 events in an hour) | recurrence across hours: weak to moderate | unsigned process | ours_stronger | `packet.rb` async interval, jitter, work-window TLVs |
| Process attribution | covered (host, PID, destination) | not covered (source IP only) | process entity: strong for scoping | signer | ours_stronger | rule bodies |
| Jittered spacing | covered (no regularity requirement) | weakened (80 percent identical delta) | spacing regularity: weak under jitter | none | ours_stronger | `TLV_TYPE_ASYNC_POLL_JITTER` |
| Off-hours silence and work-day masks | partly (distinct hours counted) | not covered | gap pattern: weak | none | neither fully | `async_window.rb` |

## Missing detection branches

- Missing from ours: regular-spacing statistics and per-IP coverage when process telemetry is absent.
- Missing from public rule: process attribution and long-interval or jittered polling.
- Missing from both: polling slower than a few contacts per day and lease-based sessions that stay silent for days.

## Detection edge cases and blind spots

Work-hour windows and day masks create multi-day silence; PID changes on restart break the join; retention below 24 hours hides it; proxies make the destination a shared egress IP; legitimate sync clients share the shape; slow polling below four hours per day is outside the threshold.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Repeated connections across hours from one unsigned process | weak | ours | recurrence only, no content | updaters and agents overlap |
| Regular inter-connection delta above a count | moderate | public | spacing regularity | jitter defeats it |
| Process-attributed connection | moderate | ours | scopes recurrence to one entity | PID reuse |

## Public-rule weaknesses

Requires high event frequency and near-identical spacing, which jitter and long poll intervals defeat; IP-level only, so cannot separate processes behind one host or NAT; one-day lag by design.

## Internal-rule weaknesses

Weak signal with broad benign overlap (LOW severity); thresholds are environmental; no regularity analysis; PID churn on restart.

## Decision trail

- Candidate improvement: add a regularity statistic (share of identical inter-arrival deltas) to the long-window rule.
- Independent verification: async mode adds poll jitter and work-hour windows (`packet.rb`, `async_window.rb`), so regularity cannot be assumed; YARA-L 2.0 has no inter-arrival statistic over match windows without enrichment.
- Decision: `reject`
- Reason: a regularity requirement would reintroduce a false-negative path for jittered polling, and the statistic cannot be expressed safely here; our long-window recurrence rule is already the adopted response to the same gap. Canonical rule unchanged beyond its creation in this run.
- Required regeneration: none.

## Unmatched scope

The public rule covers any process-agnostic network session source, including appliance logs without process data.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: regularity-based beaconing when delta statistics are enriched upstream
- Required telemetry: pre-computed per-destination inter-arrival regularity (enrichment field) plus process-attributed connections
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_msf_regular_interval_unsigned_egress {
  meta:
    status = "experimental"
    validation_status = "unvalidated_proposal"
  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
    $e.network.direction = "OUTBOUND"
    $e.principal.hostname = $host
    $e.principal.process.product_specific_process_id = $pid
    $e.target.ip = $destination
    $e.additional.fields["interval_regularity_percent"].value.string_value = /^(8|9)[0-9]$|^100$/
    $e.principal.process.file.signature_info.verification_status != "VERIFIED"
  match:
    $host, $pid, $destination over 24h
  outcome:
    $connections = count($e.metadata.id)
  condition:
    $e and $connections >= 15
}
```

Rejected: depends on an enrichment field that no prerequisite guarantees and fails under jitter.
