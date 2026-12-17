# Public-rule comparison: nukerat_private_rw_to_rx_in_network_process

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_private_rw_to_rx_in_network_process.yaral`
- Internal SHA-256: `8a8fc6e98a89eea60243977262bf3c23692e52f6f5cba22a82408796564b60f5`
- Internal SHA-256 before this comparison (v2, reviewed): `e2837ef2b937d894931e2aadd8e8be7a0d0ab592afea3cc515bf8bf4fe774e37`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/integrations/endpoint/defense_evasion_elastic_memory_threat_detected.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/integrations/endpoint/defense_evasion_elastic_memory_threat_detected.toml) (Elastic Memory Threat Detected (vendor alert on `memory_signature` or `shellcode_thread` events)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `9d6fb64c8c60577bd7413b4314b03dcde9918288eb0ba7699291f03394fea85b`
- Scope mapping rationale: Both address in-memory payload execution (T1620, T1055). The public rule consumes alerts from the vendor's memory scanner; ours consumes raw protection-change events and does not depend on a vendor signature engine.
- Procedures: NR-P10,NR-P11,NR-P24

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Inline shellcode RW to RX and thread start (NR-P10) | covered if EDR reports old protection and region type | covered if the vendor scanner flags it | private RW to RX transition - moderate | vendor alert | complementary | `execution/shellcode.nim` L11-38 |
| BOF and manual PE section protection (NR-P10, NR-P11) | covered per section transition | partial (signature-dependent) | same transition - moderate | none | complementary | `coffloader/lib/memory.nim` L76-95; `load_dll.nim` |
| Signature-based identification of known payload bytes | not covered | covered | vendor memory signature - strong where present | none | public_stronger | public query event codes |
| Network corroboration | covered (egress before) | not covered | network ordering - moderate | none | ours_stronger | rule events |
| Cleanup or sleep-masked image | not covered | partial (scanner timing) | none | recurrence | insufficient_evidence | `sleep/ekko.nim` |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Payload signature identification.
- Missing from public rule: none.
- Missing from both: sleep-masked images between scans.

## Detection edge cases and blind spots

- The vendor alert is an opaque detection output, not telemetry a tenant can re-map.
- Sleep masking flips protections periodically, which can add transitions and also hide the image from scans.
- JIT overlap bounds specificity.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Private RW to RX after egress | moderate | ours | effect-near, field dependency | JIT runtimes |
| Vendor memory-signature alert | strong | public | payload-specific, depends on signatures | none significant |

## Public-rule weaknesses

- Depends on one vendor's scanner and cannot be translated; no host behavior is recorded.

## Internal-rule weaknesses

- Requires old protection, new protection and region type; no payload identification.

## Decision trail

- Candidate improvement: Vendor memory-threat alert in a process that also made outbound connections. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P10, NR-P11 and `telemetry/nukerat.md` (NR-TEL-07).
- Decision: `reject`.
- Reason:
  - The public rule is an alert wrapper, not detection logic, so no predicate can be independently verified or adopted.
  - A vendor-alert branch would make the canonical rule product-specific without improving behavioral coverage.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: vendor-signature memory alerts. Internal: protection-transition behavior. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Vendor memory-threat alert in a process that also made outbound connections.
- Required telemetry: Vendor EDR alerts normalized as product event types `memory_signature` or `shellcode_thread`, plus process-attributed NETWORK_CONNECTION.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_vendor_memory_alert_with_egress {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $a.metadata.product_event_type = /^(memory_signature|shellcode_thread)$/
    $a.principal.hostname = $host
    $a.principal.process.product_specific_process_id = $pid

    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
  match:
    $host, $pid over 10m
  outcome:
    $alerts = count($a.metadata.id)
  condition:
    $a and $n
}
```

It only wraps a vendor verdict; rejected.
