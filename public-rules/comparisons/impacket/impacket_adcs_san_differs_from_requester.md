# Public-rule comparison: impacket_adcs_san_differs_from_requester

## Identity and independence gate

- Internal tool: `impacket`
- Internal canonical rule: `detections/impacket/yaral/impacket_adcs_san_differs_from_requester.yaral`
- Internal SHA-256: `1ad23c6e1b56b8f30374ec40b1d41aea135c4655e519c6354bcca3ded8a2708b`
- Internal review completed before public comparison: `yes` (`reviews/impacket/detection-review.md`, REVIEW-016 to REVIEW-019)
- Public source/revision/path: `public-rules/snapshots/splunk-security-content/1072fd2adbe38e732ebe8d4d88e61f119685270f/detections/endpoint/windows_steal_authentication_certificates___esc1_authentication.yml`
- Public SHA-256: `5dcfef57fd74fff897c55fed76f797bc960a0e669d81ef19ce8213028dacff6c`
- Scope mapping rationale: mapped by procedure IMP-24 (ADCS relay with alternative name) and T1649, not by name.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| SAN UPN differs from requester | covered (UPN local-part compare) | covered (SAN UPN extraction) | 4887 attributes vs requester: moderate | template | equivalent | REVIEW-019 |
| SAN DNS name for machine identities | not covered | covered (dns= extraction) | attribute content: moderate | host baseline | public_stronger | Splunk search |
| Use of the certificate | not covered here (sequence rule) | covered (4768 join by user) | 4768 CertThumbprint: weak | serial join | complementary | `impacket_pkinit_after_certificate_issue` |
| Enrollment-agent exclusion | none | none | flags: n/a | n/a | neither | NDES overlap |

## Missing detection branches

- Missing from ours: DNS SAN comparison and SID-extension variant.
- Missing from public rule: ordering against the later authentication.
- Missing from both: enrollment-agent allowlist.

## Detection edge cases and blind spots

NDES, Intune and SCEP connectors; attribute string layout differs by parser; case and domain-suffix differences; CES relay does not support `--altname` at this revision so this rule applies to the ADCS web path.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| SAN UPN vs requester | moderate | both | identity claim in the issuance event | Connectors overlap |
| SAN DNS vs requester | moderate | public | covers machine identities | Name formats vary |

## Public-rule weaknesses

Joins to 4768 only by user and does not compare against the requester in the search shown.

## Internal-rule weaknesses

Only UPN SANs compared; regex assumes Attributes layout.

## Decision trail

- Candidate improvement: add the DNS SAN branch.
- Independent verification: DNS SAN extraction depends on the exact 4887 Attributes layout, which has not been tested against authorized telemetry and differs from the UPN form; no source evidence in the pinned Impacket revision shows machine-identity SAN use.
- Decision: `reject`
- Reason: evidence in hand is insufficient to accept; the gap is recorded as an `accepted_gap` in the review rather than deferred.
- Canonical change: none.
- Required regeneration: none.

## Unmatched scope

Public risk-scoring and drilldown.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: DNS SAN branch for machine identities
- Required telemetry: CA 4887 Attributes with DNS SAN
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_impacket_adcs_dns_san_differs_from_requester {
  meta:
    status = "experimental"
    validation_status = "unvalidated_proposal"
  events:
    $e.metadata.product_event_type = "4887"
    $dns = strings.to_lower(re.capture($e.additional.fields["Attributes"].value.string_value, `(?i)san:[^\n]*dns=([^.&\s]+)`))
    $req = strings.to_lower(re.capture($e.additional.fields["Requester"].value.string_value, `(?i)^(?:[^\\]*\\)?([^\\$]+)\$?$`))
    $dns != $req
  condition:
    $e
}
```

Rejected for insufficient evidence; proposal preserved.
