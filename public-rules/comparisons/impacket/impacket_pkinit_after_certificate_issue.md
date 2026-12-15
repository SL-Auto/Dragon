# Public-rule comparison: impacket_pkinit_after_certificate_issue

## Identity and independence gate

- Internal tool: `impacket`
- Internal canonical rule: `detections/impacket/yaral/impacket_pkinit_after_certificate_issue.yaral`
- Internal SHA-256: `48f2e7bb549582e74d471951ed0a65ded78b980e68cb2b539242ea83c4780f7d`
- Internal review completed before public comparison: `yes` (`reviews/impacket/detection-review.md`, REVIEW-016 to REVIEW-019)
- Public source/revision/path: `public-rules/snapshots/splunk-security-content/1072fd2adbe38e732ebe8d4d88e61f119685270f/detections/endpoint/windows_steal_authentication_certificates___esc1_authentication.yml`
- Public SHA-256: `5dcfef57fd74fff897c55fed76f797bc960a0e669d81ef19ce8213028dacff6c`
- Scope mapping rationale: mapped by procedures IMP-23/IMP-24 (certificate issuance then Kerberos use) and T1649, not by name.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Certificate issuance observable | covered (4887, serial) | covered (4887 with SAN UPN attributes) | 4887: strong for issuance | requester identity | equivalent | REVIEW-017 |
| Identity mismatch between SAN and requester | not covered by this rule | covered (SAN UPN in attributes) | attribute content: moderate | requester comparison | public_stronger | Splunk search |
| Use of the certificate for Kerberos | covered (4768 PreAuthType 16 with serial) | covered (4768 with CertThumbprint, join by user) | 4768 PKINIT: moderate | DC-side serial | ours_stronger for join key (serial vs user) | REVIEW-017 |
| Timing / ordering | 10 minute ordered window | no ordering stated in search | window: moderate | none | ours_stronger | rule bodies |
| Relay-source linkage | not covered | not covered | relay rules | NTLM relay rules | neither | existing relay rules |

## Missing detection branches

- Missing from ours: the SAN versus requester mismatch branch.
- Missing from public rule: serial-bound join and issuance-before-use ordering.
- Missing from both: relay origin of the enrollment request.

## Detection edge cases and blind spots

Auto-enrolled smart-card and Windows Hello certificates share the sequence; NDES/Intune connectors request on behalf of users; serial formatting differs across parsers; low-and-slow use after the window is missed; join by user (public) can match a different certificate for the same user.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| 4887 serial joined to 4768 serial within 10 minutes | moderate | ours | tight, certificate-specific | Scripted enrollment overlaps |
| SAN UPN in attributes | moderate | public | issuance-time identity claim | Enrollment agents |
| 4768 CertThumbprint without serial | weak | public | user-level join only | Broad |

## Public-rule weaknesses

Joining only by user can pair unrelated certificates; the SAN branch needs the requester comparison to be useful.

## Internal-rule weaknesses

Does not see the identity mismatch; window excludes low-and-slow use.

## Decision trail

- Candidate improvement: add the SAN versus requester mismatch branch.
- Independent verification: `--altname` exists for ADCS relay in `examples/ntlmrelayx.py` at the pinned revision; the join in our rule cannot express it without a different event shape.
- Decision: `modify`
- Reason: a separate compensating rule was added because merging it would conflate issuance-time identity mismatch with use-time sequence; the join-by-user change was rejected.
- Canonical change: new `impacket_adcs_san_differs_from_requester`; translations, telemetry, review (REVIEW-019) regenerated.
- Required regeneration: done.

## Unmatched scope

Splunk's drilldown and risk scoring are outside the rule logic.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: SAN versus requester mismatch at issuance
- Required telemetry: CA 4887 with Requester and Attributes
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_impacket_adcs_san_differs_from_requester {
 meta:
  author = "Detection Research Agent"
  description = "Detects an enterprise CA issuing a certificate whose requested subject alternative name UPN local part differs from the requesting account, the issuance-side effect of relaying to the CA with a chosen alternative name"
  date = "2026-12-15"
  status = "experimental"
  severity = "HIGH"
  severity_rationale = "A certificate that names a different principal than its requester can be used to authenticate as that principal; the identity mismatch is the security effect."
  procedure_ids = "IMP-21, IMP-24"
  log_source_prerequisites = "CA Security 4887 with Requester and request Attributes including the SAN extension; Audit Certification Services success enabled"
  false_positives = "NDES, Intune and SCEP connectors and enrollment agents requesting on behalf of users, and PKI administrators issuing certificates for others"
  references = "reports/impacket/source-analysis.md, reviews/impacket/detection-review.md"
  validation_status = "needs_validation"
  review_status = "reviewed_with_gaps"
  review_reference = "reviews/impacket/detection-review.md"
 events:
  $e.metadata.product_event_type = "4887"
  $san = strings.to_lower(re.capture($e.additional.fields["Attributes"].value.string_value, `(?i)san:[^\n]*upn=([^@&\s]+)@`))
  $req = strings.to_lower(re.capture($e.additional.fields["Requester"].value.string_value, `(?i)^(?:[^\\]*\\)?([^\\]+)$`))
  $san != $req
 condition: $e
}
```

Adopted as the canonical compensating rule `impacket_adcs_san_differs_from_requester`.
