-- source_yaral: detections/impacket/yaral/impacket_pkinit_after_certificate_issue.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: impacket_pkinit_after_certificate_issue
-- severity: medium
-- procedure_ids: IMP-21, IMP-23, IMP-24
-- description: Detects a certificate issued by an enterprise CA and then used for a successful PKINIT ticket request with the same certificate serial within ten minutes, the observable sequence of enrolling (including by relay to the CA web or CES endpoints) and immediately authenticating with the certificate
-- log_source_prerequisites: CA Security 4887 with certificate serial and requester; domain controller Security 4768 with PreAuthType, CertSerialNumber, status and client address
-- false_positives: Scripted or provisioning-time enrollment followed by smart-card or Windows Hello for Business logon, certificate-based service accounts, and lab or PKI test activity
-- references: reports/impacket/source-analysis.md, reviews/impacket/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'impacket_pkinit_after_certificate_issue' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4768', '4887') OR event_type IN ('4768', '4887')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
