-- source_yaral: detections/impacket/yaral/impacket_adcs_san_differs_from_requester.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: impacket_adcs_san_differs_from_requester
-- severity: high
-- procedure_ids: IMP-21, IMP-24
-- description: Detects an enterprise CA issuing a certificate whose requested subject alternative name UPN local part differs from the requesting account, the issuance-side effect of relaying to the CA with a chosen alternative name
-- log_source_prerequisites: CA Security 4887 with Requester and request Attributes including the SAN extension; Audit Certification Services success enabled
-- false_positives: NDES, Intune and SCEP connectors and enrollment agents requesting on behalf of users, and PKI administrators issuing certificates for others
-- references: reports/impacket/source-analysis.md, reviews/impacket/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; map canonical UDM fields to the target schema and verify every predicate before enabling.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'impacket_adcs_san_differs_from_requester' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4887') OR event_type IN ('4887')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
