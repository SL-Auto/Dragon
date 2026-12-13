-- source_yaral: detections/metasploit-framework/yaral/msf_auth_failure_fanout.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_auth_failure_fanout
-- severity: medium
-- procedure_ids: MSF-P13
-- description: Detects one source producing authentication failures for ten or more accounts, or against five or more hosts, within 10 minutes, the effect of auxiliary login scanners.
-- log_source_prerequisites: Windows Security 4625 and 4771, and normalized USER_LOGIN failures with source IP, account and target host.
-- false_positives: Misconfigured services and shared NAT sources.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_auth_failure_fanout' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4625', '4771', 'USER_LOGIN') OR event_type IN ('4625', '4771', 'USER_LOGIN')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
