-- source_yaral: detections/metasploit-framework/yaral/msf_event_log_clear_burst.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_event_log_clear_burst
-- severity: high
-- procedure_ids: MSF-P07
-- description: Detects two or more event-log clear events (Security 1102, System 104) on one host within 2 minutes, the Meterpreter clearev pattern that clears Application, System and Security logs together.
-- log_source_prerequisites: Windows Security 1102 and System 104 with host and subject.
-- false_positives: Scripted log maintenance during system rebuilds.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_event_log_clear_burst' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('104', '1102') OR event_type IN ('104', '1102')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
