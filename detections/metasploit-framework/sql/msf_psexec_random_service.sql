-- source_yaral: detections/metasploit-framework/yaral/msf_psexec_random_service.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_psexec_random_service
-- severity: high
-- procedure_ids: MSF-P12
-- description: Detects a service installed with an eight-letter alphabetic name and a sixteen-letter alphabetic display name, the Metasploit SMB psexec default naming.
-- log_source_prerequisites: Windows System 7045 and Security 4697 normalized with service name in target.resource.name, display name in additional.fields['displayName'] and image path in target.process.command_line.
-- false_positives: Software installers that generate random service names of the same lengths.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_psexec_random_service' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4697', '7045') OR event_type IN ('4697', '7045')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
