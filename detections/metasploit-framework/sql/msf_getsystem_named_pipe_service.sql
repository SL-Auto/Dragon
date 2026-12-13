-- source_yaral: detections/metasploit-framework/yaral/msf_getsystem_named_pipe_service.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_getsystem_named_pipe_service
-- severity: high
-- procedure_ids: MSF-P04
-- description: Detects a service whose image path echoes data into a local named pipe (cmd /c echo with output redirected to a pipe), the Meterpreter getsystem named-pipe impersonation technique; the module names these services with random six-letter lowercase strings, reported for triage but not required.
-- log_source_prerequisites: Windows System 7045 and Security 4697 normalized with service name in target.resource.name, display name in additional.fields['displayName'] and image path in target.process.command_line.
-- false_positives: None expected.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_getsystem_named_pipe_service' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4697', '7045') OR event_type IN ('4697', '7045')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
