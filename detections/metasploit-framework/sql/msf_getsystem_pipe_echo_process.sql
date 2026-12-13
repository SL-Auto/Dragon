-- source_yaral: detections/metasploit-framework/yaral/msf_getsystem_pipe_echo_process.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_getsystem_pipe_echo_process
-- severity: high
-- procedure_ids: MSF-P04
-- description: Detects cmd or PowerShell launched with an echo whose output is redirected into a local named pipe, the process the getsystem service runs; it catches the technique when service-installation logging is missing.
-- log_source_prerequisites: PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line) with image and command line.
-- false_positives: None expected.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; public-rules/comparisons/metasploit-framework/msf_getsystem_named_pipe_service.md; reviews/metasploit-framework/detection-review.md#msf-dr-08
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_getsystem_pipe_echo_process' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('PROCESS_LAUNCH') OR event_type IN ('PROCESS_LAUNCH')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
