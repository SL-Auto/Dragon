-- source_yaral: detections/metasploit-framework/yaral/msf_remote_thread_then_target_egress.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_remote_thread_then_target_egress
-- severity: high
-- procedure_ids: MSF-P03
-- description: Detects an unverified process creating a remote thread in another process, followed within 5 minutes by outbound connections from the target process, the Meterpreter migrate pattern where C2 continues from the injected process.
-- log_source_prerequisites: Sysmon Event ID 8 (CreateRemoteThread) with source and target process IDs, plus Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status.
-- false_positives: Debuggers, accessibility and security tools that inject into processes.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_remote_thread_then_target_egress' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('8', 'NETWORK_CONNECTION') OR event_type IN ('8', 'NETWORK_CONNECTION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
