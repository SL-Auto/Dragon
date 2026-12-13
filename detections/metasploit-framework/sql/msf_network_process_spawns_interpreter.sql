-- source_yaral: detections/metasploit-framework/yaral/msf_network_process_spawns_interpreter.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_network_process_spawns_interpreter
-- severity: medium
-- procedure_ids: MSF-P03,MSF-P09
-- description: Detects an unverified process with outbound connections in the previous 15 minutes spawning a command interpreter, the Meterpreter shell and execute channel effect.
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status. PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line, auditd EXECVE or EDR) with parent and child image paths and command lines.
-- false_positives: Unsigned installers and developer tools.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_network_process_spawns_interpreter' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_CONNECTION', 'PROCESS_LAUNCH') OR event_type IN ('NETWORK_CONNECTION', 'PROCESS_LAUNCH')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
