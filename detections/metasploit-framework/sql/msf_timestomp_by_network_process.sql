-- source_yaral: detections/metasploit-framework/yaral/msf_timestomp_by_network_process.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_timestomp_by_network_process
-- severity: medium
-- procedure_ids: MSF-P07
-- description: Detects a file creation-time change (Sysmon Event ID 2) made by an unverified process that has made outbound connections within 15 minutes, the timestomp effect from an implant.
-- log_source_prerequisites: Sysmon Event ID 2 (FILE_CREATION_TIME / FILE_MODIFICATION) with process ID, plus Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status.
-- false_positives: Installers, archive extractors and file-sync tools.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_timestomp_by_network_process' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('2', 'NETWORK_CONNECTION') OR event_type IN ('2', 'NETWORK_CONNECTION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
