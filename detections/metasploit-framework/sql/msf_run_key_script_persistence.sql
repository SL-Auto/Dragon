-- source_yaral: detections/metasploit-framework/yaral/msf_run_key_script_persistence.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_run_key_script_persistence
-- severity: medium
-- procedure_ids: MSF-P10,MSF-P11
-- description: Detects a Run or RunOnce registry value whose data launches a script (.vbs, .js, .ps1, .bat) from a Temp or AppData path, the pattern of Metasploit persistence modules.
-- log_source_prerequisites: REGISTRY_MODIFICATION telemetry (Sysmon Event ID 13) with key, value data and process.
-- false_positives: Login scripts and helper scripts installed by software.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_run_key_script_persistence' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('REGISTRY_MODIFICATION') OR event_type IN ('REGISTRY_MODIFICATION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
