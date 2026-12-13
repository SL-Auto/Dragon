-- source_yaral: detections/metasploit-framework/yaral/msf_uac_bypass_shell_open_command.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_uac_bypass_shell_open_command
-- severity: high
-- procedure_ids: MSF-P11
-- description: Detects writes to per-user class shell-open-command keys (HKCU Software Classes ms-settings, mscfile, exefile, Folder or Launcher.SystemSettings shell open command) used by UAC-bypass local exploits.
-- log_source_prerequisites: REGISTRY_MODIFICATION telemetry (Sysmon Event ID 12/13 or EDR) with key path, value and process.
-- false_positives: Software that registers per-user file associations under these classes (rare for ms-settings and mscfile).
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_uac_bypass_shell_open_command' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('REGISTRY_CREATION', 'REGISTRY_MODIFICATION') OR event_type IN ('REGISTRY_CREATION', 'REGISTRY_MODIFICATION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
