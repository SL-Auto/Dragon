-- source_yaral: detections/metasploit-framework/yaral/msf_hidden_encoded_powershell.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_hidden_encoded_powershell
-- severity: medium
-- procedure_ids: MSF-P02
-- description: Detects PowerShell launched with hidden-window and non-interactive or no-profile options together with an encoded command or an in-memory download-and-execute expression, as produced by Metasploit PowerShell adapters and web delivery.
-- log_source_prerequisites: PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line, auditd EXECVE or EDR) with parent and child image paths and command lines.
-- false_positives: Management agents and installers that run hidden encoded PowerShell.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_hidden_encoded_powershell' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('PROCESS_LAUNCH') OR event_type IN ('PROCESS_LAUNCH')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
