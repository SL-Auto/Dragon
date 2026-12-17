-- source_yaral: detections/nukerat/yaral/nukerat_secondary_logon_token_child.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: high
-- rule_name: nukerat_secondary_logon_token_child
-- severity: medium
-- procedure_ids: NR-P08
-- description: Detects a process launched with the Secondary Logon service (svchost seclogon) as its creator, the effect of NukeRat runas and token commands that call CreateProcessWithTokenW or CreateProcessWithLogonW.
-- log_source_prerequisites: PROCESS_LAUNCH (Sysmon Event ID 1) with parent command line and image; Security 4688 with creator process where available.
-- false_positives: Administrators using runas or Run as different user; software installers elevating with alternate credentials.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, hostname, parent_command_line, process_path, command_line, user_id); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native filter, grouping by hostname and threshold. Hop window approximated by scheduling every 10 minutes over the trailing 30 minutes. Regex and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, hostname, parent_command_line, process_path, command_line, user_id.
SELECT hostname, COUNT(*) AS matched_count, 'nukerat_secondary_logon_token_child' AS canonical_rule
FROM normalized_events
WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
  AND event_type = 'PROCESS_LAUNCH'
  AND REGEXP_LIKE(parent_command_line, 'svchost\.exe.*seclogon', 'i')
  AND NOT REGEXP_LIKE(COALESCE(process_path, ''), '\\Windows\\(System32|SysWOW64)\\(conhost|WerFault)\.exe$', 'i')
GROUP BY hostname
HAVING COUNT(*) >= 1;
