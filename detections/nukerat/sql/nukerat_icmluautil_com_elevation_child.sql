-- source_yaral: detections/nukerat/yaral/nukerat_icmluautil_com_elevation_child.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: high
-- rule_name: nukerat_icmluautil_com_elevation_child
-- severity: high
-- procedure_ids: NR-P09
-- description: Detects a process launched by a dllhost.exe COM surrogate hosting the CMSTPLUA elevated COM class {3E5FC7F9-9A51-4367-9063-A120244FBEC7}, the effect of the NukeRat getsystem com method that elevates through the ICMLuaUtil ShellExec interface.
-- log_source_prerequisites: PROCESS_LAUNCH (Sysmon Event ID 1 or Security 4688 with command-line auditing) with the parent process command line and image of the new process.
-- false_positives: Rare legitimate use of the CMSTPLUA auto-elevation class by installers and the Connection Manager Profile Installer.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, hostname, parent_process_path, parent_command_line, process_path, command_line, user_id); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native filter, grouping by hostname and threshold. Hop window approximated by scheduling every 5 minutes over the trailing 15 minutes. Regex and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, hostname, parent_process_path, parent_command_line, process_path, command_line, user_id.
SELECT hostname, COUNT(*) AS matched_count, 'nukerat_icmluautil_com_elevation_child' AS canonical_rule
FROM normalized_events
WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '15' MINUTE
  AND event_type = 'PROCESS_LAUNCH'
  AND REGEXP_LIKE(parent_process_path, '\\dllhost\.exe$', 'i')
  AND REGEXP_LIKE(parent_command_line, '/Processid:\{3E5FC7F9-9A51-4367-9063-A120244FBEC7\}', 'i')
  AND NOT REGEXP_LIKE(COALESCE(process_path, ''), '\\Windows\\(System32|SysWOW64)\\(conhost|WerFault)\.exe$', 'i')
GROUP BY hostname
HAVING COUNT(*) >= 1;
