-- source_yaral: detections/nukerat/yaral/nukerat_network_process_writes_executable_content.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_network_process_writes_executable_content
-- severity: medium
-- procedure_ids: NR-P20
-- description: Detects an unverified or default sacrificial-host process that made outbound connections within 15 minutes creating or moving an executable or script file into a user-writable location, or any file into a Startup folder, the effect of the NukeRat upload, copy, move and echo file commands that stage tools on the host.
-- log_source_prerequisites: FILE_CREATION (Sysmon Event ID 11 or EDR; FILE_MOVE where the EDR reports renames) with path and creating process, plus process-attributed NETWORK_CONNECTION (Sysmon Event ID 3 or EDR) with stable process ID and signature status. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Unsigned installers, updaters, package managers and developer build tools. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, target_path); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 15 minutes (first event before second). Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, target_path.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
    AND event_type IN ('FILE_CREATION', 'FILE_MOVE')
    AND ((REGEXP_LIKE(target_path, '\.(exe|dll|sys|scr|ps1|bat|cmd|vbs|js|hta|lnk|so|dylib|sh)$', 'i') AND REGEXP_LIKE(target_path, '(\\Users\\|\\ProgramData\\|\\Windows\\Temp\\|^/tmp/|^/var/tmp/|^/dev/shm/|^/Users/|^/home/)', 'i')) OR (REGEXP_LIKE(target_path, '\\Start Menu\\Programs\\Startup\\[^\\]+$', 'i')))
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_network_process_writes_executable_content' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '15' MINUTE
GROUP BY a.hostname, a.process_id;
