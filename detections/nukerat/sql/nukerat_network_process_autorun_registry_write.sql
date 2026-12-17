-- source_yaral: detections/nukerat/yaral/nukerat_network_process_autorun_registry_write.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_network_process_autorun_registry_write
-- severity: medium
-- procedure_ids: NR-P19
-- description: Detects an unverified or default sacrificial-host process that made outbound connections within 30 minutes writing, creating or deleting a registry value under an autorun, service, logon-script or COM-hijack location, the effect of the NukeRat reg create, reg edit and reg delete commands used for persistence and cleanup.
-- log_source_prerequisites: Sysmon Event ID 12 and 13 (REGISTRY_CREATION, REGISTRY_MODIFICATION, REGISTRY_DELETION) with process image, key path, value name and details, plus process-attributed NETWORK_CONNECTION; Sysmon RegistryEvent rules must include the autorun key classes. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Unsigned installers, updaters and self-registering line-of-business software. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, registry_key); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 30 minutes (first event before second). Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, registry_key.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '60' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '60' MINUTE
    AND event_type IN ('REGISTRY_CREATION', 'REGISTRY_MODIFICATION', 'REGISTRY_DELETION')
    AND REGEXP_LIKE(registry_key, '\\(CurrentVersion\\(Run|RunOnce|RunOnceEx|RunServices|Policies\\Explorer\\Run)\\|Winlogon\\(Shell|Userinit|Notify)|Image File Execution Options\\[^\\]+\\|Services\\[^\\]+\\(ImagePath|ServiceDll)|Environment\\UserInitMprLogonScript|Windows\\AppInit_DLLs|Active Setup\\Installed Components|Classes\\[^\\]+\\shell\\open\\command|InprocServer32)', 'i')
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_network_process_autorun_registry_write' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '30' MINUTE
GROUP BY a.hostname, a.process_id;
