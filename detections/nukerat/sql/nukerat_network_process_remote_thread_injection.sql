-- source_yaral: detections/nukerat/yaral/nukerat_network_process_remote_thread_injection.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_network_process_remote_thread_injection
-- severity: high
-- procedure_ids: NR-P09,NR-P12,NR-P13
-- description: Detects an unverified or default sacrificial-host process that made outbound connections and then created a remote thread in a different process, the effect of NukeRat injection (vanilla, section and module-stomp allocation), spawn-and-inject and the getsystem inject and token methods.
-- log_source_prerequisites: Sysmon Event ID 8 (CreateRemoteThread) with source and target process IDs, images and start module, plus process-attributed NETWORK_CONNECTION (Sysmon Event ID 3 or EDR) with stable process ID and signature status. Optional enrichment: Sysmon Event ID 10 process-access records with granted access. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Debuggers, security and accessibility tools, anti-cheat, and legitimate software that injects helper threads. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, target_process_id, target_process_path); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 15 minutes (first event before second). The canonical source-differs-from-target predicate compares two fields and is not expressed; filter target_process_id != process_id downstream. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, target_process_id, target_process_path.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
    AND product_event_type = '8'
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_network_process_remote_thread_injection' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '15' MINUTE
GROUP BY a.hostname, a.process_id;
