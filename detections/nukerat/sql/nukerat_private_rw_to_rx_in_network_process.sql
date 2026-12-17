-- source_yaral: detections/nukerat/yaral/nukerat_private_rw_to_rx_in_network_process.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_private_rw_to_rx_in_network_process
-- severity: medium
-- procedure_ids: NR-P10,NR-P11,NR-P24
-- description: Detects an EDR-reported change of private (not image-backed) memory from read-write to executable in an unverified or default sacrificial-host process that made outbound connections within 10 minutes, the effect of NukeRat inline shellcode, .NET assembly, BOF and manual PE mapping.
-- log_source_prerequisites: EDR memory-protection telemetry normalized as product event type MEMORY_PROTECTION or MEMORY_PROTECTION_CHANGE with additional.fields['protection'] (new protection), ['old_protection'] and ['region_type'], plus process-attributed NETWORK_CONNECTION; vendor-specific. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: JIT-compiling runtimes (browsers, .NET, Java, JavaScript engines), packers and self-protecting software. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, protection, old_protection, region_type); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 10 minutes (first event before second). Requires old protection and region type from the EDR. Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, protection, old_protection, region_type.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '20' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '20' MINUTE
    AND product_event_type IN ('MEMORY_PROTECTION', 'MEMORY_PROTECTION_CHANGE')
    AND region_type = 'PRIVATE'
    AND REGEXP_LIKE(old_protection, '^PAGE_READWRITE$', 'i')
    AND REGEXP_LIKE(protection, '^PAGE_EXECUTE(_READ)?$', 'i')
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_private_rw_to_rx_in_network_process' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '10' MINUTE
GROUP BY a.hostname, a.process_id;
