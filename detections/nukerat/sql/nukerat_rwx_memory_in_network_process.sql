-- source_yaral: detections/nukerat/yaral/nukerat_rwx_memory_in_network_process.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_rwx_memory_in_network_process
-- severity: medium
-- procedure_ids: NR-P06,NR-P24
-- description: Detects an EDR-reported private read-write-execute memory allocation in an unverified process that made outbound connections within 10 minutes, the effect of the NukeRat loader copying a downloaded stage into RWX memory and of the Linux COFF loader trampoline.
-- log_source_prerequisites: EDR memory-protection telemetry normalized as product event type MEMORY_PROTECTION or VIRTUAL_ALLOC with protection in additional.fields['protection'], plus process-attributed NETWORK_CONNECTION; vendor-specific. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: JIT-compiling runtimes and packed legitimate software. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, protection); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 10 minutes (first event before second). Vendor EDR event and field names are assumptions. Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, protection.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '20' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '20' MINUTE
    AND product_event_type IN ('MEMORY_PROTECTION', 'VIRTUAL_ALLOC')
    AND REGEXP_LIKE(protection, '(PAGE_EXECUTE_READWRITE|RWX)', 'i')
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_rwx_memory_in_network_process' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '10' MINUTE
GROUP BY a.hostname, a.process_id;
