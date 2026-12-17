-- source_yaral: detections/nukerat/yaral/nukerat_recurrent_unsigned_process_egress.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_recurrent_unsigned_process_egress
-- severity: medium
-- procedure_ids: NR-P01,NR-P02
-- description: Detects an unverified process making recurring outbound connections to one destination, the check-in loop of the NukeRat implant over WinHTTP (HTTP or HTTPS channel) or raw TCP framing.
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction (OUTBOUND, INBOUND, LISTEN), destination IP and port, host and stable process ID, and process signature verification status. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Unsigned updaters, telemetry agents, custom line-of-business software and developer tooling. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native filter, grouping by hostname, process_id, target_ip and threshold. Hop window approximated by scheduling every 120 minutes over the trailing 360 minutes. The distinct active-minute condition (4 or more) is not expressed; only the event count threshold is. Regex and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform.
SELECT hostname, process_id, target_ip, COUNT(*) AS matched_count, 'nukerat_recurrent_unsigned_process_egress' AS canonical_rule
FROM normalized_events
WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '360' MINUTE
  AND event_type = 'NETWORK_CONNECTION'
  AND direction = 'OUTBOUND'
  AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
GROUP BY hostname, process_id, target_ip
HAVING COUNT(*) >= 5;
