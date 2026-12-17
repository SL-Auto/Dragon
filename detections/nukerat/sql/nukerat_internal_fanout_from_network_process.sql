-- source_yaral: detections/nukerat/yaral/nukerat_internal_fanout_from_network_process.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_internal_fanout_from_network_process
-- severity: medium
-- procedure_ids: NR-P05
-- description: Detects an unverified or default sacrificial-host process connecting to ten or more internal hosts or ports within 15 minutes, the effect of the NukeRat SOCKS-style connect proxy, port forwarding and TCP/UDP port scanner.
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction (OUTBOUND, INBOUND, LISTEN), destination IP and port, host and stable process ID, and process signature verification status. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Unsigned management agents, vulnerability scanners and backup software with internet egress. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native filter, grouping by hostname, process_id and threshold. Hop window approximated by scheduling every 5 minutes over the trailing 15 minutes. Only the distinct internal host threshold (10) is expressed; the alternative threshold of 10 distinct internal ports must be added as a second query. Regex and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform.
SELECT hostname, process_id, COUNT(DISTINCT target_ip) AS matched_count, 'nukerat_internal_fanout_from_network_process' AS canonical_rule
FROM normalized_events
WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '15' MINUTE
  AND event_type = 'NETWORK_CONNECTION'
  AND direction = 'OUTBOUND'
  AND REGEXP_LIKE(target_ip, '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)', 'i')
  AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
GROUP BY hostname, process_id
HAVING COUNT(DISTINCT target_ip) >= 10;
