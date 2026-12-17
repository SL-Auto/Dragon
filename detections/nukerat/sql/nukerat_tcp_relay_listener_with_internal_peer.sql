-- source_yaral: detections/nukerat/yaral/nukerat_tcp_relay_listener_with_internal_peer.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_tcp_relay_listener_with_internal_peer
-- severity: medium
-- procedure_ids: NR-P04
-- description: Detects an unverified process that opens a TCP listener and then accepts inbound connections from internal peers, the effect of the NukeRat relay and port-forwarding listeners.
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction (OUTBOUND, INBOUND, LISTEN), destination IP and port, host and stable process ID, and process signature verification status. LISTEN (NETWORK_LISTEN) and INBOUND events must be logged. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Developer tools, peer-to-peer and collaboration software, and unsigned lab services. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, source_ip); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 30 minutes (first event before second). Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, source_ip.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '60' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'LISTEN'
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '60' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'INBOUND'
    AND REGEXP_LIKE(source_ip, '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)', 'i')
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_tcp_relay_listener_with_internal_peer' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '30' MINUTE
GROUP BY a.hostname, a.process_id;
