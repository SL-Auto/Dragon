-- source_yaral: detections/nukerat/yaral/nukerat_screen_or_keyboard_capture_then_egress.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_screen_or_keyboard_capture_then_egress
-- severity: medium
-- procedure_ids: NR-P17,NR-P18
-- description: Detects an EDR-reported screen capture or keyboard hook in an unverified or default sacrificial-host process that made outbound connections within 10 minutes, the collection effect of NukeRat screenshot and keylogger commands.
-- log_source_prerequisites: EDR collection telemetry normalized as SCREEN_CAPTURE and SET_WINDOWS_HOOK (additional.fields['hook_type'] such as WH_KEYBOARD_LL) plus process-attributed NETWORK_CONNECTION; vendor-specific. Polling with GetAsyncKeyState and X11 XQueryKeymap or XGetImage have no standard event. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Screen-sharing, recording, remote-support, accessibility and hotkey utilities. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, hook_type); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 10 minutes (first event before second). Vendor EDR event names are assumptions. Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, product_event_type, hook_type.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '20' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '20' MINUTE
    AND ((product_event_type = 'SCREEN_CAPTURE') OR (product_event_type = 'SET_WINDOWS_HOOK' AND REGEXP_LIKE(hook_type, 'WH_KEYBOARD(_LL)?', 'i')))
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_screen_or_keyboard_capture_then_egress' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '10' MINUTE
GROUP BY a.hostname, a.process_id;
