-- source_yaral: detections/nukerat/yaral/nukerat_named_pipe_server_with_network_peer.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: high
-- rule_name: nukerat_named_pipe_server_with_network_peer
-- severity: high
-- procedure_ids: NR-P03
-- description: Detects a non-system process creating a named pipe that a remote host then opens over SMB, the parent-to-child relay link of the NukeRat SMB channel and SMB relay.
-- log_source_prerequisites: Sysmon Event ID 17 (pipe created, NAMED_PIPE_CREATION) and 18 (NAMED_PIPE_CONNECTION) with pipe name and image, and Windows Security 5145 (IPC$ named-pipe access) with relative target name and source address. Both pipe names must be normalized to the bare name in target.resource.name.
-- false_positives: Line-of-business services, security agents and management software exposing named pipes to remote peers.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (product_event_type, hostname, pipe_name, share_name, process_path, source_ip); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, pipe_name within 30 minutes (first event before second). Pipe names must be normalized to the bare name in both legs. Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, product_event_type, hostname, pipe_name, share_name, process_path, source_ip.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '60' MINUTE
    AND product_event_type = '17'
    AND NOT REGEXP_LIKE(COALESCE(pipe_name, ''), '^\\?(srvsvc|wkssvc|lsass|samr|netlogon|spoolss|svcctl|eventlog|atsvc|browser|ntsvcs|scerpc|epmapper|lsarpc|winreg|w32time|trkwks|initshutdown|plugplay|msagent_.*|mojo\..*|chrome\..*)$', 'i')
 ),
second_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '60' MINUTE
    AND product_event_type = '5145'
    AND REGEXP_LIKE(share_name, '^IPC\$$', 'i')
)
SELECT a.hostname, a.pipe_name, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_named_pipe_server_with_network_peer' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.pipe_name = b.pipe_name
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '30' MINUTE
GROUP BY a.hostname, a.pipe_name;
