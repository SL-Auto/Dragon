-- source_yaral: detections/impacket/yaral/impacket_fsrvp_pipe_access_by_unexpected_source.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: impacket_fsrvp_pipe_access_by_unexpected_source
-- severity: low
-- procedure_ids: IMP-25
-- description: Detects remote access to the FssagentRpc named pipe over IPC$ without requiring a shadow copy to be created, covering MS-FSRVP calls such as path-support probes that cause the target to authenticate outward or enumerate shadow-copy state
-- log_source_prerequisites: Windows Security 5145 detailed file share auditing including IPC$ relative target names
-- false_positives: Backup and snapshot orchestration, storage management consoles, and vulnerability scanners that probe RPC pipes
-- references: reports/impacket/source-analysis.md, reviews/impacket/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'impacket_fsrvp_pipe_access_by_unexpected_source' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('5145') OR event_type IN ('5145')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
