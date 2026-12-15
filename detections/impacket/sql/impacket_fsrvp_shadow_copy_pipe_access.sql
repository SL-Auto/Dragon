-- source_yaral: detections/impacket/yaral/impacket_fsrvp_shadow_copy_pipe_access.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: impacket_fsrvp_shadow_copy_pipe_access
-- severity: medium
-- procedure_ids: IMP-13, IMP-25
-- description: Detects remote access to the FssagentRpc named pipe over IPC$ followed by creation of a volume shadow copy on the same host, the target-side shape of an MS-FSRVP remote shadow-copy request
-- log_source_prerequisites: Windows Security 5145 detailed file share auditing including IPC$ relative target names; VSS/System shadow-copy creation event (VSS Application 8222) from the same host
-- false_positives: Backup and snapshot orchestration, Hyper-V and SQL VSS requestors, and storage management consoles using the File Server VSS Agent
-- references: reports/impacket/source-analysis.md, reviews/impacket/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'impacket_fsrvp_shadow_copy_pipe_access' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('5145', '8222') OR event_type IN ('5145', '8222')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
