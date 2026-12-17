-- source_yaral: detections/nukerat/yaral/nukerat_unix_transient_library_load.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: high
-- rule_name: nukerat_unix_transient_library_load
-- severity: high
-- procedure_ids: NR-P23
-- description: Detects a process loading a shared library from an anonymous memfd or /proc file descriptor on Linux, or a randomly named ld-<digits>.dylib from a temporary directory on macOS, the effect of the NukeRat load-so and load-dylib commands.
-- log_source_prerequisites: EDR, eBPF or macOS Endpoint Security-derived PROCESS_MODULE_LOAD (memory-mapped library) events with the mapped file path (for example /memfd:name (deleted), or a temporary ld-<digits>.dylib path) and process; Linux EDR or eBPF sensor and macOS Endpoint Security NOTIFY_MMAP mapping.
-- false_positives: Container runtimes, JIT and sandboxing software, and some security agents that use memfd-backed libraries; macOS installers that stage libraries in temporary folders.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, hostname, process_id, process_path, target_path); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native filter, grouping by hostname, process_id and threshold. Hop window approximated by scheduling every 5 minutes over the trailing 15 minutes. Regex and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, hostname, process_id, process_path, target_path.
SELECT hostname, process_id, COUNT(*) AS matched_count, 'nukerat_unix_transient_library_load' AS canonical_rule
FROM normalized_events
WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '15' MINUTE
  AND event_type = 'PROCESS_MODULE_LOAD'
  AND ((REGEXP_LIKE(target_path, '(^/memfd:|^/proc/(self|[0-9]+)/fd/[0-9]+$)', 'i')) OR (REGEXP_LIKE(target_path, '(/(private/)?(tmp|var/folders/.+/T)/ld-[0-9]+\.dylib$)', 'i')))
GROUP BY hostname, process_id
HAVING COUNT(*) >= 1;
