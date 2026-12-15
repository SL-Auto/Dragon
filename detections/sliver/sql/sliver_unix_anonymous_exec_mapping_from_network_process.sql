-- source_yaral: detections/sliver/yaral/sliver_unix_anonymous_exec_mapping_from_network_process.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: sliver_unix_anonymous_exec_mapping_from_network_process
-- severity: medium
-- procedure_ids: PROC-027
-- description: Detects a Linux or macOS process that changes an anonymous private memory mapping to executable and has outbound network connections, the host-visible shape of in-memory native extension, ELF, Mach-O or BOF loading by an implant that maps an image read-write and then flips it to read-execute
-- log_source_prerequisites: EDR or eBPF memory-protection-change events that include the new protection and whether the mapping is anonymous or file-backed, plus process-attributed outbound network telemetry with a stable process entity
-- false_positives: JIT runtimes (browsers, Java, .NET, Node.js, Python with JIT), language plugin hosts, and security or APM agents that generate code in memory
-- references: reports/sliver/source-analysis.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'sliver_unix_anonymous_exec_mapping_from_network_process' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('MEMORY_PROTECTION_CHANGE', 'NETWORK_CONNECTION') OR event_type IN ('MEMORY_PROTECTION_CHANGE', 'NETWORK_CONNECTION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
