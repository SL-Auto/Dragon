-- source_yaral: detections/bloodhound/yaral/bloodhound_remote_azure_vm_identity_registry_read.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: bloodhound_remote_azure_vm_identity_registry_read
-- severity: medium
-- procedure_ids: BH-021
-- description: Detects one source reading the Windows Azure guest-agent registry key on several remote hosts in a short period, the host-visible effect of the collector's Azure registry collection that retrieves each machine's Azure VM identifier
-- log_source_prerequisites: EDR REGISTRY_READ or scoped 4656/4663 with full key path, source identity and target host; remote registry service access on targets
-- false_positives: Cloud inventory, CMDB and configuration-management agents, and Azure Arc or Defender discovery tooling
-- references: reports/bloodhound/source-analysis.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'bloodhound_remote_azure_vm_identity_registry_read' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4656', '4663', 'REGISTRY_READ') OR event_type IN ('4656', '4663', 'REGISTRY_READ')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
