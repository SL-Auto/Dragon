-- source_yaral: detections/metasploit-framework/yaral/msf_rdp_enable_and_account_add.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_rdp_enable_and_account_add
-- severity: high
-- procedure_ids: MSF-P10
-- description: Detects Remote Desktop being enabled (fDenyTSConnections set to 0) and a local account being created or added to a privileged group on the same host within 30 minutes, the post/windows/manage/enable_rdp pattern.
-- log_source_prerequisites: REGISTRY_MODIFICATION (Sysmon Event ID 13) with value name and data; Security 4720 and 4732 with host.
-- false_positives: Administrators enabling RDP during server setup.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_rdp_enable_and_account_add' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4720', '4732', 'REGISTRY_MODIFICATION') OR event_type IN ('4720', '4732', 'REGISTRY_MODIFICATION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
