-- source_yaral: detections/metasploit-framework/yaral/msf_lsass_memory_access.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_lsass_memory_access
-- severity: high
-- procedure_ids: MSF-P04,MSF-P05,MSF-P09
-- description: Detects a non-system, unverified process opening LSASS with memory-read access (GrantedAccess 0x1010, 0x1410, 0x1438 or 0x1fffff), the effect of hashdump, kiwi and credential post modules.
-- log_source_prerequisites: Sysmon Event ID 10 (PROCESS_OPEN) with target image, granted access and source image.
-- false_positives: EDR, antivirus and backup agents; approve by signer.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_lsass_memory_access' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('PROCESS_ACCESS', 'PROCESS_OPEN') OR event_type IN ('PROCESS_ACCESS', 'PROCESS_OPEN')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
