-- source_yaral: detections/metasploit-framework/yaral/msf_name_resolution_poisoning.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_name_resolution_poisoning
-- severity: medium
-- procedure_ids: MSF-P14
-- description: Detects one internal host sending LLMNR (5355) or NBNS (137) responses for five or more distinct names to three or more hosts within 10 minutes, the effect of auxiliary spoof modules.
-- log_source_prerequisites: NDR or Zeek telemetry for LLMNR and NBNS responses normalized with responder in principal.ip, queried name in network.dns.questions.name and requester in target.ip.
-- false_positives: Legitimate NBNS servers and misconfigured name services.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_name_resolution_poisoning' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_DNS') OR event_type IN ('NETWORK_DNS')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
