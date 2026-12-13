-- source_yaral: detections/metasploit-framework/yaral/msf_scanner_flow_breadth.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_scanner_flow_breadth
-- severity: medium
-- procedure_ids: MSF-P12,MSF-P13
-- description: Detects one internal source probing one hundred or more distinct hosts or ports within 5 minutes in flow telemetry, the effect of auxiliary scanners and exploit sweeps.
-- log_source_prerequisites: NDR, firewall or flow telemetry (NETWORK_CONNECTION or NETWORK_FLOW) with source and destination IP and port.
-- false_positives: Approved vulnerability scanners and monitoring.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_scanner_flow_breadth' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_CONNECTION', 'NETWORK_FLOW') OR event_type IN ('NETWORK_CONNECTION', 'NETWORK_FLOW')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
