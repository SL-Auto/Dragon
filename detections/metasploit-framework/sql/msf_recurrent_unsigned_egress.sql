-- source_yaral: detections/metasploit-framework/yaral/msf_recurrent_unsigned_egress.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_recurrent_unsigned_egress
-- severity: medium
-- procedure_ids: MSF-P01
-- description: Detects an unverified process making five or more outbound connections to one destination across four or more distinct minutes within 1 hour, the polling of reverse HTTP(S) and TCP transports.
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID; optional signature verification status.
-- false_positives: Unsigned updaters and telemetry agents.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_recurrent_unsigned_egress' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_CONNECTION') OR event_type IN ('NETWORK_CONNECTION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
