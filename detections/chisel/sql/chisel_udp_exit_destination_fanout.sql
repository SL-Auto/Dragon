-- source_yaral: detections/chisel/yaral/chisel_udp_exit_destination_fanout.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: chisel_udp_exit_destination_fanout
-- severity: medium
-- procedure_ids: CH-P11
-- description: Detects one process sending outbound UDP to many distinct destinations while also holding an established TCP peer connection, the exit-side effect of a tunneled SOCKS5 UDP ASSOCIATE relay; does not depend on a listener event inside the window
-- log_source_prerequisites: EDR outbound connection telemetry that records per-destination UDP flows with protocol and stable process entity
-- false_positives: DNS resolvers and forwarders, browsers and updaters using QUIC, peer-to-peer, game, VoIP and monitoring software
-- references: reports/chisel/source-analysis.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'chisel_udp_exit_destination_fanout' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_CONNECTION') OR event_type IN ('NETWORK_CONNECTION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
