-- source_yaral: detections/chisel/yaral/chisel_udpsocks_shared_port_listener.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: chisel_udpsocks_shared_port_listener
-- severity: medium
-- procedure_ids: CH-P11
-- description: Detects one process owning a TCP listener and a UDP socket on the same local port together with outbound tunnel-like connectivity, the listener-side shape of a SOCKS5 UDP ASSOCIATE relay carried over an encrypted tunnel
-- log_source_prerequisites: EDR TCP listen, UDP bind and outbound connection telemetry with stable process entity and local port
-- false_positives: DNS resolvers and forwarders, mDNS or media services, VPN and approved SOCKS or UDP proxy software
-- references: reports/chisel/source-analysis.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'chisel_udpsocks_shared_port_listener' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_CONNECTION', 'NETWORK_LISTEN', 'UDP_BIND') OR event_type IN ('NETWORK_CONNECTION', 'NETWORK_LISTEN', 'UDP_BIND')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
