-- source_yaral: detections/metasploit-framework/yaral/msf_low_and_slow_unsigned_egress.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_low_and_slow_unsigned_egress
-- severity: low
-- procedure_ids: MSF-P15
-- description: Detects an unverified process connecting to one destination at least six times across four or more distinct hours within 24 hours, covering long-interval polling such as an async session configured with a long poll interval, jitter and a work-hour window
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination IP and port, host and stable process ID retained for at least 24 hours; optional signature verification status.
-- false_positives: Unsigned updaters, telemetry and sync agents, monitoring probes and scheduled jobs that keep one long-lived process
-- references: reports/metasploit-framework/source-analysis.md, reviews/metasploit-framework/detection-review.md
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_low_and_slow_unsigned_egress' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('NETWORK_CONNECTION') OR event_type IN ('NETWORK_CONNECTION')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
