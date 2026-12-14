# Chisel translation review

All secondary drafts derive from canonical YARA-L and remain experimental. SPL, KQL, SQL, EQL and Sigma require backend-specific entity joins, windows, UDP/stdio mappings and cardinality implementation. None is claimed equivalent or production-ready.

## 2026-12-14 additions (`chisel_udpsocks_shared_port_listener`, `chisel_udp_exit_destination_fanout`)

- All five backends use generator candidate retrieval with `fidelity: partial`; no equivalence is claimed.
- Not expressed in any target: the same-local-port join between `NETWORK_LISTEN` and `UDP_BIND` (listener rule); the `#u >= 8` and `count_distinct(destination) >= 6` thresholds with the co-occurring TCP peer in a 10m per-process window (exit rule). Implement these in the target backend as a grouped aggregation keyed on host and process entity.
- Field assumptions: `principal.port` is the local port for listen and UDP bind events; `network.ip_protocol` carries `TCP` or `UDP`.
