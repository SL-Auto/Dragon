# Chisel telemetry requirements

## Consolidated collection plan

| Provider / product | Event types or IDs | Required fields | Enablement / configuration | Retention / correlation | Known gaps | Rules / procedures |
| --- | --- | --- | --- | --- | --- | --- |
| EDR process-network sensor | `NETWORK_CONNECTION` | host, process entity/PID, direction, destination IP/port, protocol (`TCP`/`UDP`), timestamp | Enable process-attributed TCP and per-destination UDP connections, including unconnected UDP sends where the sensor supports them | At least 30 minutes hot correlation | Encryption hides tunneled target; PID reuse; connect()-only sensors miss unconnected UDP sends | all seven rules; CH-P01–P08/P10–P12 |
| EDR socket sensor | `NETWORK_LISTEN` | host, process entity/PID, local IP/port, protocol, timestamp | Enable TCP listen/accept events | 15 minutes | Some agents record accept but not bind; bind is logged once so long-lived listeners fall outside short windows | listener, fanout and shared-port rules; CH-P02/P04/P05/P08/P11 |
| EDR UDP sensor | `UDP_BIND`, `UDP_RECEIVE` | host, process entity/PID, local/remote address and port | Enable process-owned UDP bind/receive | 15 minutes | Often absent or sampled | UDP rule and shared-port rule; CH-P03/P04/P11/P12 |
| EDR process-handle sensor | `PROCESS_STDIO_REDIRECT` | host, process entity/PID, handle type, parent process | Enable redirected standard-handle or pipe semantics | 10 minutes | No portable Windows/Linux event ID | stdio rule; CH-P06 |
| HTTP proxy or network metadata | HTTP WebSocket Upgrade / TLS flow | host identity, process when available, destination, method, upgrade, subprotocol, TLS SNI/cert | Retain upgrade headers and TLS metadata | 30 minutes | TLS and generic WebSocket overlap | recurrence and proxy fanout; CH-P01/P07/P08 |

## Rule-by-rule requirements

| Rule | Severity | Provider / event | Required fields | Enablement / configuration | Known gaps | Procedures |
| --- | --- | --- | --- | --- | --- | --- |
| `chisel_recurrent_encrypted_process_egress` | Medium | EDR `NETWORK_CONNECTION` | host, process entity, destination, direction, time | Process network collection | misses single long flow | CH-P01, CH-P10 |
| `chisel_listener_with_tunnel_egress` | High | EDR `NETWORK_LISTEN` + `NETWORK_CONNECTION` | host, process entity, direction | Listen and connect telemetry | distributed reverse mode | CH-P02, CH-P04, CH-P08 |
| `chisel_udp_bind_with_tunnel_egress` | High | EDR `UDP_BIND`/`UDP_RECEIVE` + `NETWORK_CONNECTION` | host, process entity, UDP endpoints | UDP ownership collection | sensor coverage varies | CH-P03, CH-P04 |
| `chisel_proxy_destination_fanout` | High | EDR `NETWORK_LISTEN` + `NETWORK_CONNECTION` | host, process entity, destinations, prevalence | Listen/connect plus enrichment | benign proxy overlap | CH-P05, CH-P07 |
| `chisel_stdio_network_bridge` | Medium | EDR `PROCESS_STDIO_REDIRECT` + `NETWORK_CONNECTION` | host, process entity, handle semantics | Handle/pipe semantic collection | no universal provider mapping | CH-P06 |
| `chisel_udpsocks_shared_port_listener` | Medium | EDR `NETWORK_LISTEN` + `UDP_BIND` + `NETWORK_CONNECTION` | host, process entity, local port (TCP and UDP), direction | TCP listen and UDP bind ownership with local port | DNS servers share shape; entry and exit usually on different hosts | CH-P11 |
| `chisel_udp_exit_destination_fanout` | Medium | EDR `NETWORK_CONNECTION` (UDP and TCP) | host, process entity, protocol, destination IP, time | Per-destination UDP flow telemetry | connect()-only sensors miss unconnected sends; resolvers and QUIC overlap | CH-P11 |
