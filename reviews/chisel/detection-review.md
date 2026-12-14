# Chisel adversarial detection-logic review

## Overall assessment

The five canonical rules cover every externally observable procedure without relying on product name, filename, default port, or command-line flags. They detect effects rather than attribute them to Chisel. All remain experimental because UDM provider mappings and tenant baselines are unvalidated.

## Findings

### CH-DR-01 — TCP-only logic omitted UDP forwarding

- Severity: `high`
- Assumption challenged: generic listener events cover UDP.
- Gap or failure mode: many providers distinguish TCP listen from UDP bind/receive.
- Resolution: `fixed`; added `chisel_udp_bind_with_tunnel_egress` with explicit UDP semantic events.

### CH-DR-02 — listener plus egress can be benign

- Severity: `high`
- Assumption challenged: two socket roles uniquely imply tunnelling.
- Gap or failure mode: proxies, VPNs and service meshes behave identically.
- Resolution: `compensating_signal`; added destination fanout rule and required process prevalence/approval baselines. Attribution claims removed.

### CH-DR-03 — stdio branch has no listener

- Severity: `medium`
- Assumption challenged: all forwarding starts with a socket listener.
- Gap or failure mode: redirected standard handles bridge directly to the encrypted connection.
- Resolution: `fixed`; added a dedicated stdio/network correlation rule.

### CH-DR-04 — reverse proxy spans hosts

- Severity: `medium`
- Assumption challenged: one host exposes both listener and destination connection.
- Gap or failure mode: reverse mode distributes effects between client and server.
- Resolution: `accepted_gap`; deploy same behavior rules at both ends and correlate entities centrally where cross-host session telemetry exists.

### CH-DR-05 — recurrence thresholds are environmental

- Severity: `medium`
- Assumption challenged: four connections in thirty minutes is universally suspicious.
- Gap or failure mode: long-lived sessions may create one flow; unstable benign applications may reconnect often.
- Resolution: `compensating_signal`; recurrence is medium severity and stable-destination grouping is required; listener/fanout rules cover non-recurrent sessions.

### CH-DR-06 — process identifiers can be reused

- Severity: `medium`
- Assumption challenged: PID alone is stable.
- Gap or failure mode: PID reuse can create false cross-process joins.
- Resolution: `accepted_gap`; prerequisite requires provider process entity identity; current UDM uses PID only as a portable hypothesis pending mapping.

### CH-DR-07 — 2026-12-14 delta review of CH-P11 rules (`chisel_udpsocks_shared_port_listener`, `chisel_udp_exit_destination_fanout`)

- Finding A, `high`: the existing `chisel_proxy_destination_fanout` requires a `NETWORK_LISTEN` event inside the same 15m window as the fanout. A long-running exit process binds once at startup, so the join silently fails for long-lived relays, including the new UDP exit branch (and the TCP one). Resolution: new `chisel_udp_exit_destination_fanout` does not require a listener event. The TCP-side window limitation is `accepted_gap` because YARA-L cannot join to a stale bind event without a reference list; compensating signals are `chisel_recurrent_encrypted_process_egress` and `chisel_listener_with_tunnel_egress`.
- Finding B, `high`: entry and exit are normally different hosts, so a single rule joining shared-port listen with destination fanout would never fire in forward mode. Resolution: two rules, one per side, each self-contained.
- Finding C, `medium`: `chisel_udp_bind_with_tunnel_egress` fires on any UDP bind plus any outbound connection and does not distinguish the SOCKS UDP shape; same-port TCP and UDP ownership (new rule A) raises specificity. DNS servers share the shape (documented false positive).
- Finding D, `medium`: thresholds (8 UDP events, 6 distinct destinations, 10m) are environmental and low-and-slow relays fall below them (`accepted_gap`; compensating signals are tunnel egress recurrence and NDR).
- Finding E, `medium`: sensors that log only `connect()` miss unconnected UDP sends, so the exit branch can be `not_observable` on those providers (`accepted_gap`, compensate with flow logs and firewall/NDR).
- Finding F, `low`: PID joins are subject to reuse (see CH-DR-06).
- CH-P12 (peer-return restriction) adds no observable; mapped to existing UDP rule, no change.
- Re-review of the two new rules after the changes above: no further blocker; severity MEDIUM retained because both signals have broad benign overlap. No exclusions were added.

## Required follow-up

- Validate exact `NETWORK_LISTEN`, `UDP_BIND`, `UDP_RECEIVE`, and `PROCESS_STDIO_REDIRECT` mappings per provider.
- Replace PID joins with process entity IDs where available.
- Establish approved proxy/VPN/remote-support inventories and destination prevalence.
- Test cross-host reverse-proxy correlation with synthetic telemetry; do not execute Chisel.

