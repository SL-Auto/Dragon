# Emerging attacker tooling discovery - 2026-12-16

Range: 2026-11-21 to 2026-12-16. Access date 2026-12-16. WebSearch across vendors; cisa.gov listing read directly.

| Source | Outcome |
|---|---|
| CISA / government advisories | cisa.gov advisories listing fetched directly: December 2026 shows only KEV alerts and a .NET patching alert, no malware or tool report; no November entries on page 1. BRICKSTORM already registered `blocked_source`. |
| Unit 42, Talos, ESET | Results undated or before the window (Dohdoor, TinyRCT, AshTag); no in-range report surfaced; no source repositories. |
| Microsoft Security Blog | Latest malware posts July-September 2026 (NeedyMantis, GigaWiper, ACR Stealer): before the window, no public source. |
| Mandiant, Elastic, SentinelOne | Nothing in range surfaced. |
| The DFIR Report | Nothing in range surfaced. |
| New public offensive-tool repositories | Search surfaced nothing verified as new. |
| blocked_source entries | No public source became available in the searches. |
| Upstream HEADs of analyzed tools | Checked with `git ls-remote` and blobless clones: Impacket, Sliver (server-only), Metasploit changed; no new procedure (see runs/2026-12-16.md). Chisel registry pin was stale (coverage already at `5ee6c74`); corrected. |

Limitation: search-only discovery; direct vendor index pages were not fetched.
