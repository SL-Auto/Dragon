# Emerging attacker tooling discovery - 2026-12-17

Range searched: 2026-12-16 07:25 UTC to 2026-12-17 07:10 UTC, widened to 2026-12-09 for vendor items not previously recorded. Access date 2026-12-17.

## Sources checked

| Source | Outcome |
| --- | --- |
| CISA cybersecurity advisories index (read directly) | Six items 2026-12-10 to 12-16: KEV additions and one ASP.NET/.NET patching alert. No malware analysis report or advisory naming an endpoint tool. |
| CISA KEV and ICS advisory roundups (search) | Vite dev-server CVE-2026-140097 added to KEV (Havoc delivery already covered by the analyzed Havoc entry). No new tool. |
| Bitdefender Labs, Pendlock (read directly, published 2026-12-15) | New Rust two-stage victim-side implant, 40 command IDs. No public source or sample release; indicators only. Registered `blocked_source`. |
| Malwarebytes Labs, Lattice loader (read directly, published 2026-12-10) | New multistage Windows loader. No source release; hashes only. Registered `blocked_source`. |
| Unit 42 Vite and Havoc note (search, 2026-12-10) | Havoc Demon delivered after Vite exploitation; within analyzed Havoc scope. No new procedure. |
| Mandiant/Google, Cisco Talos, ESET, Kaspersky, Elastic Security Labs, SentinelOne, The DFIR Report, Microsoft Security Blog | Searched together and by name; no new qualifying primary report returned for the range. Search-only coverage; individual vendor pages were not all reachable. |
| Public GitHub offensive-tool search | New candidate NukeRat (repository created 2026-11-06, last commit 2026-12-11). Source readable, victim-side implants for Windows, Linux and macOS. Analyzed this run. |
| Upstream HEAD of every analyzed tool | Unchanged: Rubeus, Havoc, Mimikatz, Nmap, Chisel, Ligolo-ng, Pacu, CloudFox, ROADtools, ScoutSuite, AdaptixC2, SharpHound, AzureHound. Changed and read: Sliver, Impacket, Metasploit (see run log). BloodHound server releases moved to v9.11.2 but the monorepo server is excluded; collector pins unchanged. |
| `blocked_source` entries (BRICKSTORM, SPAWNCHIMERA, OtterCookie, HOOKEDGE and others) | Search for released or leaked source found nothing. Remain blocked. |
| Secondary aggregators (Threadlinqs, ZeroHour, GBHackers) | Used only to locate primary reports. Keenadu (Android firmware) and LawfulRAT (macOS) noted; no public source, not registered because the reports were not read from the primary vendor page. |

## Outcomes

- Added and analyzed: NukeRat (public source).
- Added as `blocked_source`: Pendlock (Bitdefender), Lattice loader (Malwarebytes).
- Not registered: Farfli RAT, SaberLoader, LawfulRAT, Keenadu (secondary reporting only this run, no source).
