# Emerging attacker tooling discovery - 2026-12-22

Range searched: 2026-12-21 07:15 UTC to 2026-12-22 07:15 UTC. Access date 2026-12-22.
Action journal: [`runs/actions/daily-20261222-070900-a1b2c3d4.jsonl`](../runs/actions/daily-20261222-070900-a1b2c3d4.jsonl)

## Sources checked

| Source | Outcome |
| --- | --- |
| CISA advisories and analysis reports (web search; site not opened directly) | No malware analysis report dated in range. Only BRICKSTORM (Dec 2025, already `blocked_source`). |
| Vendor research (web search: Unit 42, Talos, ESET, Mandiant) | Nothing dated in range. Talos SPECTRE (UAT-10147) was opened: published 2026-08-20, analysis and IOCs only, no source; not registered, out of range, no source so it cannot be analyzed. SLEEPWALKER (Aug 2026) and Unit 42 SquiDoor/unusual-malware items are older, with no public source. |
| The DFIR Report | No December 2026 report found. |
| New public offensive-tool repositories (search) | No dated new project in range (RTLC2, HardHatC2, GhostGraph-C2, taburtuaiC2 surfaced undated; not new, not registered). |
| Upstream HEAD (`git ls-remote` plus read-only blobless bare clones, never built) | Unchanged: Rubeus, Havoc, Mimikatz, Ligolo-ng, Pacu, CloudFox, ScoutSuite, AdaptixC2, NukeRat, ROADtools, Chisel, Nmap. Moved since 12-20 values, none material: Sliver `42770b9`..`9c72284` (Windows CI script, server Discord notification nil-check; server-side only); Impacket `0b1d155`..`ce8181d` (`tsts.py` hRpcShadow2 now raises on error HRESULT, krb5 sendReceive timeout fix, tests; no new procedure); BloodHound `cae34b9`..`b859a1a` (UI/API/deps, no collector change); Metasploit `14b09ef`..`f57474f` (DisclosureDate metadata on scanner modules, metadata JSON). Pins not advanced. GitHub API not enabled for these repos. |
| `blocked_source` entries (23) | No released source found. Remain blocked. |

## Outcomes
- Added: none. Analyzed: none (backlog empty).
