# Emerging attacker tooling discovery - 2026-12-20

Range searched: 2026-12-19 07:14 UTC to 2026-12-20 07:30 UTC. Access date 2026-12-20.

## Sources checked

| Source | Outcome |
| --- | --- |
| CISA analysis reports and advisories (web search; CISA site not opened directly this run) | No malware analysis report dated in range. Only BRICKSTORM (2025, already `blocked_source`). |
| Vendor research search (Talos, Elastic, Zscaler, JPCERT/CC via aggregators; Unit 42, Mandiant, ESET, Securelist returned nothing in range) | Nothing new dated in range. Items surfaced were earlier in Dec 2026 or before: CJDoor (12-04), PhantomNet variant (12-03), C2Looper v2 (12-07), Dohdoor, Starland RAT, SLOTAGENT, VectraRAT. All were outside the window, aggregator-sourced and without public source; none registered. |
| The DFIR Report | No December 2026 report found; only older AdaptixC2/Akira case (already covered by AdaptixC2 analysis). |
| Public offensive-tool repositories (search) | No dated new project in range. Wyrm (archived 2026-03), Silkwire, Oxide, Phantom, GhostGraph surfaced without release dates; not new, not registered. |
| TeamPCP Shai-Hulud worm source release (SecurityWeek, undated in results) | Malware source published by its operators; not cloned or registered. Safety rule: uncertain provenance, treat as `blocked_safety` if later confirmed in scope. |
| Upstream HEAD (`git ls-remote`) of analyzed tools | Unchanged: Rubeus, Havoc, Mimikatz, Nmap, Ligolo-ng, Pacu, CloudFox, ScoutSuite, AdaptixC2, NukeRat, BloodHound (`cae34b9`), Sliver (`42770b9`), ROADtools (`4932c3f`), Metasploit (`14b09ef`), Impacket (`0b1d155`) versus last run. Moved: Chisel `5ee6c74`..`4122ed2` (v1.13.1 release notes, README, go.mod/go.sum dependency bumps, one e2e test tweak; no source behavior change; UDP SOCKS support already covered by CH-P11/CH-P12). Pins not advanced. |
| `blocked_source` entries | No released source found. Remain blocked. |

## Outcomes
- Added: none. Analyzed: none (backlog empty; no in-scope tool with source).
