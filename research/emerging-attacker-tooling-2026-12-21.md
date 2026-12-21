# Emerging attacker tooling discovery - 2026-12-21

Range searched: 2026-12-20 07:12 UTC to 2026-12-21 07:15 UTC. Access date 2026-12-21.
Action journal: [`runs/actions/daily-20261221-070822-1e9ba71a.jsonl`](../runs/actions/RIDX.jsonl)

## Sources checked

| Source | Outcome |
| --- | --- |
| CISA advisories and analysis reports (web search; CISA site not opened directly) | No malware analysis report dated in range. Only BRICKSTORM (2025, already `blocked_source`). |
| Vendor research (web search for Unit 42, Talos, ESET, Mandiant, Kaspersky, Microsoft, Elastic, SentinelOne, Securelist) | Nothing dated in range. Surfaced items were older and aggregator-sourced without public source: HashWhisker (Recorded Future, 12-16) and Pendlock (Bitdefender, 12-15), both already `blocked_source`; Sirius variant (12-06), Kiss Loader, SLEEPWALKER, none registered. |
| The DFIR Report | No December 2026 report found. |
| New public offensive-tool repositories (search) | No dated new project in range. Wyrm (archived), Silkwire, SquidC5, Taburtuai C2 surfaced undated; not new, not registered. |
| Upstream HEAD (`git ls-remote`) of 16 analyzed tools | Rubeus, Havoc, Mimikatz, Impacket, Ligolo-ng, Pacu, CloudFox, ScoutSuite, AdaptixC2, NukeRat, BloodHound, Sliver, ROADtools, Metasploit unchanged from 12-20 values. Chisel `4122ed2` unchanged since 12-20. Nmap HEAD `690fc63`; earlier logs recorded no hash for Nmap, so a move since 12-19 cannot be excluded by hash. The GitHub API was not enabled for these repositories, so the commit list was not inspected. Pins not advanced. |
| `blocked_source` entries (23) | No released source found. Remain blocked. |

## Outcomes
- Added: none. Analyzed: none (backlog empty; no in-scope tool with source).
