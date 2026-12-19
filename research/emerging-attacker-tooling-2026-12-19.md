# Emerging attacker tooling discovery - 2026-12-19

Range searched: 2026-12-18 07:16 UTC to 2026-12-19 07:30 UTC. Access date 2026-12-19.

## Sources checked

| Source | Outcome |
| --- | --- |
| CISA advisories index (read directly) | One item in range: KEV additions on 12-18 (10). No malware or tool named. Nothing dated 12-19. |
| Vendor research search (Elastic, Bitdefender, Securelist, Unit 42) | New: Elastic Security Labs SUOMIRAT (12-18), read directly and via The Hacker News. Registered `blocked_source`. Pendlock, PhantomNet/EAGERBEE already registered. |
| CvMega RAT (12-16) | Only secondary aggregator coverage (Mallory, malware.news) found; no primary vendor report opened, no source. Not registered. |
| EtherSnake (Mallory) | Aggregator entry only; not registered. |
| Public GitHub C2 search | Not repeated beyond 12-18 pass; no new project surfaced in vendor coverage. |
| Upstream HEAD (`git ls-remote`) of all analyzed tools | Unchanged: Rubeus, Havoc, Mimikatz, Impacket, Nmap, Chisel, Ligolo-ng, Pacu, CloudFox, ScoutSuite, AdaptixC2, NukeRat. Moved: Sliver `7224980`..`42770b9` (Reflektor v0.0.10 vendored BOF loader bump plus a BOF test; PROC-027 already covers in-memory BOF loading, no new procedure). ROADtools `e847728`..`4932c3f` (one file, `pimgather.py`: PIM gather phases, rate limit lowered, resume flag; same API endpoints, no new procedure). Metasploit HEAD `14b09ef` (`6b9b599`..`14b09ef`: DisclosureDate and SideEffects metadata plus generated metadata JSON; no payload or procedure change). BloodHound `cae34b9` (UI/SSO commits only, collectors untouched). Pins not advanced. |
| `blocked_source` entries | No released source found. Remain blocked. |

## Outcomes
- Added as `blocked_source`: SUOMIRAT.
- Analyzed: none (backlog empty; no in-scope tool with source).
