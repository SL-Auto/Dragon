# Emerging attacker tooling discovery - 2026-12-18

Range searched: 2026-12-17 07:34 UTC to 2026-12-18 07:15 UTC. Access date 2026-12-18.

## Sources checked

| Source | Outcome |
| --- | --- |
| CISA advisories index (read directly) | Only two items in range: KEV additions on 12-16 (22) and 12-17 (3). Titles name no malware or tool; alert bodies not opened. |
| CISA malware analysis report search | No MAR dated December 2026 (results were the BRICKSTORM reports of Dec 2025, already `blocked_source`). |
| Vendor research search (Mandiant, Unit 42, Talos, ESET) | Nothing new in range. Items seen: Bitdefender Pendlock (12-15, registered 12-17), PhantomNet (already registered), EggStreme update (Bitdefender, 11-18, not registered: no source or sample). Search-only coverage; individual vendor pages not all reachable. |
| Recorded Future Insikt, HashWhisker (read directly) | New Windows RAT, hashes and one YARA rule only, publication date not stated (rule dated 2026-11-09). No source. Registered `blocked_source`. |
| Public GitHub C2 search | Established projects only (PoshC2, HardHatC2, C3, Wyrm archived 2026-03). GhostGraph-C2 read: first commit 2025-11-25, last 2025-12-01, alpha Python implants; older than the range and not a new release, so not registered. |
| Upstream HEAD of every analyzed tool (`git ls-remote`) | Unchanged: Rubeus, Havoc, Mimikatz, Nmap, Chisel, Ligolo-ng, Pacu, CloudFox, ROADtools, ScoutSuite, AdaptixC2, NukeRat, Impacket (`0b1d155`), SharpHound, AzureHound. Moved: Sliver `fd989bb`..`7224980` (Go 1.27.5 toolchain constant and two tests; no implant change). Metasploit `6e1597d`..`6b9b599` (95 files: DisclosureDate metadata, module metadata JSON, an `ubiquiti_discover` auxiliary scanner rewrite in the MSF-P13 class; no payload or post-module procedure change). Pins not advanced. |
| `blocked_source` entries | No released or leaked source found for BRICKSTORM or the others. Remain blocked. |

## Outcomes
- Analyzed: none (backlog empty, no in-scope tool with source).
- Added as `blocked_source`: HashWhisker.
