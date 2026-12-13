# Daily attacker-tooling discovery — 2026-08-15

## Scope and method

- **Run mode:** Daily discovery research only.
- **Cursor:** `state/last-successful-run.txt` contains `2026-08-15`. Because that cursor is the current date, this sweep used the instructed fallback window of **2026-08-13 through 2026-08-15 (Europe/London)**.
- **Access date:** 2026-08-15 for every source below.
- **Selection threshold:** A candidate required primary-source evidence that it was either newly published during the window or materially changed in a way that introduced or changed attacker procedures. Search-result recency, commentary, issue activity, and undated repository activity were not treated as sufficient evidence.
- **Safety:** The sweep used web-rendered pages only. No repositories, release assets, binaries, archives, source packages, or malware samples were downloaded; no content was executed.

## Sources searched

| Source | Publication/release dates observed | Relevance and result |
| --- | --- | --- |
| [GitHub — Sliver releases](https://github.com/BishopFox/sliver/releases) | Latest date visible to the sweep: 2026-02-24 (v1.7.3) | Primary release history for the registered Sliver framework. No release in the 2026-08-13–2026-08-15 window was verified. |
| [GitHub — Impacket releases](https://github.com/fortra/impacket/releases) | Latest date visible to the sweep: 2026-05-19 (v0.13.1) | Primary release history for registered Impacket. The release materially changes several procedures, but it predates the discovery window and the registry already pins a revision reviewed on 2026-08-15; it is therefore not a daily addition from this sweep. |
| [GitHub — AdaptixC2](https://github.com/Adaptix-Framework/AdaptixC2) | Repository documentation identifies v1.2 and describes a 2026-02-28 change date | Primary repository for registered AdaptixC2. No date-verifiable release or material capability change in the discovery window was found. |
| [Cisco Talos malware research index](https://blog.talosintelligence.com/category/malware/) | Most recent tooling research visible to the sweep predates the window; examples include 2026-07-07 and earlier | First-party threat-research index checked for newly disclosed implants or tools. No publication dated within the window was found. |
| [Cisco Talos main research index](https://blog.talosintelligence.com/) | Most recent relevant tooling posts visible to the sweep were in July 2026 | First-party index checked for newly disclosed attacker tooling and material tool changes. No qualifying publication within the window was verified. |
| [CERT-EU 2026 threat-intelligence publications](https://cert.europa.eu/publications/threat-intelligence/2026) | Latest publication visible to the sweep: 2026-07-01 | Authoritative publication index used as a discovery cross-check. No window-dated advisory or report introducing materially changed tooling was present. |
| [Google Threat Intelligence / Mandiant research index](https://cloud.google.com/blog/topics/threat-intelligence) | Current first-party index reviewed; no qualifying item dated 2026-08-13–2026-08-15 was verified | Checked for original reporting on newly named malware, implants, frameworks, and material changes. Search results did not provide a qualifying window-dated item. |

The sweep also used exact-date searches for official GitHub repositories/releases and first-party security-research publications. Results that were secondary, lacked an attributable publication date, merely discussed known families, or could not establish a material procedural change were excluded.

## Deduplication

Candidate names and tracked project pages were compared with `registry/tools.yml`, including the registered Sliver, Impacket, AdaptixC2, Mimikatz, Rubeus, Cobalt Strike Beacon, Havoc, CALDERA, Metasploit Framework, and other existing entries. No verified candidate survived the novelty/material-change threshold, so no registry addition is proposed.

## Result

**No genuinely new or materially changed attacker tooling was verified from primary sources for 2026-08-13 through 2026-08-15.** This is a negative discovery result, not evidence that no relevant development occurred anywhere.

- **Material additions:** None.
- **Registry changes recommended:** None.
- **Items requiring source or safety blocking:** None encountered; no sample links or release assets were opened.
- **Confidence:** Medium. The result is bounded by public indexing, publication lag, and the inability of general web search to prove the absence of unindexed repository commits or privately reported tooling.

## Analyst follow-up

On the next daily run, repeat the primary-source sweep from the successful-run cursor and specifically recheck release/tag histories and vendor research feeds for late-indexed publications whose actual publication date falls inside this window. Treat a repository commit as material only after reviewing an upstream description or safe source diff showing a changed attacker procedure.
