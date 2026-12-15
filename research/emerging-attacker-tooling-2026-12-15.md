# Emerging attacker tooling - 2026-12-15 discovery pass

Access date: 2026-12-15. Range: 2026-11-21 to 2026-12-15. Search snippets are untrusted; only pages named "read" were opened.

## Registered (blocked_source)

| Item | Source | Published | Endpoint-execution evidence | Outcome |
|---|---|---|---|---|
| PhantomNet / EAGERBEE / ShadowRelay / Typhoon Loader | [Kaspersky Securelist](https://securelist.com/eagerbee-phantomnet-2026-backdoors-hellonet/122145/) (read, first 100k chars) | 2026-12-03 | Service-hosted DLLs under svchost, AutoIt-launched shellcode, reflective plugin loading in svchost memory, config in a Fonts-directory file | `blocked_source`: no public source; IOCs withheld. |
| ShadowWraith | Microsoft Threat Intelligence 2026-12-11, via [The Hacker News](https://thehackernews.com/2026/12/microsoft-details-shadowwraith-windows.html) snippet and mirrors | 2026-12-11 | 64-bit .NET Windows executable compiling C# in memory | `blocked_source`: no public source; primary post not retrieved. |

Source-derived host observables (inference, medium confidence) for a future telemetry review if source ever appears: new service whose ImagePath is svchost netsvcs with an unusual ServiceDll; AutoIt3.exe running from a user-writable path; .NET process loading the Roslyn/CodeDom compiler with no developer context.

## Considered and not registered

- Starland RAT / WLDR (Talos, 2026-07-16), Abyssos (Zscaler), LabubaRAT, GoSerpent, SLOTAGENT, Mikedor: published before the window; no public source seen.
- Decepticon and similar AI red-team agents (2026-11): orchestration, not a victim-side implant; out of eligibility scope.
- BRICKSTORM: already registered (`blocked_source`); no new CISA update found for December 2026.

## Sources checked

CISA analysis reports (search only, no December 2026 report; cisa.gov not fetchable earlier), Talos (UAT-11795 page read, pre-window), Kaspersky (read), Microsoft (secondary), Unit 42 (covered 2026-12-14), ESET/Mandiant/Elastic/SentinelOne/The DFIR Report (search, nothing dated in range surfaced), new GitHub implant repos (search, nothing verified new).
