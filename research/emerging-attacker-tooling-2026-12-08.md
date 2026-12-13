# Emerging attacker tooling monitor — 2026-12-08

One material post-boundary publication was verified after `2026-12-06T16:13:16.1621907Z`. It describes identity-impacting attacker activity, but not a newly identifiable victim-host implant or tool eligible for the repository registry.

## Material finding

### Unnamed LLM-assisted Apereo CAS campaign

- **Publication date:** 2026-12-07.
- **Capability and affected systems:** CrowdStrike reports three October 2026 compromises of Linux-hosted Apereo Central Authentication Service (CAS) deployments. The actor likely exploited an unauthenticated expression-injection flaw, then used host-resident utilities and environment-specific scripts for discovery, credential and key collection, tunneling, persistence, lateral-movement attempts, and cleanup. In one insurer, the actor reportedly exfiltrated about 9,000 TOTP seeds, Kerberos keytabs, SAML signing keys, and OAuth/JWT signing material. In another, the actor obtained credentials, a LAPS password, and a wildcard TLS private key and attempted Kerberoasting.
- **Evidence level:** **new publication** and **real-world attacker adoption**, based on CrowdStrike's direct incident-response observations. Apereo independently confirms that affected CAS 7.3.x deployments exposed unauthenticated command execution and that version 7.3.8.3 contains the fix; Apereo does not independently validate the reported October intrusions. No new victim-side malware family, independent campaign validation, public behavioral rule set, or structured-catalogue inclusion was verified.
- **Eligibility decision:** **excluded from registry insertion**. The suspected LLM agent or framework is unnamed and appears to be operator-side orchestration. The observed victim-side activity relied mainly on CAS exploitation, native utilities, and generated scripts rather than a stable endpoint-resident implant or agent. This does not satisfy the repository's victim-host software eligibility gate.
- **Why it matters:** the campaign demonstrates rapid conversion of a public-facing SSO compromise into theft of MFA seeds and federation-signing material. Those secrets can affect every relying service that trusts the compromised CAS deployment, making this materially more consequential than ordinary single-host credential collection.
- **Mimikatz-scale assessment:** **plausibly high-impact for organizations running compromised CAS deployments, but not a general Mimikatz-scale breakthrough**. The technique depends on prior CAS server compromise and access to deployment-specific secrets; no new broadly applicable Windows, AD, Kerberos, NTLM, DPAPI, or token-extraction primitive was established.
- **Defensive leads:** upgrade affected CAS 7.3.x deployments to 7.3.8.3 or later; investigate child processes and shell activity from the CAS/Tomcat service; review access to CAS configuration, MFA databases, keytabs, signing keys, and mounted secret stores; rotate exposed TOTP seeds, federation-signing keys, OAuth/JWT material, TLS keys, and credentials; and hunt for anomalous SSH key changes, reverse tunnels, short-lived scripts, and outbound connections from CAS hosts.
- **Sources:** [CrowdStrike incident report](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/), [Apereo vulnerability disclosure](https://apereo.github.io/2026/09/08/vuln/).

## Other reviewed sources

- Visible histories showed no material post-boundary additions in [MITRE ATT&CK](https://attack.mitre.org/resources/updates/), [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS/commits), [LOLDrivers](https://github.com/magicsword-io/LOLDrivers), or [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io/commits).
- Searchable CISA, The DFIR Report, MalwareBazaar metadata, GitHub security-topic, major threat-research, and security-news surfaces yielded no other defensible post-boundary victim-host tooling delta. MalwareBazaar and GitHub-topic visibility is bounded rather than proof of absence.
- Black Hat Europe 2026 Arsenal demonstrations begin on 9 December, after this run; visible event pages are scheduling metadata, not evidence of released or adopted tooling. DEF CON search visibility produced no material post-boundary addition.
- Post-boundary articles about the G.SKILL/Twake backdoor repeat the finding already captured on 6 December and add no new evidence category.

## Boundary and safety

- Discovery boundary: later durable prior-run completion time `2026-12-06T16:13:16.1621907Z`, used instead of the scheduler's slightly earlier timestamp and the stale validated repository marker.
- Validated repository marker: `2026-11-21T20:50:42Z`; later runs remain partial.
- Public webpages and metadata only. No repositories, offensive code, packages, installers, binaries, archives, or malware samples were acquired, opened, built, unpacked, or executed.

## Knowledge retrieval evidence

- Query receipt: `query_id=106` at `2026-12-08T18:31:48.600515+00:00`.
- Purpose: establish the prior monitor boundary, blockers, and evidence standards before public-source review.
- Result count: 5.
- Sources used: `runs/2026-10-15.md`, `research/emerging-attacker-tooling-2026-12-06.md`, `research/emerging-attacker-tooling-2026-10-22.md`, and `research/emerging-attacker-tooling-2026-12-06-1610.md`.
- Action journal: `runs/actions/20261208T183148Z-emerging-tooling-monitor.jsonl`.
