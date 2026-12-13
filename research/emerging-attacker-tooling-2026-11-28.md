# Emerging attacker tooling monitor - 2026-11-28

Monitoring boundary: changes after the validated repository marker `2026-11-21T20:50:42Z`. Access date: 2026-11-28.

## Material finding: KuboShell and Homa Framework

- **Publication date:** 2026-11-24.
- **Capability:** Check Point Research reports that the newly identified Iran-nexus Volant Manticore group used KuboShell as a Windows initial backdoor in observed espionage activity targeting Cyprus and Saudi Arabia. KuboShell uses IPFS through Pinata for command-and-control, identifies hosts using a network-adapter identifier, retrieves commands, invokes them through a hidden PowerShell process, and returns operator-directed output. It then supports deployment of Homa, a multi-stage victim-side post-compromise framework whose final client is described as a reimplementation of MuddyWater's MuddyC2Go client. Reported activity also used legitimate RMM software and credential-harvesting infrastructure. [Check Point Research](https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/)
- **Evidence level:** **Moderate, primary-vendor single source.** This is a new technical publication, observed real-world attacker adoption, and vendor-provided indicators/detection coverage. Secondary reports from [The Hacker News](https://thehackernews.com/2026/11/iran-aligned-volant-manticore-uses-ipfs.html) and [Dark Reading, indexed with the primary report](https://advisories.perceptivesecurity.com/advisory/755-iran-linked-volant-manticore-targets-cyprus-with-kuboshell-i) repeat Check Point's findings and are not independent technical validation. No new MITRE ATT&CK software inclusion or other structured-catalogue inclusion was verified.
- **Why it matters:** The use of a public distributed-content service for task retrieval and a distinct follow-on framework gives defenders multiple host and network observation points while reducing reliance on a conventional fixed C2 domain. The report also ties the tooling to actual targeted operations rather than laboratory testing or advertising.
- **Affected systems:** Windows endpoints in reported airline, telecommunications, critical-infrastructure, government and healthcare targeting in Cyprus and Saudi Arabia. Exposure is campaign- and access-path-dependent; the publication does not establish broad indiscriminate deployment.
- **Defensive leads:** Review PowerShell child-process and script telemetry, unexpected files written under `C:\Users\Public`, outbound access to Pinata/IPFS gateways, newly installed or unauthorized RMM agents, and identity/VPN activity associated with affected users and hosts. Use the vendor's published hashes, domains and addresses as time-bounded pivots, not sole detection logic. Preserve PowerShell Script Block Logging, process ancestry, file creation, DNS/proxy and endpoint network telemetry.
- **Identity significance:** Credential harvesting and reported Active Directory discovery are relevant, but neither KuboShell nor Homa is a Mimikatz-scale identity breakthrough. The public evidence describes post-compromise execution and collection rather than a new general credential-extraction primitive.
- **Repository decision:** `kuboshell` and `homa-framework` are registered as `blocked_source`. The safe public evidence does not provide the complete victim-side source/module inventory required for comprehensive analysis and the full detection workflow. No sample, repository, package, archive or executable was acquired.

## Other monitored-source disposition

- Microsoft publications about ARTEX after the cutoff were excluded from the registry because ARTEX is an operator-side autonomous penetration-testing/control-plane framework under this repository's eligibility rule, even where threat actors used it in real intrusions. [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/)
- No post-cutoff MITRE ATT&CK release was found; the current indexed Enterprise release remains v20.1 dated 2026-11-05. [MITRE ATT&CK STIX index](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md)
- Visible LOLBAS and GTFOBins changes predate the monitoring boundary. GitHub commit-history access for some catalogue pages was incomplete because of robots restrictions, so this is not a claim of exhaustive repository-diff coverage.
- No additional material post-cutoff change was verified in CISA advisories, The DFIR Report, Black Hat/DEF CON archives, MalwareBazaar public metadata, LOLDrivers, or the other major threat-research sources reviewed.

## Safety boundary

No offensive repository, code, package, binary, archive or malware sample was cloned, downloaded, opened, unpacked, built or executed. No MalwareBazaar sample was requested; only public metadata surfaces were considered.
