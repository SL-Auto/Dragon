# Emerging attacker tooling monitor — 2026-12-13

Three material post-boundary developments were verified after `2026-12-08T18:35:46.0129279Z`. None is a general Mimikatz-scale credential or identity breakthrough.

## Material findings

### Emperador ransomware and SystemKiller

- **Publication date:** 2026-12-09.
- **Capability and affected systems:** Symantec documented the Windows-focused Emperador ransomware and a previously undocumented companion BYOVD tool, SystemKiller, in three incident-response cases. SystemKiller loads an embedded, genuinely Microsoft-signed kernel driver as a service and uses it to terminate security processes; Symantec matched targets from at least 30 security vendors. Emperador inhibits recovery, tampers with host controls, encrypts local and network-accessible data, and persists through a Run key.
- **Evidence level:** **new publication**, **real-world attacker adoption**, and **primary-vendor defensive detection**. Symantec directly observed the tooling across three victims and blocked the AV killer in its endpoint telemetry. No independent technical validation or structured-catalogue inclusion was verified.
- **Why it matters:** SystemKiller is a newly documented, customized defense-evasion tool used immediately before ransomware execution. Its broad security-vendor target set and kernel-mode termination path raise the priority of vulnerable-driver loading and service-tampering telemetry.
- **Affected systems:** Windows endpoints and servers in organizations reached by the Imperialis/Emperador operators; the reported cases centered on Asian financial-services and high-technology organizations.
- **Defensive leads:** alert on unexpected kernel-driver service creation, especially a service named `SystemKiller`; correlate driver loads with rapid termination or disabling of multiple security products; enforce the Microsoft vulnerable-driver blocklist and application control; protect shared administrative credentials and remote-access infrastructure; monitor recovery-inhibition, firewall/Defender changes, and synchronized encryption preparation across related networks.
- **Mimikatz-scale assessment:** **no**. The tooling disables defenses and encrypts systems; it does not establish a new broadly applicable credential-extraction primitive.
- **Repository decision:** registered `emperador-ransomware` and `systemkiller` as `blocked_source`. Public reporting cannot provide the complete victim-side source/module inventories required for comprehensive analysis.
- **Source:** [Symantec Threat Hunter Team](https://www.security.com/threat-intelligence/emperador-ransomware-pivots-affiliate).

### NemesIIS post-exploitation tooling wave

- **Publication dates:** exploitation observed from 2026-12-09; Acronis advisory version 2 published 2026-12-10; Huntress updated its observations through 2026-12-12.
- **Capability and affected systems:** Multiple actors exploited CVE-2026-142748 against internet-facing classic ASP.NET applications on IIS. Acronis observed more than a dozen follow-on toolsets, including an unnamed password stealer, self-reinstalling remote-access implants, reverse shells, Cobalt Strike, miners, web shells, Defender-exclusion changes, ASP.NET machine-key theft, cloud-metadata credential access, and source-code collection. Huntress independently observed thousands of affected servers and later limited ransomware deployment.
- **Evidence level:** **new publication**, **independent validation**, **real-world attacker adoption**, and **defensive detections**. Acronis, Huntress, Bitdefender, and Sophos independently reported exploitation from their telemetry. CISA added the vulnerability to its Known Exploited Vulnerabilities catalogue, but no new stable malware family or tool identity was established.
- **Why it matters:** the activity moved from vulnerability probing to credential theft, durable access, machine-key theft, and ransomware within hours. Stolen ASP.NET machine keys and application or cloud secrets remain dangerous after patching.
- **Affected systems:** Windows Server 2012 through 2025 systems hosting classic ASP.NET on .NET Framework under IIS; exact exposure depends on framework and application configuration. ASP.NET Core is outside this finding.
- **Defensive leads:** install the applicable .NET security update and restart; investigate `w3wp.exe` spawning shells or download tools; review scheduled tasks, new local administrators, web shells, Defender exclusions and unusual driver/service activity; rotate exposed ASP.NET machine keys, database/application credentials, certificates and cloud identities; isolate unsupported exposed servers.
- **Mimikatz-scale assessment:** **identity-significant but not Mimikatz-scale**. Machine-key and cloud/application-secret theft can have organization-wide consequences, but it depends on prior compromise of exposed IIS servers and does not introduce a general Windows/AD extraction primitive.
- **Repository decision:** no registry insertion. The material change is an exploitation wave comprising many unnamed or already known payloads, not a stable new victim-host tool with a defensible identity.
- **Sources:** [Acronis Threat Research Unit advisory](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42), [Huntress incident observations](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet), [Bitdefender technical advisory](https://www.bitdefender.com/en-gb/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748), and [Sophos telemetry](https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys).

### WaterPlum/OtterCookie operational corroboration

- **Publication date:** 2026-12-09.
- **Capability and affected systems:** Apiiro investigated exposed WaterPlum/Contagious Interview back-office infrastructure and directly observed a victim-selection dashboard, host profiling, payload-selection controls, and stored keyboard input. The campaign deploys OtterCookie to developer workstations through fake coding assignments.
- **Evidence level:** **new independent operational corroboration** and **defensive detection material** for an already known implant and campaign. Apiiro supplied host artifacts, infrastructure indicators, hashes, and detection patterns; the publication does not establish a new structured-catalogue inclusion.
- **Why it matters:** the exposed control infrastructure connects delivery, victim profiling, operator selection, and keylogging at scale, strengthening confidence in previously reported WaterPlum behavior and giving defenders concrete host and infrastructure pivots.
- **Affected systems:** developer Windows, macOS, or Linux workstations that execute malicious fake-job-interview projects; the cited publication includes macOS persistence artifacts and cross-platform Node.js components.
- **Defensive leads:** isolate interview exercises from normal developer environments; monitor unexpected Node.js or shell-profile persistence, suspicious VS Code bootstrap files, LaunchAgents, Git-hook persistence, and outbound connections to the published WaterPlum infrastructure; rotate credentials and tokens exposed on affected developer hosts.
- **Mimikatz-scale assessment:** **no**. OtterCookie steals workstation data and credentials after user execution; it does not establish a new general identity-extraction primitive.
- **Repository decision:** registered `ottercookie` as `blocked_source`. Public evidence remains insufficient for the repository's required comprehensive source/module inventory, and no code or samples were acquired.
- **Source:** [Apiiro research](https://apiiro.com/blog/north-korean-hackers-keylogger-database).

## Other reviewed sources

- [MITRE ATT&CK](https://attack.mitre.org/resources/updates/) remains at v20.1 dated 2026-10-13. Visible [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS/commits) and [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io/commits) histories showed no post-boundary additions. LOLDrivers visibility did not establish a post-boundary catalogue change.
- LawfulRAT was excluded from this delta because Jamf's primary publication is dated 2026-12-07, before the review boundary. Post-boundary coverage of the G.SKILL/Twake backdoor and the Apereo CAS campaign added no new evidence category beyond the 6 and 8 December reports.
- Black Hat Europe Arsenal ran 9–10 December, but the visible overview is event metadata rather than evidence that a qualifying tool was newly released, independently validated, detected, adopted by attackers, or added to a structured catalogue.
- Searchable CISA, The DFIR Report, MalwareBazaar metadata, GitHub security-topic, DEF CON, major threat-research, and security-news surfaces yielded no additional defensible post-boundary victim-host tooling delta. Coverage of GitHub topics, MalwareBazaar metadata, DEF CON, and LOLDrivers is bounded by public search/index visibility.

## Boundary and safety

- Discovery boundary: latest durable prior monitor completion `2026-12-08T18:35:46.0129279Z`, which is later than the scheduler timestamp `2026-12-08T18:31:10.510Z` and avoids duplicate coverage.
- Validated repository marker: `2026-11-21T20:50:42Z`; later runs remain partial until the required refresh and validation gates succeed.
- Public webpages and metadata only. No repositories, offensive code, packages, installers, drivers, binaries, archives, or malware samples were acquired, opened, built, unpacked, or executed.

## Knowledge retrieval evidence

- Query receipt: `query_id=107` at `2026-12-13T00:35:40.530639+00:00`.
- Purpose: reconcile validated state, source revisions, incomplete work, and journal requirements before reviewing public changes since 2026-12-08.
- Result count: 5.
- Sources used: `research/emerging-attacker-tooling-2026-12-08.md`, `research/emerging-attacker-tooling-2026-12-01.md`, `research/emerging-attacker-tooling-2026-10-22.md`, and `research/emerging-attacker-tooling-2026-11-09.md`.
- Action journal: `runs/actions/20261213T003540Z-emerging-tooling-monitor.jsonl`.
