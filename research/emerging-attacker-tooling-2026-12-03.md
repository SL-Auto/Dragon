# Emerging attacker tooling monitor — 2026-12-03

Two material in-scope changes were verified after the prior automation boundary `2026-12-01T19:10:05.376Z`. Neither is a plausible Mimikatz-scale identity breakthrough.

## DeviceSync RAT and native plugin backdoor

- **Date:** 2026-12-02.
- **Capability:** A Python RAT delivered by tampered Q-Dir and DesktopOK installers and updaters, with Run-key and scheduled-task persistence, shell and Python tasking, file and screenshot access, and network relays. Microsoft additionally observed a separate native backdoor with independent C2 and named-pipe plugin workers.
- **Evidence level:** New Microsoft publication; independent operational validation and materially expanded capability detail for a campaign first reported in November; real-world attacker adoption observed on Windows devices; Microsoft Defender detections and hunting queries published; no structured-catalogue inclusion verified.
- **Why it matters:** The new evidence shows that removing the first Python stage or reinstalling the utility can leave a second, independently communicating backdoor behind. Normal update and managed-deployment paths were exposed.
- **Affected systems:** Windows systems that executed affected Q-Dir or DesktopOK packages or updates. Exact exposure scope and the upstream modification mechanism remain unconfirmed.
- **Defensive leads:** Withdraw affected packages from mirrors and caches; isolate confirmed executions; hunt for the `DeviceSyncUpdate_b2` Run value, `\\UPnp\\MicrosoftEdge_dcntel` task, staged Python under `DeviceSync\\b2`, native payloads such as `backgroundTask.exe`, and `KKKD.PluginHost.*` workers. Validate outer installer hashes rather than relying on the embedded application's signature.
- **Sources:** [Microsoft Security Research](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/); [AhnLab-linked prior reporting and timeline](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-windows-utilities-compromised-to-push-python-rat/).

## Neural Override

- **Date:** 2026-12-02.
- **Capability:** A Windows Python RAT using Telegram C2 and OpenRouter-backed LLM task selection. Unit 42 found functional persistence, file encryption, Chrome credential-database collection, Defender-setting changes, DDoS, mining and discovery logic; many advertised functions were stubs. The referenced SCADA module was not recovered.
- **Evidence level:** New publication and vendor sample analysis; vendor defensive coverage; no independent validation, confirmed victim campaign, real-world attacker adoption or structured-catalogue inclusion verified.
- **Why it matters:** It is a concrete example of an endpoint RAT handing a fixed set of harmful actions to an LLM-driven planning loop, but the evidence does not support claims of general autonomy or functional SCADA compromise.
- **Affected systems:** Windows hosts executing the RAT; OT impact is unproven because `scada_commander.py` was not found.
- **Defensive leads:** Correlate Python processes connecting to both Telegram and OpenRouter; investigate `SystemHelper` Run keys, services and scheduled tasks; retain standard process, registry, service, task and outbound-network telemetry. Treat the SCADA command string as a hunt lead, not proof of capability.
- **Source:** [Unit 42](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/).

## Reviewed but not promoted

- Unit 42's PPLhost research is materially relevant to LSASS and EDR protection, but the page is dated 1 December without a precise publication time, so it cannot be shown to postdate the automation cutoff. It remains a high-priority next-boundary item rather than a claimed post-cutoff change: [Unit 42 PPLhost](https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/).
- Visible catalogue metadata showed no post-boundary material additions in [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS/commits), [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io/commits), or [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md). LOLDrivers search visibility was incomplete, and DEF CON, Black Hat Arsenal and MalwareBazaar metadata did not yield a defensible post-boundary family delta. These are coverage limits, not evidence of absence.

## Boundary and safety

- Discovery boundary: prior automation time `2026-12-01T19:10:05.376Z`.
- Validated repository marker: `2026-11-21T20:50:42Z`; later runs remained partial.
- Public webpages and metadata only. No repositories, offensive code, packages, binaries, archives or malware samples were acquired, opened, built, unpacked or executed.

## Knowledge retrieval evidence

- Query receipt: `query_id=103` at `2026-12-03T18:30:42.754772+00:00`.
- Purpose: establish the defensible monitor boundary and avoid duplicating prior findings.
- Result count: 5.
- Sources used: `research/emerging-attacker-tooling-2026-12-01.md`, `research/emerging-attacker-tooling-2026-11-28.md`, `research/emerging-attacker-tooling-2026-11-09-1901.md`, and `runs/2026-12-01.md`.
- Action journal: `runs/actions/20261203T183042Z-emerging-tooling-monitor.jsonl`.
