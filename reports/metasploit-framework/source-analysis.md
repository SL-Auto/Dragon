---
title: Metasploit Framework comprehensive source analysis (victim-side scope)
domain: tool-analysis
type: evidence
authority: reference
---

# Metasploit Framework comprehensive source analysis (victim-side scope)

## Scope and safety

- **Revision:** static analysis of official revision `0cb61395ce76dbc5e286b20308cb152b308c4571` (committed 2026-11-20) from <https://github.com/rapid7/metasploit-framework>, accessed 2026-11-21.
- **Handling:** a blobless sparse checkout of `modules/payloads`, `modules/post`, `modules/exploits/windows/local`, `lib/msf/core/payload`, `lib/msf/core/post`, `lib/msf/core/exploit/local`, `lib/msf/core/exploit/remote/smb/client` and `lib/rex/post/meterpreter/extensions/priv`, in `sources/metasploit-framework-src/` (gitignored).
  - Prebuilt binaries under `data/` were never checked out.
  - Module counts come from the git tree without file contents.
  - Nothing was built or run.
  - The repository's own `AGENTS.md` was treated as data, not instructions.
- **Eligibility:** Metasploit is a C2 and exploitation framework. In scope:
  - payloads and stagers, and Meterpreter with its extensions, which execute on victims
  - post-exploitation modules, which execute through victim sessions
  - local exploits, which run on victims
  - remote exploit and auxiliary effects observable on targets
- **Excluded as operator infrastructure or offline generation:**
  - console, handler, RPC, database and web service (`msfconsole`, `msfd`, `msfrpc*`, `msfdb`, `msf-ws.ru`, `msf-json-rpc.ru`, `msfmcpd`)
  - `msfvenom`
  - encoders (57), NOPs (14) and evasion generators (13)
  - `auxiliary/server` rogue services (54), which run on attacker infrastructure
- **Separate-repository code:** Meterpreter's native stage code lives in the `metasploit-payloads` and `mettle` repositories. It is analyzed here through the framework's command and extension interfaces and documented technique identifiers, not its C source; procedure-level conclusions are labeled accordingly.

## Completeness inventory

| Area | Count | Disposition |
| --- | --- | --- |
| Payloads | 555 (325 singles, 108 stagers, 49 stages, 73 adapters) | Analyzed by transport, stage and adapter class (MSF-P01 to MSF-P03) |
| Post modules | 436 (windows/gather 178, multi/gather 50, windows/manage 49, linux/gather 34, multi/manage 17, osx/gather 14, other platforms and hardware 94) | Analyzed by platform and category (MSF-P09, MSF-P10) |
| Exploits | 2,732 (windows 1,236, linux 583, multi 570, unix 231, others 112) | Local exploits analyzed (MSF-P11); remote and client-side exploits analyzed by effect class (MSF-P12) |
| Auxiliary | 1,382 (scanner 679, admin 244, gather 188, dos 116, server 54, fuzzers 21, sqli 19, spoof 13, others 48) | Target effects analyzed (MSF-P13, MSF-P14); `auxiliary/server` excluded |
| Encoders, NOPs, evasion | 84 | Excluded (offline generation) |
| Meterpreter priv extension | `priv.rb` (getsystem techniques L27-35; random 6-character lowercase service name L60-63) | Analyzed (MSF-P04) |
| SMB psexec client | `psexec.rb` (random 8-letter service name and 16-letter display name, L43-54; `createservicew` L123) | Analyzed (MSF-P12) |
| UAC-bypass local exploits | `bypassuac_*.rb` (HKCU `Software\Classes\...\shell\open\command` hijacks) | Analyzed (MSF-P11) |

## Procedure analysis

| ID | Procedure | Ordered behavior and interfaces | Security effect | Telemetry and gaps | ATT&CK | Confidence |
| --- | --- | --- | --- | --- | --- | --- |
| MSF-P01 | Stagers and transports | Reverse or bind TCP, HTTP(S), named-pipe and UDP stagers allocate executable memory, receive the stage and connect back; Meterpreter transports poll or hold sessions | C2 channel | Process-attributed connections, recurrence, RWX allocation (EDR) | T1071, T1095, T1573, T1620 | High |
| MSF-P02 | Payload adapters and command payloads | Command, PowerShell, Python and shell one-liners (for example hidden, non-interactive, encoded PowerShell) launched by an exploited process | Initial code execution | Process creation with command lines; parent is the exploited service or document application | T1059.001, T1059.003, T1059.004 | High |
| MSF-P03 | Meterpreter core execution and migration | Process execution and shell channels from the implant; `migrate` injects into another process and continues C2 from it | Execution and process hiding | Child processes of the implant; CreateRemoteThread (Sysmon Event ID 8) followed by egress from the target | T1055, T1059 | High (interface); Medium (native internals) |
| MSF-P04 | Meterpreter privilege escalation | `getsystem` techniques: named-pipe impersonation through a random six-letter service, token duplication, and RPCSS, Print Spooler and EFS pipe impersonation; `hashdump` | SYSTEM and credential access | Service installation (7045/4697) with a pipe command; LSASS access | T1134.001, T1543.003, T1003.002 | High |
| MSF-P05 | Credential extensions | kiwi (mimikatz functions), incognito (token impersonation), credential post modules | Credential theft | LSASS access (Sysmon Event ID 10); token impersonation is API-only | T1003.001, T1134 | High |
| MSF-P06 | Collection extensions | screenshot, keystroke capture, webcam and microphone, file transfer and search | Collection | EDR collection events in the implant process; file events | T1113, T1056.001, T1123, T1005 | Medium |
| MSF-P07 | Anti-forensics | `clearev` clears event logs; `timestomp` rewrites file times | Evidence removal | 1102 and 104; Sysmon Event ID 2 creation-time change | T1070.001, T1070.006 | High |
| MSF-P08 | Pivoting | portfwd, route and autoroute, SOCKS proxy through sessions | Network pivoting | Internal fan-out from the implant process | T1090.001, T1572 | High |
| MSF-P09 | Post gather modules | Credential, configuration and data collection on Windows, Linux, macOS, multi-platform, browsers and devices | Discovery and collection | Mostly API reads inside the session; child processes and file and registry access where modules shell out | T1005, T1552, T1082 | Medium |
| MSF-P10 | Post manage modules | Persistence, enabling RDP, adding users, migration, killing defenses and other host changes | Persistence and configuration changes | Registry Run keys pointing to scripts; `fDenyTSConnections` changes; account creation | T1547.001, T1021.001, T1136 | High |
| MSF-P11 | Local exploits | Privilege escalation, UAC bypass through HKCU class shell-command hijacks, and persistence modules | Elevation and persistence | Registry writes under HKCU `Software\Classes\...\shell\open\command`; services and tasks | T1548.002, T1068, T1547 | High |
| MSF-P12 | Remote and client-side exploits | Exploits against services, web applications and document readers deliver adapters or stagers; SMB psexec creates a random-named service | Remote code execution | Service and web processes spawning shells; 7045 with random 8-letter name and 16-letter display name; IDS signatures per exploit | T1190, T1210, T1203, T1569.002 | High |
| MSF-P13 | Auxiliary scanners, admin, gather, dos and fuzzers | Port and service scanning, login brute force, protocol administration, data gathering, denial of service | Discovery, credential access, impact | Flow breadth; authentication-failure fan-out; target service logs | T1046, T1110, T1499 | High |
| MSF-P14 | Auxiliary spoof modules | LLMNR, NBNS and other name-resolution poisoning on the local segment | Credential capture setup | NDR: one host answering many name queries | T1557.001 | Medium |

## Observed facts versus inference

- **Observed:** module counts, getsystem technique identifiers and service naming, psexec naming, and UAC-bypass registry paths.
- **Inference (medium confidence):**
  - Meterpreter native behaviors are taken from the framework interface and long-standing public documentation, because the C sources live in separate repositories.
  - Procedure grouping by effect class covers modules that cannot each have a distinct rule.

## Revision delta 2026-12-15: `fa68d9cca90702cb1ae86dbae72d53d0738f7a12` to `0cb61395ce76dbc5e286b20308cb152b308c4571`

Static analysis only; a blobless clone was read in a scratch directory, never built or run, no binaries retained. 349 commits (to 2026-12-13). Scope is the victim-side surface already inventoried; the console, RPC and handler infrastructure remain excluded.

Observed source facts:

- **Meterpreter async mode** (new): framework-side commands and TLVs for an async poll interval, jitter, work-hour start and end, a work-day mask, a lease TTL, a target-time query, drain and smart-sync ([packet.rb](https://github.com/rapid7/metasploit-framework/blob/0cb61395ce76dbc5e286b20308cb152b308c4571/lib/rex/post/meterpreter/packet.rb), [core_ids.rb](https://github.com/rapid7/metasploit-framework/blob/0cb61395ce76dbc5e286b20308cb152b308c4571/lib/rex/post/meterpreter/core_ids.rb), [async_window.rb](https://github.com/rapid7/metasploit-framework/blob/0cb61395ce76dbc5e286b20308cb152b308c4571/lib/rex/post/meterpreter/async_window.rb)). The implant side lives in the separately excluded `metasploit-payloads` repository (MSF-DR-01), so the exact native behavior is inferred.
- One new post module, `modules/post/osx/gather/terminal_save_state.rb`, parses macOS Terminal saved-state files; it is a local file-read and parse (effect class of MSF-P09).
- 10 new exploit modules and 7 new auxiliary modules (remote HTTP, Linux HTTP, SNMP and similar): remote target-effect classes MSF-P12 and MSF-P13; no new effect class was identified from module names and headers, and individual remote modules are not inventoried one by one in this repository's class-level inventory.
- Fetch-command changes honor certificate-check options for curl, wget and certutil payload delivery, and stager error-handling fixes; no new host-observable command shape beyond existing fetch payloads (MSF-P02).

Inference (medium confidence): the only new host-visible behavior is C2 timing: long, jittered poll intervals bounded to work hours and days, which falls outside the one-hour recurrence threshold of `msf_recurrent_unsigned_egress`. New procedure MSF-P15.

| ID | Procedure | Ordered behavior | Telemetry | ATT&CK | Confidence |
| --- | --- | --- | --- | --- | --- |
| MSF-P15 | Meterpreter async windowed polling | Session polls the handler at a configured interval with jitter, only inside a work-hour and work-day window, optionally with a lease | Process-attributed outbound connections spread across hours; long silence outside the window | T1029, T1071 | Medium (implant behavior inferred from framework protocol) |

## Revision delta 2026-12-16: `0cb61395ce76dbc5e286b20308cb152b308c4571` to `28f86946d0f7c426c2388eabc6a9395c5cc947ad`

Observed (56 commits): one new remote exploit (`exploits/linux/http/control_web_panel_filemanager2_cmd_exec`, command injection in a web application, existing remote-exploit effect class), three `auxiliary/scanner/garak/*` modules and a plugin (operator-side network probes of LLM services, existing scanner effect class), and parser or robustness fixes in DNS cache, SIP, Kademlia, RMI and Git-LFS helpers. No payload or Meterpreter change. Inference: no new procedure; existing coverage groups these by effect class.
