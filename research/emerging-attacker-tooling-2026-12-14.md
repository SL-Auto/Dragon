# Emerging attacker tooling - 2026-12-14

Accessed 2026-12-14. Untrusted web content; no code, binary, sample, or repository was acquired.

## Reviewed

- **PerfectPioneer RAT and KUKURAT** - Unit 42, "QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments", published 2026-11-16: https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/ . Actor TGR-STA-0049. Not previously recorded in `research/`.
  - Endpoint-execution evidence (source fact): PerfectPioneer (Go) launched from a web shell, DLL side-loading with in-memory shellcode, decoy installers; KUKURAT (C++, modular) with named-pipe watchdog `WINDOW_SEC_WATCHDOG`, HKCU Chrome BrowserCrashRecovery registry writes, and a PsExec-named service module with `\\.\pipe\PSEXEC`.
  - C2: HTTP/3 over QUIC (UDP 443) with HTTP/2 fallback; `/agent/register|heartbeat|tasks|result` paths.
  - Source: none public; only IOCs/hashes. Registered as `blocked_source`.
  - Caveat: part of the page was read through a summary, so persistence and LSASS-dump details are unverified.
- **Backdoor.Mistic (MLTBackdoor)** - Symantec, published 2026-06-24: https://www.security.com/threat-intelligence/new-mistic-backdoor-modelorat . Predates the research boundary; not registered.
- **CISA 2026-12-01 bulletin on agentic offensive frameworks** - orchestration/control-plane; excluded by the eligibility gate. cisa.gov returned HTTP 403 to automated fetches, so its advisories remain unread.
