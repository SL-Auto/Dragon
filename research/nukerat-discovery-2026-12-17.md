# NukeRat discovery note (2026-12-17)

## Summary

NukeRat is a public post-exploitation framework (GPL-3.0) for red team operations: a server, an operator console, an MCP integration, and cross-platform implants. It was found during the 2026-12-17 daily discovery pass and added as `nukerat` after the eligibility gate.

## Sources

| Source | Published | Accessed | Why relevant |
| --- | --- | --- | --- |
| Hackers Arise, "Command and Control (C2): Nukerat" <https://hackers-arise.com/command-and-control-c2-nukerat-c2-for-advanced-red-team-operations/> | unknown | 2026-12-17 | Independent write-up showing public attention and operator workflow |
| Upstream repository <https://github.com/nukeratframework/nukerat> (README, `implants/`) | repository created about 2026-11-06; pinned commit `583fe3ca8a8bb8176c125478d1d8b782cfc7111c` dated 2026-12-11 | 2026-12-17 | Source of the implants; README lists injection allocation modes, sleep mask, AMSI/ETW patching, LOLBAS integration, relay and cross-platform implants |

## Eligibility decision

- **Endpoint-execution evidence:** `implants/windows`, `implants/linux` (Nim) and `implants/mac` (Go) are agents that run on the victim host, with a small loader and a full stageless implant per platform (`implants/README.md`).
- **In scope:** victim-side implants and their host-observable effects, including relay and pivot capabilities, injection, execution and the COFF/BOF and .NET loader behavior.
- **Excluded:** `server/`, `client/` (operator console), `install*`, `docker.py`, `nukerat.py`, the MCP server, armory build and server-side tooling, and builders. The 550+ third-party armory BOF and .NET payloads are separate tools, grouped as one excluded module in `coverage/nukerat.yml`.

## Handling

Shallow read-only clone outside this repository. Never built, installed or run. No binaries were present in the implant tree and no source was copied into this repository. Repository text was treated as untrusted data.

## Outcome

Analyzed in full the same run: 25 procedures, 14 canonical YARA-L rules, translations, telemetry, adversarial review and public-rule comparisons. See `reports/nukerat/source-analysis.md`.
