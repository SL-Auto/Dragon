# Metasploit Framework translation review

- Canonical rules: 20 YARA-L rules under `detections/metasploit-framework/yaral/`.
- Secondary drafts reviewed: 100 files; 20 each in SPL, KQL, SQL, Elastic EQL and Sigma.
- Parity: complete by basename and `source_yaral` linkage.
- Shared backend limitations: `schemas/splunk-cim.yml`, `schemas/sentinel-asim.yml`, `schemas/normalized-sql.yml`, `schemas/elastic-ecs.yml` and `schemas/sigma.yml`.
- None of the drafts claims equivalence or validation.

## Exceptions

- **All drafts are generator candidate retrieval (`scripts/translate-yaral.ps1`), `partial`.** They select the participating event types only.
- **Not expressed in the drafts:**
  - command-line, registry and service-name regexes
  - joins on host and process ID
  - ordering
  - distinct counts and the fan-out conditions
- **Required before use:** a native per-backend implementation. Single-event rules (service, process, registry and 4104) are the simplest candidates for native specs in a later pass.
