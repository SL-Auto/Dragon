# NukeRat translation review

- Canonical rules: 14 YARA-L rules under `detections/nukerat/yaral/`.
- Secondary drafts reviewed: 70 files; 14 each in SPL, KQL, SQL, Elastic EQL and Sigma.
- Parity: complete by basename and `source_yaral` linkage. Every file records `source_yaral`, `translation_status` and `fidelity`.
- Shared backend limitations: `schemas/splunk-cim.yml`, `schemas/sentinel-asim.yml`, `schemas/normalized-sql.yml`, `schemas/elastic-ecs.yml` and `schemas/sigma.yml`.
- None of the drafts claims equivalence or validation. All are `experimental_needs_backend_mapping_and_validation`.

## Method

All 14 translations are native renders from `scripts/native_translations/specs_nukerat.py` (the shared renderer `translate_lib.py`), not generator candidate retrieval. The spec mirrors each revised YARA-L rule: event legs, join keys, window, ordering and thresholds. Re-run the script when a canonical rule changes.

## Exceptions

- **Ordered two-event correlations (10 rules):** pipe, TCP listener, RWX, RW to RX, child process, remote thread, collection, registry, file and the egress joins. KQL, SQL, EQL and Sigma (`temporal_ordered`) keep the per-pair ordered join and window, so they are `high` where no predicate is dropped (only the pipe rule qualifies; the others carry the signer-predicate exception above). SPL is `partial` because its `stats` correlation compares the earliest first-leg time with the latest second-leg time per key, which is weaker than per-pair ordering.
- **Single-event rules (seclogon, CMSTPLUA, Unix library load):** `high` in SPL, KQL, SQL and Sigma; EQL is `partial` where it cannot express the grouping threshold, which for a count of one is only a convention.
- **Partial in every backend (signer predicate):** every rule that uses the platform-aware predicate (Windows with signature status not VERIFIED, or a default sacrificial host, or a Unix temporary or user-writable path) is `partial` in all five formats (ten rules). The canonical `!= "VERIFIED"` also matches events with no signature status; the translations express the Windows branch as `platform == WINDOWS` and `process_signed == false`, so Windows events with a missing status do not match. Map missing status to false in the normalized layer to restore the canonical behavior. The `platform` column must carry the UDM `principal.platform` value.
- **Partial in every backend (other):**
  - `nukerat_recurrent_unsigned_process_egress`: the distinct active-minute condition (4 or more) is not expressed; only the count of 5 per host, process and destination is.
  - `nukerat_internal_fanout_from_network_process`: only the 10 distinct internal host threshold is expressed; the alternative 10 distinct ports condition needs a second query.
  - `nukerat_network_process_remote_thread_injection`: the canonical source-differs-from-target comparison is a field-to-field predicate no backend here expresses; it must be applied downstream.
- **Join semantics:** the canonical rule joins on a stable process entity ID. Translations use the normalized `process_id` column, which must carry the Sysmon ProcessGuid or EDR entity, not a bare PID. The SPL, KQL and SQL pipe-name join relies on the normalized `pipe_name` column.
- **Vendor-specific events:** EDR memory-protection, hook, screen-capture and module-load translations use placeholder `edr_normalized` Sigma log sources and the assumed event names; tenant mapping is required.
- **Sigma sequences:** a Sigma temporal correlation uses one log source for both legs; the `logsource` records the second leg's category while the first leg is a normalized network event; map the first leg to the tenant's network source when deploying.
