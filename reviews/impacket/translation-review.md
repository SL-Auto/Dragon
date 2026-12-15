# Impacket translation review

- Canonical rules: 25 YARA-L rules under `detections/impacket/yaral/`.
- Secondary drafts reviewed: 125 files; 25 each in SPL, KQL, SQL, Elastic EQL, and Sigma.
- Parity: complete by basename and source linkage.
- Fidelity: generator drafts are `partial`; the three rules in the 2026-11-21 exceptions are `high` or `partial` as listed. None claim equivalence or validation.
- Shared backend limitations: `schemas/splunk-cim.yml`, `schemas/sentinel-asim.yml`, `schemas/normalized-sql.yml`, `schemas/elastic-ecs.yml`, and `schemas/sigma.yml`.
- Tool-specific exceptions: blocked-source constraints remain inherited from the canonical analysis; other exceptions are recorded per rule in `fidelity` and `assumptions_and_gaps`.
- Required follow-up: map the declared schema for each backend, implement the canonical logic natively, compile, and test positive, negative, reordered, missing-event, and boundary-window fixtures before use.

## 2026-11-21 exceptions — three rules and four anchored base rules

- Native translations for `impacket_ntlm_relay_with_privileged_effect`:
  - **KQL and SQL** (`high`): exact ordered joins on target host and acting user, with per-leg key aliasing.
  - **EQL** (`high`): native sequence.
  - **Sigma** (`high`): `temporal_ordered` with aliases.
  - **SPL** (`partial`): `stats` correlation compares the first and last leg times per key, which is weaker than per-pair ordering.
- `impacket_terminal_services_session_control_by_other_actor`:
  - **SPL, KQL and SQL** express the field-to-field inequality natively.
  - **Sigma** is `partial`: it cannot compare two fields.
  - **EQL** is `partial`: it cannot aggregate.
- `impacket_wmi_activity_operational_class_signal`: SPL, KQL, SQL and Sigma are `high`; EQL is `partial`.
- Four base rules received the anchoring fix (REVIEW-009) and were regenerated with `scripts/translate-yaral.ps1`, remaining `partial` drafts: `impacket_terminal_services_control`, `impacket_remote_registry_activity`, `impacket_wmi_subscription_change` and `impacket_rapid_scheduled_task_create_and_run`.

## 2026-11-21 exceptions — comparison backlog resolution

- `impacket_directory_replication_rights_use` (single-event aggregation) and `impacket_new_machine_account_s4u` (ordered two-event sequence on the new account) are rendered natively (`scripts/native_translations/specs_ri.py`).
  - **Replication rule:** SPL, KQL, SQL and Sigma `high`; EQL `partial`.
  - **Sequence rule:** KQL, SQL, EQL and Sigma `high`; SPL `partial`, because the `stats` correlation compares the earliest first-leg time with the latest second-leg time rather than per pair.
- The generator drafts for `impacket_rapid_scheduled_task_create_and_run`, `impacket_remote_rpc_discovery` and `impacket_unusual_protocol_listener` were regenerated. The first previously emitted a wildcard event list, because the generator did not strip `^`/`$` from anchored alternations; that is now fixed in `scripts/translate-yaral.ps1`. The other two follow the port-equality fix (REVIEW-015).

## 2026-12-15 additions

Five new rules (`impacket_key_credential_link_write`, `impacket_pkinit_after_certificate_issue`, `impacket_fsrvp_shadow_copy_pipe_access`, `impacket_fsrvp_pipe_access_by_unexpected_source`, `impacket_adcs_san_differs_from_requester`) have generator-produced SPL, KQL, SQL, EQL and Sigma drafts with `fidelity: partial`. Exceptions: the serial-join in the PKINIT rule, the ordered pipe-then-VSS sequence and the `re.capture` identity comparison in the SAN rule are not expressed by the generator's candidate-retrieval output; each target needs a hand-written join or extraction.
