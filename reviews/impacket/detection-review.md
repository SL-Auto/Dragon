# Impacket adversarial detection-logic review

## Review scope

- Rules: one rule per file under `detections/impacket/yaral/`
- Coverage: IMP-01 through IMP-22 at pinned revision `c23b3d55bc846a2460a459437601a94bfd25a269`
- Date/reviewer: 2026-08-15, Detection Research Agent
- Method: traced each event branch, join, threshold, mutable value and source dependency against the report; revised rules in the same run.

## Overall assessment

- Decision: `acceptable_experimental`
- Residual risk: high. These are telemetry hypotheses, not tool-identity rules or production-ready detections.
- Blockers: none in detection logic. IMP-17 and enumerated source files remain explicit source-coverage blockers rather than hidden assumptions.
- Re-review result: every observable family has a rule; offline-only IMP-12/20 are `not_observable`; exact Exchange behavior IMP-17 is `blocked_source`.

## Findings

### REVIEW-001 — Tool names are neither required nor sufficient

- Severity: `high`
- Affected: all rules
- Assumption challenged: Impacket can be identified by executable or default artifact names.
- Gap or failure mode: library reuse and renaming remove names; legitimate tools share protocols.
- Defensive impact: name rules miss activity and over-attribute common administration.
- Resolution: `fixed`
- Change: rules use service/task/WMI/directory/Kerberos/SMB/RPC effects and state that matches identify procedures, not Impacket.

### REVIEW-002 — Correlations can join unrelated events

- Severity: `high`
- Affected: service, relay, privilege-path rules
- Assumption challenged: time proximity proves causality.
- Gap or failure mode: busy DCs/servers, NAT and shared accounts create collisions.
- Defensive impact: false positives and attribution error.
- Resolution: `compensating_signal`
- Change: service joins require host and user; relay requires same user but different source; privilege joins require user. Best remaining compensator is logon ID, source/destination and object enrichment where tenant mappings support them.

### REVIEW-003 — Mandatory cleanup/output causes misses

- Severity: `high`
- Affected: service, WMI and task execution
- Assumption challenged: output files and successful cleanup always occur and arrive in order.
- Gap or failure mode: outputless operation, failed deletion and delayed ingestion.
- Defensive impact: false negatives.
- Resolution: `fixed`
- Change: WMI no longer requires a shell child or SMB output; tasks require registration/run but not deletion; service control has an authentication/effect rule independent of command text.

### REVIEW-004 — Parser field placement is unvalidated

- Severity: `high`
- Affected: LDAP filter, AD attribute, service path, access description and listener direction expressions
- Assumption challenged: every Chronicle parser populates the chosen UDM fields consistently.
- Gap or failure mode: vendor/version/parser changes move or omit raw values.
- Defensive impact: silent false negatives.
- Resolution: `accepted_gap`
- Change: prerequisites now name required raw semantics; rules remain `needs_validation`. This cannot be resolved without tenant telemetry. Validate alternate UDM locations before deployment.

### REVIEW-005 — Thresholds are environment-sensitive

- Severity: `medium`
- Affected: RPC discovery, Kerberos and service-authentication rules
- Assumption challenged: fixed counts separate normal from suspicious activity.
- Gap or failure mode: scanners exceed thresholds; low-and-slow activity remains below them.
- Defensive impact: false positives and negatives.
- Resolution: `compensating_signal`
- Change: thresholds are scoped by source/target/user and short windows. Recommended compensators are peer-group baselines, first-seen source/service and downstream effect correlation.

### REVIEW-006 — Optional telemetry is not universal

- Severity: `high`
- Affected: IMP-01/05/06/08/09/13/14/16/19/21
- Assumption challenged: object SACLs, LDAP 1644, RPC decoding, Sysmon WMI, raw-socket and application audit exist everywhere.
- Gap or failure mode: disabled channels make procedures unobservable.
- Defensive impact: coverage exists in code but not operationally.
- Resolution: `accepted_gap`
- Change: every rule declares prerequisites; coverage is conditional. Best compensators are EDR plus NDR, DC audit and application logs. Deployment must suppress rules whose prerequisites are absent rather than interpreting no alerts as no activity.

### REVIEW-007 — Broad security effects create benign overlap

- Severity: `medium`
- Affected: identity changes, Terminal Services, registry, WMI, SMB and SQL rules
- Assumption challenged: an effect is malicious by itself.
- Gap or failure mode: IAM, backup, deployment, monitoring and helpdesk use the same primitives.
- Defensive impact: alert fatigue.
- Resolution: `compensating_signal`
- Change: false-positive classes are explicit; no broad product/account exclusion was added. Tune using approved source, change window, signer/process ancestry and asset role, while retaining raw high-risk events.

### REVIEW-008 — Blocked source cannot be inferred into exact logic

- Severity: `high`
- Affected: IMP-17 and blocked branches in IMP-05/07/08/11/13/19/20/21/22
- Assumption challenged: readable neighboring code proves inaccessible implementation detail.
- Gap or failure mode: hidden branches may have materially different effects.
- Defensive impact: overstated completeness.
- Resolution: `fixed`
- Change: IMP-17 is `blocked_source`; other families cite only effects established by readable callers/helpers and retain blocked-path accounting. No endpoint protection bypass occurred.

## Implemented improvements and re-review

- Expanded four remote-execution rules to 19 observable procedure families.
- Removed shell-child dependence from WMI coverage and cleanup dependence from task coverage.
- Added separate service-effect correlation so command-line truncation does not eliminate all coverage.
- Added conditional coverage for SMB secrets, directory changes/searches, Kerberos, registry, RPC, service authentication, Terminal Services, packet capture and relay.
- Preserved offline-only procedures as `not_observable` and inaccessible Exchange behavior as `blocked_source`.
- Re-reviewed all conditions: no mutable tool filename is required; no broad allowlist suppresses signals; all multi-event rules use at least one contextual join; all rules remain experimental and need tenant validation.

## 2026-11-21 delta review — three rules added 2026-08-16, plus repository-wide ID anchoring

Scope:

- `impacket_ntlm_relay_with_privileged_effect`, `impacket_terminal_services_session_control_by_other_actor` and `impacket_wmi_activity_operational_class_signal`. They carried review metadata, but no finding existed for them.
- Base rules sharing REVIEW-009.

### REVIEW-009 — unanchored short event-ID alternations

- Severity: `high`
- Rules:
  - Base rules: `impacket_terminal_services_control`, `impacket_remote_registry_activity`, `impacket_wmi_subscription_change`, `impacket_rapid_scheduled_task_create_and_run`.
  - Compensating rule: `impacket_terminal_services_session_control_by_other_actor`.
- Gap or failure mode: patterns such as `/(4778|4779|23|24|25)/`, `/(4657|12|13|14|7036)/`, `/(19|20|21|5861)/` and `/(100|200)/` match any ID containing those digits. That includes 4625 (failed logon), 4723 (password change), 4720 (account created), 1102 (log cleared) and 5140 (share access). The result was false-positive storms and wrong semantics.
- Resolution: `fixed`. Every alternation is anchored `^(...)$`. The same defect was fixed in BloodHound (BH-DR-26). A repository-wide search now finds no remaining unanchored short-ID alternation.

### REVIEW-010 — relay rule matched any logon followed by administration

- Severity: `high`
- Rule: `impacket_ntlm_relay_with_privileged_effect`
- Gap or failure mode:
  - With no authentication-package or logon-type constraint, any network logon followed by a service, account or AD change by the same user on that host matched. That is ordinary administration, under a CRITICAL rule.
  - 4776 is credential validation logged on the DC, so its host is the validating DC, not the relay target, and it joined on the wrong host.
  - The order of events was not enforced.
- Resolution: `fixed`. The rule requires 4624 LogonType 3 with AuthenticationPackageName `NTLM`, drops 4776, anchors the effect IDs, and requires authentication before effect. Source IPs are kept as an outcome. Relay origin is still established by the base `impacket_cross_source_ntlm_relay`.

### REVIEW-011 — actor identity rarely present in session events

- Severity: `medium`
- Rule: `impacket_terminal_services_session_control_by_other_actor`
- Gap or failure mode: 4778/4779 and LocalSessionManager 23/24/25 natively record the session user. The acting user who issued a connect, disconnect or logoff against another session is normally absent. Placeholder inequality also let empty identities count as "different".
- Resolution:
  - `fixed`: both identities must be non-empty and are compared field to field; results aggregate per host.
  - `accepted_gap`: native logs do not carry the acting identity; only EDR- or RPC-enriched sources satisfy this rule. Compensating signal: base `impacket_terminal_services_control`.

### REVIEW-012 — WMI-Activity does not log successful method execution

- Severity: `medium`
- Rule: `impacket_wmi_activity_operational_class_signal`
- Gap or failure mode: WMI-Activity Operational records provider loads (5857), operation errors (5858) and subscriptions (5860/5861). It does not record successful `Win32_Process.Create` calls, so the rule sees mainly failures and subscriptions.
- Resolution:
  - `fixed`: IDs are anchored and results aggregate per host.
  - `accepted_gap`: the limit is inherent to the provider. Compensating signal: `impacket_remote_wmi_activity` (WmiPrvSE process lineage and network context).

### Re-review

All three rules and the four anchored base rules were re-traced:

- No blocker remains.
- No unanchored short-ID alternation remains.
- Sequences are ordered.
- Accepted gaps name compensating rules.

## 2026-11-21 delta review — comparison backlog resolution

Five `public-rules/comparisons/impacket/*.md` trails still read `deferred_pending_rule_improvement_run`. Three had already been acted on: `impacket_ntlm_relay_with_privileged_effect`, `impacket_terminal_services_session_control_by_other_actor` and `impacket_wmi_activity_operational_class_signal` were reviewed above as REVIEW-010 to REVIEW-012. The other two exposed the findings below.

### REVIEW-013 — the 2026-08-16 split dropped the replication branch

- Severity: `blocker` (resolved in this run)
- Rule: `impacket_sensitive_file_or_replication_access` (IMP-13).
- Gap or failure mode:
  - The 2026-08-16 split adopted the comparison's position that replication rights and credential-store file access are different signals.
  - It removed 4662 from the rule but created no replication rule.
  - Replication-based secret retrieval (`secretsdump.py`, report row IMP-13: "4662 replication GUID") therefore had no Impacket detection, while the rule name and coverage ledger still claimed it.
- Resolution: `fixed`. New `impacket_directory_replication_rights_use`:
  - DC 4662 with the Get-Changes, Get-Changes-All or Get-Changes-In-Filtered-Set GUIDs or names.
  - An approved-replication-principal enrichment that fails open (`!= true`).
  - Aggregation per actor over 10m.
  - No account-name exclusions: excluding `$` accounts would miss replication through a compromised machine account.
  - IMP-13 now lists both rules, and the file rule's telemetry row no longer claims 4662.

### REVIEW-014 — privilege-path rule cannot prove the changed object is used

- Severity: `high`
- Rule: `impacket_privilege_path_effects` (IMP-22). The proposal is rejected; the gap it names is closed by a new rule.
- Assumption challenged: that a directory change and a later Kerberos request by the same `principal.user.userid` capture the delegation path.
- Gap or failure mode:
  - In the resource-based delegation chain (`addcomputer.py`, `rbcd.py`, `getST.py`), the tickets are requested by the newly created machine account, not by the actor who made the change, so the base same-user join does not link the steps.
  - The proposal kept the same join and replaced the concrete 4768/4769 leg with a generic `STATUS_UPDATE` event carrying a `sensitive_effect` label that no provider emits. It also added strict ordering.
- Resolution: `compensating_signal`. New `impacket_new_machine_account_s4u`:
  - 4741 (new computer account) followed within one hour by 4769 where the same account is the requester, with S4U context (description, `delegation_flow` or `TransmittedServices`).
  - Ordering is kept, because creation must precede use and both events are DC-logged.
  - An ordinary domain join (4741 followed by plain 4768/4769) does not match.
  - The base rule is unchanged.

### Re-review

- REVIEW-013 is resolved in this run, so no blocker remains open.
- Both new rules have native translations in `scripts/native_translations/specs_ri.py`.
- `telemetry/MASTER.md` gained a Security 4741 row.

### REVIEW-015 — regex comparison on the integer port field

- Severity: `high`
- Rules: `impacket_remote_rpc_discovery` (`/(135|445)/`) and `impacket_unusual_protocol_listener` (`/(445|80|443|1433|389|636|25|110|143)/`).
- Gap or failure mode: `target.port` is an integer. A regex comparison against it is not valid YARA-L, so neither rule could match. The same defect existed in BloodHound (BH-DR-30).
- Resolution: `fixed`. Both rules use explicit integer equality alternations. A repository-wide search finds no remaining regex comparison on a port field.

## Required follow-up

- Compile against the tenant YARA-L version and validate every UDM field using positive, negative, missing-event and reordered-event fixtures.
- Establish prerequisite dashboards for DC audit, LDAP 1644, WMI, Task Scheduler, RPC/NDR, registry/object SACL, application and EDR coverage.
- Tune thresholds by asset role and peer group; test concurrent benign activity for accidental joins.
- Have an authorized analyst independently review endpoint-protection-blocked source without changing controls, then revisit IMP-17 and affected branch accounting.

## 2026-12-15 delta review (`c23b3d5` to `ae0c07c`)

### REVIEW-016 — shadow-credentials write had no rule (existing gap exposed by the delta)

- Severity: `high`. `impacket_ad_authorization_change` matches 5136 only for nTSecurityDescriptor, RBCD and dMSA attributes, so msDS-KeyCredentialLink writes (core of the ntlmrelayx shadow-credentials attack and the new backup/clear option) were not detected. Resolution: new `impacket_key_credential_link_write` (HIGH), kept separate because the signal is the effect itself, unlike the broader authorization rule.
- Challenge: the writer-prefix exclusion (`MSOL_`, `AAD_`, `SYNC_`) trusts account names, which are mutable; an attacker using a relayed account with such a prefix is missed. Resolution: `accepted_gap`; the prefix list is narrow and each excluded writer should instead be baselined by account SID (compensating signal: 4768 PreAuthType 16 from the target afterward, covered by REVIEW-017).
- Challenge: value truncation and SACL absence mean no 5136 event; accepted_gap (no compensating event on the DC without the SACL).

### REVIEW-017 — PKINIT after certificate issue join assumptions

- Severity: `medium`. The rule joins CA 4887 and DC 4768 on serial number. Failure modes: serial formatting differs between events (byte order, hex case), older DCs omit certificate fields, and CAs and DCs may be collected with different delays beyond the 10 minute window. A certificate used only after more than 10 minutes (low-and-slow) is missed. Resolution: window left at 10m to bound benign overlap; `accepted_gap` for low-and-slow, documented compensating signal is `impacket_key_credential_link_write` and the relay rules for the issuance side.
- Challenge: auto-enrolled smart-card and Windows Hello certificates produce the same sequence; severity held at MEDIUM and no benign exclusion was added because exclusions on template name would be mutable.

### REVIEW-018 — FSRVP pipe plus VSS event

- Severity: `medium`. FSRVP requires a File Server VSS Agent service on the target; the pipe may not exist on workstations, so absence of the pipe event is expected there. Joining 5145 and VSS 8222 on host over 5 minutes cannot prove the requestor is the same actor; backup systems also call FSRVP. Resolution: MEDIUM severity, `accepted_gap` for identity continuity (8222 does not carry the remote caller).
- IMP-26 (CAPR) and IMP-27 (LDAP Schannel) are `not_observable` for the reasons in the report; no rule can distinguish them without opnum-level RPC telemetry.

### Re-review

All three rules use only fields already established elsewhere in this ruleset (5136 attribute labels, 4768 additional fields, 5145 resource name). `impacket_pkinit_after_certificate_issue` was revised once during review: the first draft used a single window without ordering; it now requires issuance before the ticket request. No blocker remains.

### REVIEW-019 — comparison-driven additions (2026-12-15)

- Public Elastic shadow-credentials logic excludes `msDS-Device` object writes (device registration). Verified benign source: WHfB and device registration write the attribute on device objects routinely. Modified `impacket_key_credential_link_write` to exclude that object class; new blind spot recorded (`accepted_gap`: key writes on device objects are not alerted). Re-review: no other change.
- FSRVP `IsPathSupported` exists in the pinned library (`fsrvp.py`), so a pipe-only branch that never creates a shadow copy is real; `impacket_fsrvp_shadow_copy_pipe_access` cannot see it. New `impacket_fsrvp_pipe_access_by_unexpected_source` (LOW, pipe access only). Challenge: it cannot name an unexpected source without an allowlist, so it is an inventory signal; documented rather than hidden.
- `--altname` is supported for ADCS relay (not CES) in `examples/ntlmrelayx.py`, so a SAN/requester mismatch branch is real and the PKINIT sequence rule misses it when the certificate is used later. New `impacket_adcs_san_differs_from_requester` (HIGH). Challenges: only UPN SANs are compared (DNS and SID-extension variants are `accepted_gap`); the regex capture assumes the Attributes string layout of the 4887 event; NDES/Intune connectors will fire. Re-review: ordering and exclusions unchanged.

### IMP-DR-delta-2 (2026-12-16)

- `low`: upstream delta reviewed (see report); no new procedure, rule, telemetry or translation change required. `no_change_needed`.
