# Public-rule comparison: nukerat_screen_or_keyboard_capture_then_egress

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_screen_or_keyboard_capture_then_egress.yaral`
- Internal SHA-256: `69ae790910ab69bb27193c0eed0c74b75bd6b19718eff22edbde2f89549ee756`
- Internal SHA-256 before this comparison (v2, reviewed): `e4b45b46063641e0ef8de1d1d2c3b41414f9af9b69b29a407ff5586e7b9332ec`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/collection_posh_keylogger.toml`](../../../public-rules/snapshots/elastic-security/b23000882c2ffdcb0e8a0d30538bceb23058fc1d/rules/windows/collection_posh_keylogger.toml) (Elastic Keylogging via PowerShell script-block text (KQL; `GetAsyncKeyState`, `SetWindowsHookEx` terms)); source `elastic-security`, commit `b23000882c2ffdcb0e8a0d30538bceb23058fc1d`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `686eaa212dd1b74eadd6a7e66859ddb7002b170a92491969463391f9ebd44830`
- Scope mapping rationale: Both address keystroke collection (T1056.001). The public rule needs PowerShell script blocks; NukeRat's keylogger is native (`keystate` hook, `boardstate` polling).
- Procedures: NR-P17,NR-P18

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Hook-based keylogger (`SetWindowsHookExW` WH_KEYBOARD_LL) (NR-P17) | covered if EDR reports hook installation | covered only inside PowerShell | hook installation by network-active unverified process - moderate | egress | ours_stronger | `keylogger/keystate.nim` L34 |
| Polling keylogger (`GetAsyncKeyState`) | not covered (no event) | covered only inside PowerShell | none - no native event | none | public_stronger for PowerShell, different_scope for NukeRat | `keylogger/boardstate.nim` L26 |
| Screen capture (NR-P18) | covered (SCREEN_CAPTURE) | not covered | capture event - moderate | egress | ours_stronger | `screenshots.nim` L63-97 |
| Exfiltration of collected data | covered (egress join) | not covered | outbound connection - weak alone | none | ours_stronger | `keylogger/shared.nim` L67-86 |
| Cleanup (stop commands) | not covered | not covered | none | none | insufficient_evidence | `keylogger/core.nim` L66-69 |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: polling API calls natively.
- Missing from public rule: none.
- Missing from both: stop and cleanup.

## Detection edge cases and blind spots

- EDR hook telemetry is vendor-specific and may be absent.
- Polling needs API-call telemetry that few sensors collect.
- Screen-sharing and accessibility tools overlap.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Keyboard hook or screen capture then egress | moderate | ours | collection effect, vendor-dependent | remote-support and hotkey tools |
| PowerShell script-block API terms | moderate | public | specific text, PowerShell only | admin scripts |

## Public-rule weaknesses

- PowerShell only; blind to native implants.

## Internal-rule weaknesses

- No polling branch; vendor-dependent events.

## Decision trail

- Candidate improvement: Keyboard-state polling burst by a network-active process (vendor API-call telemetry). The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P17, NR-P18 and NR-DR-10.
- Decision: `reject`.
- Reason:
  - The public branch needs script-block text that NukeRat never produces.
  - A native polling branch needs per-call API telemetry that is not a standard source, so the gap remains an `accepted_gap`.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: PowerShell keyloggers. Internal: native hook, polling and screen capture. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Keyboard-state polling burst by a network-active process (vendor API-call telemetry).
- Required telemetry: EDR API-call events normalized as product event type API_CALL with additional.fields api_name, plus process-attributed NETWORK_CONNECTION.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_keyboard_state_polling_burst {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $a.metadata.product_event_type = "API_CALL"
    $a.additional.fields["api_name"] = "GetAsyncKeyState"
    $a.principal.hostname = $host
    $a.principal.process.product_specific_process_id = $pid

    $n.metadata.event_type = "NETWORK_CONNECTION"
    $n.network.direction = "OUTBOUND"
    $n.principal.hostname = $host
    $n.principal.process.product_specific_process_id = $pid
  match:
    $host, $pid over 10m
  outcome:
    $calls = count($a.metadata.id)
  condition:
    $a and $n and $calls >= 500
}
```

It addresses the polling gap only where an EDR exports API calls; rejected as unverifiable.
