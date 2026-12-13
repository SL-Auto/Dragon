# Public-rule comparison: msf_hidden_encoded_powershell

## Identity and independence gate

- Internal tool: `metasploit-framework` (revision `fa68d9cca90702cb1ae86dbae72d53d0738f7a12`)
- Internal canonical rule: `detections/metasploit-framework/yaral/msf_hidden_encoded_powershell.yaral`
- Internal SHA-256: `26031f7f8bc3a1075f64c7cd866fff2345d8f9c40ae0b7c239d185c6bf294a6b`
- Internal review completed before public comparison: `yes` (`reviews/metasploit-framework/detection-review.md`, MSF-DR-01 to MSF-DR-07)
- Public candidate: [`public-rules/snapshots/splunk-security-content/21509485465aaed2cfa4604e3d2ab5ee52975f0a/detections/endpoint/powershell_load_module_in_meterpreter.yml`](../../snapshots/splunk-security-content/21509485465aaed2cfa4604e3d2ab5ee52975f0a/detections/endpoint/powershell_load_module_in_meterpreter.yml) - SHA-256 `9f88272f991e447839e2902ae8e8591be235549c663db3b8e1edc18441b65ab8`
- Scope mapping rationale: Both concern PowerShell used by Metasploit (T1059.001). The public rule detects the Meterpreter PowerShell extension's class names in script-block logs; ours detects hidden or encoded PowerShell adapters.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion |
| --- | --- | --- | --- | --- | --- |
| Hidden or encoded PowerShell adapter launch | covered | not covered | command-line options - moderate | exploited-parent rule - moderate | ours_stronger |
| Meterpreter PowerShell extension running in session | not covered before this comparison | covered | compiled class names - strong | new rule | public_stronger |

## Missing detection branches

- The PowerShell extension was uncovered (MSF-DR-09).

## Detection edge cases and blind spots

- Script-block logging must be enabled.

## Signal-quality assessment

- Public: class names - strong.
- Ours: option combination - moderate.

## Public-rule weaknesses

- Different procedure branch.

## Internal-rule weaknesses

- Missed the extension.

## Decision trail

- Candidate improvement: independently implement the branch named in the proposal; no public predicate is copied.
- Independent verification (2026-11-21): checked against `reports/metasploit-framework/source-analysis.md`, `telemetry/metasploit-framework.md` and `reviews/metasploit-framework/detection-review.md`.
- Decision: `modify`.
- Reason: the branch is real; the adopted rule diverges from the proposal as follows:
  - The extension branch is adopted as `msf_meterpreter_powershell_extension_classes` with a single anchored class-name regex (MSF-DR-09).
- Canonical result: `detections/metasploit-framework/yaral/msf_meterpreter_powershell_extension_classes.yaral`, SHA-256 `e4ccc2cee0856512c60042afb9ea714519571fe333ea8e0ea1932d6273a73d4a`.
- Regeneration: new canonical rule; regenerated in the same run: detection review, coverage, `telemetry/metasploit-framework.md`, `telemetry/MASTER.md` counts, translations, dependency and manifest hashes, and this re-comparison.

## Unmatched scope

None. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `new_rule`
- Addresses branches: Meterpreter PowerShell extension class names.
- Required telemetry: PowerShell 4104 script-block logging.
- Validation status: `unvalidated_proposal`

```yaral
rule msf_powershell_extension_classes {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    procedure_ids = "MSF-P03"
    source_comparison = "unvalidated_proposal"
  events:
    $e.metadata.product_event_type = "4104"
    re.regex($e.additional.fields["ScriptBlockText"], `MSF\.Powershell`)
  condition:
    $e
}
```

## Re-comparison against revised canonical rule

- The adopted rule was re-run against the branch matrix above on 2026-11-21. It closes the targeted branch within declared telemetry; the residual limits are in `reviews/metasploit-framework/detection-review.md`.
- Final adopted YARA-L (canonical, `experimental` / `needs_validation`):

```yaral
rule msf_meterpreter_powershell_extension_classes {
  meta:
    author = "Detection Research Agent"
    description = "Detects PowerShell script blocks referencing the Meterpreter PowerShell extension classes (MSF.Powershell, MSF.Powershell.Meterpreter and its Kiwi and Transport namespaces), logged when the extension runs PowerShell inside a session."
    date = "2026-11-21"
    status = "experimental"
    severity = "HIGH"
    severity_rationale = "The class names are compiled into the extension and appear only when it is loaded."
    procedure_ids = "MSF-P03,MSF-P05,MSF-P09"
    log_source_prerequisites = "PowerShell script-block logging (Event 4104) normalized with ScriptBlockText in additional.fields['ScriptBlockText'] and host."
    false_positives = "Security research and authorized testing."
    references = "reports/metasploit-framework/source-analysis.md#procedure-analysis; public-rules/comparisons/metasploit-framework/msf_hidden_encoded_powershell.md; reviews/metasploit-framework/detection-review.md#msf-dr-09"
    validation_status = "needs_validation"
    validation_method = "Replay sanitized 4104 records containing the class names."
    review_status = "reviewed_with_gaps"
    review_reference = "reviews/metasploit-framework/detection-review.md"
  events:
    $e.metadata.product_event_type = "4104"
    re.regex($e.additional.fields["ScriptBlockText"], `MSF\.Powershell(\.Meterpreter)?`)
    $e.principal.hostname = $host
  match:
    $host over 1h
  outcome:
    $users = array_distinct($e.principal.user.userid)
  condition:
    $e
}
```
