# Public-rule comparison: msf_getsystem_named_pipe_service

## Identity and independence gate

- Internal tool: `metasploit-framework` (revision `fa68d9cca90702cb1ae86dbae72d53d0738f7a12`)
- Internal canonical rule: `detections/metasploit-framework/yaral/msf_getsystem_named_pipe_service.yaral`
- Internal SHA-256: `1681b2e8f620028bbef62055447e61accf5c4c1a7d21fdec30194b34b1d5b05f`
- Internal review completed before public comparison: `yes` (`reviews/metasploit-framework/detection-review.md`, MSF-DR-01 to MSF-DR-07)
- Public candidate: [`public-rules/snapshots/elastic-security/9d792a8f6731542935156db61eaba88bf337e819/rules/windows/privilege_escalation_named_pipe_impersonation.toml`](../../snapshots/elastic-security/9d792a8f6731542935156db61eaba88bf337e819/rules/windows/privilege_escalation_named_pipe_impersonation.toml) - SHA-256 `e852ff5df2d0c00aed2fc8748923292a6318f73fc92ba23e924c76486f8028a1`
- Public candidate: [`public-rules/snapshots/splunk-security-content/21509485465aaed2cfa4604e3d2ab5ee52975f0a/detections/endpoint/cmd_echo_pipe___escalation.yml`](../../snapshots/splunk-security-content/21509485465aaed2cfa4604e3d2ab5ee52975f0a/detections/endpoint/cmd_echo_pipe___escalation.yml) - SHA-256 `d25d3d83e08cd4839b0737e3458ec00a0817ae889949123d9ae2cc9a2d5bb0ef`
- Scope mapping rationale: All detect Meterpreter getsystem named-pipe impersonation (T1134.001). The public rules match the cmd or PowerShell process that echoes into a pipe; ours matched the service installation.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion |
| --- | --- | --- | --- | --- | --- |
| Service installed with a pipe-echo image path | covered | not covered | 7045/4697 image path - strong | process rule - strong | ours_stronger |
| cmd or PowerShell process echoing into a local pipe | not covered before this comparison | covered | process command line - strong | new rule | public_stronger |
| Pipe impersonation through RPCSS, Print Spooler or EFS coercion (techniques 4-6) | not covered by either | not covered | none | LSASS and interpreter rules - moderate | insufficient_evidence |

## Missing detection branches

- The process branch was missing where service logging is absent (MSF-DR-08).
- Coercion-based techniques have no pipe-echo command.

## Detection edge cases and blind spots

- Service-event collection gaps.

## Signal-quality assessment

- Both: implementation constant - strong.

## Public-rule weaknesses

- The Splunk rule's echo-and-pipe substring match is loose.

## Internal-rule weaknesses

- Required service telemetry.

## Decision trail

- Candidate improvement: independently implement the branch named in the proposal; no public predicate is copied.
- Independent verification (2026-11-21): checked against `reports/metasploit-framework/source-analysis.md`, `telemetry/metasploit-framework.md` and `reviews/metasploit-framework/detection-review.md`.
- Decision: `modify`.
- Reason: the branch is real; the adopted rule diverges from the proposal as follows:
  - The process branch is adopted as `msf_getsystem_pipe_echo_process`, with an anchored redirection-to-pipe regex instead of the loose substring match (MSF-DR-08).
- Canonical result: `detections/metasploit-framework/yaral/msf_getsystem_pipe_echo_process.yaral`, SHA-256 `258772c95ccb6bb7c40d815ca119d1bc3d99149137f126871b5048ffaa944562`.
- Regeneration: new canonical rule; regenerated in the same run: detection review, coverage, `telemetry/metasploit-framework.md`, `telemetry/MASTER.md` counts, translations, dependency and manifest hashes, and this re-comparison.

## Unmatched scope

None. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `new_rule`
- Addresses branches: Process creation of the pipe-echo command.
- Required telemetry: Process creation with command line.
- Validation status: `unvalidated_proposal`

```yaral
rule msf_getsystem_echo_pipe_process {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    procedure_ids = "MSF-P04"
    source_comparison = "unvalidated_proposal"
  events:
    $p.metadata.event_type = "PROCESS_LAUNCH"
    re.regex($p.target.process.command_line, `(?i)echo.*pipe`)
  condition:
    $p
}
```

## Re-comparison against revised canonical rule

- The adopted rule was re-run against the branch matrix above on 2026-11-21. It closes the targeted branch within declared telemetry; the residual limits are in `reviews/metasploit-framework/detection-review.md`.
- Final adopted YARA-L (canonical, `experimental` / `needs_validation`):

```yaral
rule msf_getsystem_pipe_echo_process {
  meta:
    author = "Detection Research Agent"
    description = "Detects cmd or PowerShell launched with an echo whose output is redirected into a local named pipe, the process the getsystem service runs; it catches the technique when service-installation logging is missing."
    date = "2026-11-21"
    status = "experimental"
    severity = "HIGH"
    severity_rationale = "Writing to a local pipe through a shell redirection has no routine administrative use and is the core of the named-pipe impersonation technique."
    procedure_ids = "MSF-P04"
    log_source_prerequisites = "PROCESS_LAUNCH telemetry (Sysmon Event ID 1, Security 4688 with command line) with image and command line."
    false_positives = "None expected."
    references = "reports/metasploit-framework/source-analysis.md#procedure-analysis; public-rules/comparisons/metasploit-framework/msf_getsystem_named_pipe_service.md; reviews/metasploit-framework/detection-review.md#msf-dr-08"
    validation_status = "needs_validation"
    validation_method = "Replay sanitized process launches of cmd echo redirected to a pipe path."
    review_status = "reviewed_with_gaps"
    review_reference = "reviews/metasploit-framework/detection-review.md"
  events:
    $p.metadata.event_type = "PROCESS_LAUNCH"
    re.regex($p.target.process.file.full_path, `(?i)\\(cmd|powershell)\.exe$`)
    re.regex($p.target.process.command_line, `(?i)echo\s+\S+\s*>\s*\\\\\.\\pipe\\`)
    $p.principal.hostname = $host
  match:
    $host over 1h
  outcome:
    $command_lines = array_distinct($p.target.process.command_line)
    $parents = array_distinct($p.principal.process.file.full_path)
  condition:
    $p
}
```
