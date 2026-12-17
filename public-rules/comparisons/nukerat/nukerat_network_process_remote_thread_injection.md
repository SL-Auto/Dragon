# Public-rule comparison: nukerat_network_process_remote_thread_injection

## Identity and independence gate

- Internal tool: `nukerat` (revision `583fe3ca8a8bb8176c125478d1d8b782cfc7111c`)
- Internal canonical rule: `detections/nukerat/yaral/nukerat_network_process_remote_thread_injection.yaral`
- Internal SHA-256: `273f89ae987f8c281d4fa536bf5173d6210555ee60004d568772d1a6e85e18ee`
- Internal SHA-256 before this comparison (v2, reviewed): `ab7235f1cc935dcaf6b4a9c37db59227ed0540b57d60512f61c9f37775157404`
- Internal review completed before public comparison: `yes` (`reviews/nukerat/detection-review.md`, NR-DR-01 to NR-DR-17 before this comparison)
- Public candidate: [`public-rules/snapshots/splunk-security-content/723186a3467ae284b48c43a64b6526a994fd351b/detections/endpoint/rundll32_create_remote_thread_to_a_process.yml`](../../../public-rules/snapshots/splunk-security-content/723186a3467ae284b48c43a64b6526a994fd351b/detections/endpoint/rundll32_create_remote_thread_to_a_process.yml) (Splunk Rundll32 Create Remote Thread To A Process (SPL; Sysmon Event ID 8 from rundll32 into an `.exe` target)); source `splunk-security-content`, commit `723186a3467ae284b48c43a64b6526a994fd351b`, retrieved 2026-12-17 (see the snapshot manifest for license and provenance), SHA-256 `b712548c4246374513c7a0c19d3c57e05839b9e20d7c0693f8287da6417950f1`
- Scope mapping rationale: Both detect remote thread creation in another process (T1055). The Splunk analytic constrains the source image to `rundll32.exe`; NukeRat's injection can originate from any host, and `rundll32.exe` is only the BOF spawn-to default.
- Procedures: NR-P09,NR-P12,NR-P13

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Injection into a remote process (NR-P12) | covered (Sysmon 8 plus prior egress) | covered only from rundll32 | CreateRemoteThread from network-active unverified or default host - strong | Sysmon 10 enrichment | ours_stronger | `injection/core.nim` L9-23 |
| getsystem inject and token methods (NR-P09) | covered | not covered | Sysmon 8 into SYSTEM host or spawned child - strong | TrustedInstaller service start | ours_stronger | `system/utils.nim` L401-459 |
| Spawn then inject into a sacrificial process (NR-P13) | covered | covered if the host is rundll32 and the target is an exe | remote thread into a suspended child - strong | child launch rule | equivalent | `spawn.nim` L137-161 |
| Network corroboration | covered | not covered | egress before thread - moderate | none | ours_stronger | rule events |
| Start module and function | not collected | collected in output | StartModule is an image-backed module for module stomping - weak | none | public_stronger | public `StartModule` |

Coverage conclusions: `ours_stronger`, `public_stronger`, `complementary`, `equivalent`, `different_scope`, `insufficient_evidence`. Strength reflects causal proximity to the security effect, behavioral specificity, resistance to mutable indicators, telemetry reliability and benign prevalence.

## Missing detection branches

- Missing from ours: Start module and function output fields.
- Missing from public rule: none.
- Missing from both: APC or thread-hijack variants (not used by the implant).

## Detection edge cases and blind spots

- Sysmon Event ID 8 does not fire for in-process thread creation, so inline shellcode relies on the memory rules.
- Egress older than the 15 minute window is missed.
- Module stomping starts the thread inside a legitimate module, so StartModule alone does not discriminate.
- Sysmon configurations that filter Event ID 8 sources create blind spots.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Remote thread from a network-active unverified or default host | strong | ours | kernel callback, effect-near | debuggers and security tools |
| rundll32 remote thread into an exe | moderate | public | narrow source name | rare benign use |

## Public-rule weaknesses

- Source image restricted to rundll32; no network or entity corroboration.

## Internal-rule weaknesses

- Needs recent egress; start-module context is not output.

## Decision trail

- Candidate improvement: Remote thread from a default sacrificial host without requiring prior egress. The proposed rule below is an independent implementation; no public predicate text was copied.
- Independent verification (2026-12-17): Checked against NR-P09, NR-P12 and NR-P13 and `reviews/nukerat/detection-review.md` NR-DR-02.
- Decision: `reject`.
- Reason:
  - The public predicate is a strict subset of the canonical rule's source set; adopting it would not add a branch.
  - A no-egress variant for default hosts is preserved below as a compensating idea, but it removes the corroboration that bounds benign remote-thread activity.
- Canonical result: no canonical logic changed; the proposed code is preserved below.
- Regeneration: none required; canonical logic is unchanged by this comparison.

## Unmatched scope

Public: IcedID-style rundll32 injection. Internal: all NukeRat injection modes. No global better or worse claim is made.

## Proposed YARA-L improvement

- Change type: `compensating_rule`
- Addresses branches: Remote thread from a default sacrificial host without requiring prior egress.
- Required telemetry: Sysmon Event ID 8 with source and target process IDs and images.
- Validation status: `unvalidated_proposal`

```yaral
rule nukerat_default_host_remote_thread {
  meta:
    status = "experimental"
    validation_status = "needs_validation"
    source_comparison = "unvalidated_proposal"
  events:
    $t.metadata.product_event_type = "8"
    $t.principal.hostname = $host
    $t.principal.process.product_specific_process_id = $pid
    re.regex($t.principal.process.file.full_path, `(?i)\\(rundll32|regsvr32|notepad)\.exe$`)
    $t.principal.process.product_specific_process_id != $t.target.process.product_specific_process_id
  match:
    $host, $pid over 15m
  outcome:
    $targets = array_distinct($t.target.process.file.full_path)
  condition:
    $t
}
```

It removes the egress corroboration, so benign rundll32 activity would alert; rejected.
