# Public-rule comparison: impacket_key_credential_link_write

## Identity and independence gate

- Internal tool: `impacket`
- Internal canonical rule: `detections/impacket/yaral/impacket_key_credential_link_write.yaral`
- Internal SHA-256: `84a9e4e90bfc0ef3dd4eeed577103a57daba627a2535f0847528459597d92d79`
- Internal review completed before public comparison: `yes` (`reviews/impacket/detection-review.md`, REVIEW-016 to REVIEW-019)
- Public source/revision/path: `public-rules/snapshots/elastic-security/e80a9c7b9a57ba10f165ed15608933ad91e7b2cc/rules/windows/credential_access_shadow_credentials.toml`
- Public SHA-256: `fdd07313f6ebecd0b653a7e03625451bc35175a27d47526f5f1510856cfad5fd`
- Scope mapping rationale: mapped by procedure IMP-24 (msDS-KeyCredentialLink write) and T1556/T1098, not by name; both rules read DC 5136.

## Procedure and detection-branch matrix

| Procedure branch / observable effect | Ours | Public | Primary signal and strength | Compensating signal | Coverage conclusion | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Attribute write on user or computer object | covered (attribute name) | covered (attribute name plus blob prefix) | 5136 on msDS-KeyCredentialLink: strong, it is the security effect | 4768 PreAuthType 16 from the target afterward | equivalent for add; ours_stronger for clear or replace with a non-matching value | `reports/impacket/source-analysis.md` IMP-24 |
| Device-object writes during device registration | not covered after modification (excluded) | excluded (`msDS-Device`) | object class: moderate, a benign-source filter | none | equivalent after modification | Elastic exclusion verified against device-registration behavior |
| Writer filtering | account-name prefix exclusion | `MSOL_*` exclusion | account name: weak, mutable | writer SID baseline | equivalent | REVIEW-016 |
| Backup/clear of existing values (new `--shadow-credentials` backup/clear option) | covered | partly: value prefix `B:828*` need not appear on a clear | attribute name: strong | none | ours_stronger | commit ce5e948a |
| Subsequent PKINIT authentication | not covered here (see `impacket_pkinit_after_certificate_issue`) | not covered | 4768 PreAuthType 16: moderate | key-write alert | neither | REVIEW-017 |

## Missing detection branches

- Missing from ours: key-blob prefix validation, which Elastic uses to restrict to key-credential values.
- Missing from public rule: clear and replace writes whose value lacks the prefix.
- Missing from both: authentication using the written key (separate rule), and writes on devices when excluded.

## Detection edge cases and blind spots

Entra Connect and AD FS writers legitimately write the attribute; Windows Hello for Business provisioning writes user keys; SACL absence yields no event; truncated values; writes relayed under a machine account look like the machine itself; low-and-slow single writes are still detected because the rule is single-event.

## Signal-quality assessment

| Signal | Strength | Used by | Why | Benign prevalence / fragility |
| --- | --- | --- | --- | --- |
| Attribute name write | strong | both | closest to the security effect | Few legitimate writers; device registration is the main benign source |
| `msDS-Device` object class | moderate | public, ours after modification | removes high-volume benign writes | Hides device-object abuse |
| Account-name exclusion | weak | both | names are mutable | Prefix collisions |
| Value prefix `B:828*` | moderate | public | narrows to key blobs | Misses clears and format changes |

## Public-rule weaknesses

The value-prefix filter makes clear or replace operations invisible and ties to one DN-binary encoding; the account-name exclusion is mutable.

## Internal-rule weaknesses

Account-prefix exclusion is mutable; device-object exclusion added in this run creates a documented blind spot; SACL dependency has no compensating DC event.

## Decision trail

- Candidate improvement: exclude `msDS-Device` object class writes.
- Independent verification: device registration behavior and review REVIEW-019; the 5136 event carries the object class; ours previously had no benign filter for the highest-volume writer.
- Decision: `modify`
- Reason: the object-class exclusion is adopted; the value-prefix filter and name-only exclusion are rejected because they hide clear/replace writes and rely on mutable names.
- Canonical change: `impacket_key_credential_link_write` updated; translations, telemetry, review and this comparison regenerated.
- Required regeneration: five translations, telemetry file, master counts, review (done).

## Unmatched scope

Elastic's investigation-guide content and the Entra Connect context are outside the rule logic.

## Proposed YARA-L improvement

- Change type: `patch`
- Addresses branches: device-registration noise on the attribute write
- Required telemetry: 5136 with object class
- Validation status: `unvalidated_proposal`

```yaral
rule proposed_impacket_key_credential_link_write {
  meta:
    status = "experimental"
    validation_status = "unvalidated_proposal"
  events:
    $e.metadata.product_event_type = /^(5136|5137)$/
    $e.target.resource.attribute.labels["attribute"] = "msDS-KeyCredentialLink"
    not re.regex($e.principal.user.userid, `(?i)^(MSOL_|AAD_|SYNC_)`)
    not $e.target.resource.attribute.labels["object_class"] = "msDS-Device"
  condition:
    $e
}
```

Adopted (matches the modified canonical rule); the prefix-filter variant was not adopted.
