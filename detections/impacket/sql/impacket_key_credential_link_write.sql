-- source_yaral: detections/impacket/yaral/impacket_key_credential_link_write.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: unsupported
-- rule_name: impacket_key_credential_link_write
-- severity: high
-- procedure_ids: IMP-10, IMP-24
-- description: Detects a directory change to the msDS-KeyCredentialLink attribute on a user or computer object, the host-visible effect of shadow-credentials writes (add, replace, backup or clear) performed over LDAP, including relayed LDAP sessions
-- log_source_prerequisites: Domain controller Security 5136 with a SACL on msDS-KeyCredentialLink (or the directory root) for Everyone/Write Property; Audit Directory Service Changes enabled
-- false_positives: Windows Hello for Business and device provisioning, Entra Connect/AD FS writers, and approved identity-management tooling; baseline the writer accounts; device-object (msDS-Device) writes made during device registration are excluded and are therefore an accepted blind spot
-- references: reports/impacket/source-analysis.md, reviews/impacket/detection-review.md
-- assumptions_and_gaps: Target draft does not safely reproduce canonical absence logic; implement only after confirming complete source coverage and time semantics.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'impacket_key_credential_link_write' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('5136', '5137') OR event_type IN ('5136', '5137')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
