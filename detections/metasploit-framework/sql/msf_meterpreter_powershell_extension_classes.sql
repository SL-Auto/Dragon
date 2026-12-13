-- source_yaral: detections/metasploit-framework/yaral/msf_meterpreter_powershell_extension_classes.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: msf_meterpreter_powershell_extension_classes
-- severity: high
-- procedure_ids: MSF-P03,MSF-P05,MSF-P09
-- description: Detects PowerShell script blocks referencing the Meterpreter PowerShell extension classes (MSF.Powershell, MSF.Powershell.Meterpreter and its Kiwi and Transport namespaces), logged when the extension runs PowerShell inside a session.
-- log_source_prerequisites: PowerShell script-block logging (Event 4104) normalized with ScriptBlockText in additional.fields['ScriptBlockText'] and host.
-- false_positives: Security research and authorized testing.
-- references: reports/metasploit-framework/source-analysis.md#procedure-analysis; public-rules/comparisons/metasploit-framework/msf_hidden_encoded_powershell.md; reviews/metasploit-framework/detection-review.md#msf-dr-09
-- assumptions_and_gaps: Candidate retrieval is translated; canonical entity joins, ordering, windows, and cardinality must be implemented and tested in the target backend.
-- schema_profile: schemas/normalized-sql.yml
-- Schema assumption: normalized_events(event_time, product_event_type, event_type, hostname, user_id, raw_event).
SELECT hostname, user_id, COUNT(*) AS event_count,
       'msf_meterpreter_powershell_extension_classes' AS canonical_rule
FROM normalized_events
WHERE product_event_type IN ('4104') OR event_type IN ('4104')
GROUP BY hostname, user_id
HAVING COUNT(*) > 0;
