-- source_yaral: detections/nukerat/yaral/nukerat_network_process_spawns_child.yaral
-- translation_status: experimental_needs_backend_mapping_and_validation
-- fidelity: partial
-- rule_name: nukerat_network_process_spawns_child
-- severity: medium
-- procedure_ids: NR-P07
-- description: Detects a process that is unverified, a default sacrificial host or running from a Unix temporary or user-writable path, and that made outbound connections within 15 minutes, launching a command interpreter, system utility or an executable from a user-writable location, the effect of NukeRat shell, powershell, spawn, runas and LOLBIN commands on Windows and shell commands on Linux and macOS.
-- log_source_prerequisites: Process-attributed NETWORK_CONNECTION telemetry (Sysmon Event ID 3 or EDR) with direction, destination, host and stable process ID, and process signature verification status; PROCESS_LAUNCH (Sysmon Event ID 1 or Security 4688) with parent process ID, image and command line. Events must populate principal.platform; Linux and macOS processes carry no signer data, so there the rule uses temporary and user-writable executable paths instead of signature status.
-- false_positives: Unsigned installers, developer tools and build agents that run shell commands after downloading. On Linux and macOS, developer tools and package managers executed from /tmp, /home or /Users.
-- references: reports/nukerat/source-analysis.md#procedure-analysis; reviews/nukerat/detection-review.md
-- schema_profile: schemas/normalized-sql.yml
-- field_mapping: normalized columns (event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, parent_process_id, command_line); EQL uses ECS equivalents; enrichment columns map from UDM additional.fields / labels of the same name
-- assumptions_and_gaps: Native ordered two-event correlation on hostname, process_id within 15 minutes (first event before second). The second leg joins on the parent process ID. Process identity must be a stable process entity ID, not a bare PID. Exact per-pair self-join; regex, REGEXP_SUBSTR and interval syntax are dialect-specific.
-- Schema assumption: normalized_events with columns event_time, event_type, direction, hostname, process_id, process_path, target_ip, target_port, process_signed, platform, parent_process_id, command_line.
WITH first_leg AS (
  SELECT * FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
    AND event_type = 'NETWORK_CONNECTION'
    AND direction = 'OUTBOUND'
    AND ((platform = 'WINDOWS' AND process_signed = FALSE) OR (REGEXP_LIKE(process_path, '\\(rundll32|regsvr32|notepad)\.exe$', 'i')) OR (REGEXP_LIKE(process_path, '^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/', 'i')))
 ),
second_leg AS (
  SELECT *, parent_process_id AS process_id FROM normalized_events
  WHERE event_time >= CURRENT_TIMESTAMP - INTERVAL '30' MINUTE
    AND event_type = 'PROCESS_LAUNCH'
    AND ((REGEXP_LIKE(process_path, '(\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|bitsadmin|wmic|schtasks|sc|reg|net|net1|nltest|tasklist|ipconfig|systeminfo|whoami|hostname|arp|route|netstat|nslookup|findstr|icacls|takeown|vssadmin|esentutl|forfiles|pcalua|msiexec|odbcconf|cmstp|expand|extrac32|makecab|xcopy|robocopy)\.exe|/(ba|z|da|k)?sh|/(id|whoami|uname|ps|curl|wget|nc|python3?|perl|osascript))$', 'i')) OR (REGEXP_LIKE(process_path, '(\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\\ProgramData\\|\\Windows\\Temp\\|^/tmp/|^/var/tmp/|^/dev/shm/)', 'i')))
)
SELECT a.hostname, a.process_id, MIN(a.event_time) AS first_time, MAX(b.event_time) AS last_time, 'nukerat_network_process_spawns_child' AS canonical_rule
FROM first_leg a
JOIN second_leg b
  ON a.hostname = b.hostname
 AND a.process_id = b.process_id
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL '15' MINUTE
GROUP BY a.hostname, a.process_id;
