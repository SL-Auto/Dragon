# Impacket procedure summary

Generated context view. Use the coverage ledger and cited report as authoritative evidence.

- Tool ID: impacket
- Revision: c2ba67836323dc2f6ef95665969c413f2d8da182
- Lifecycle: analyzed
- Full evidence: reports/impacket/source-analysis.md
- Coverage ledger: coverage/impacket.yml

| Procedure | Summary | Telemetry | Detection | Canonical rules |
| --- | --- | --- | --- | --- |
| IMP-01 | SMB file and share operations | assessed | detected | impacket_smb_sensitive_file_activity |
| IMP-02 | SMB listener | assessed | detected | impacket_unusual_protocol_listener |
| IMP-03 | service execution and control | assessed | detected | impacket_remote_service_binary_sequence, impacket_suspicious_service_control |
| IMP-04 | scheduled task execution | assessed | detected | impacket_rapid_scheduled_task_create_and_run |
| IMP-05 | WMI and DCOM execution or query | assessed | detected | impacket_remote_wmi_activity, impacket_wmi_activity_operational_class_signal |
| IMP-06 | WMI persistence | assessed | detected | impacket_wmi_subscription_change |
| IMP-07 | account and group change | assessed | detected | impacket_remote_account_or_group_change, impacket_new_machine_account_s4u |
| IMP-08 | account and system discovery | assessed | detected | impacket_remote_rpc_discovery |
| IMP-09 | LDAP discovery | assessed | detected | impacket_sensitive_ldap_search |
| IMP-10 | AD authorization change | assessed | detected | impacket_ad_authorization_change, impacket_key_credential_link_write |
| IMP-11 | Kerberos ticket request | assessed | detected | impacket_suspicious_kerberos_requests, impacket_new_machine_account_s4u |
| IMP-12 | offline Kerberos artifacts | assessed | not_observable |  |
| IMP-13 | credential and secret retrieval | assessed | detected | impacket_sensitive_file_or_replication_access, impacket_directory_replication_rights_use |
| IMP-14 | registry access and change | assessed | detected | impacket_remote_registry_activity |
| IMP-15 | service authentication and query | assessed | detected | impacket_unusual_service_authentication |
| IMP-16 | RPC discovery and specialized interfaces | assessed | detected | impacket_remote_rpc_discovery |
| IMP-17 | Exchange operations | assessed | blocked_source |  |
| IMP-18 | Terminal Services control | assessed | detected | impacket_terminal_services_control, impacket_terminal_services_session_control_by_other_actor |
| IMP-19 | packet construction and capture | assessed | detected | impacket_packet_capture_or_raw_socket |
| IMP-20 | local parsing and conversion | assessed | not_observable |  |
| IMP-21 | authentication relay | assessed | detected | impacket_cross_source_ntlm_relay, impacket_ntlm_relay_with_privileged_effect, impacket_pkinit_after_certificate_issue |
| IMP-22 | special exploit and privilege paths | assessed | detected | impacket_privilege_path_effects, impacket_new_machine_account_s4u |
| IMP-23 | PKINIT certificate Kerberos client | assessed | detected | impacket_pkinit_after_certificate_issue |
| IMP-24 | CES and ADCS certificate relay and shadow-credential write | assessed | detected | impacket_key_credential_link_write, impacket_pkinit_after_certificate_issue, impacket_adcs_san_differs_from_requester, impacket_cross_source_ntlm_relay |
| IMP-25 | MS-FSRVP remote shadow copy client | assessed | detected | impacket_fsrvp_shadow_copy_pipe_access, impacket_fsrvp_pipe_access_by_unexpected_source |
| IMP-26 | MS-CAPR central access policy RPC client | assessed | not_observable |  |
| IMP-27 | LDAP Schannel client-certificate bind | assessed | not_observable |  |
