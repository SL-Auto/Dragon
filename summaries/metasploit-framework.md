# Metasploit Framework procedure summary

Generated context view. Use the coverage ledger and cited report as authoritative evidence.

- Tool ID: metasploit-framework
- Revision: 0cb61395ce76dbc5e286b20308cb152b308c4571
- Lifecycle: analyzed
- Full evidence: reports/metasploit-framework/source-analysis.md
- Coverage ledger: coverage/metasploit-framework.yml

| Procedure | Summary | Telemetry | Detection | Canonical rules |
| --- | --- | --- | --- | --- |
| MSF-P01 | stagers and transports | assessed | detected | msf_recurrent_unsigned_egress, msf_linux_temp_binary_egress |
| MSF-P02 | payload adapters and command payloads | assessed | detected | msf_hidden_encoded_powershell, msf_exploited_parent_spawns_shell |
| MSF-P03 | Meterpreter core execution and migration | assessed | detected | msf_remote_thread_then_target_egress, msf_network_process_spawns_interpreter, msf_meterpreter_powershell_extension_classes |
| MSF-P04 | Meterpreter privilege escalation | assessed | detected | msf_getsystem_named_pipe_service, msf_getsystem_pipe_echo_process, msf_lsass_memory_access |
| MSF-P05 | credential extensions | assessed | detected | msf_lsass_memory_access, msf_meterpreter_powershell_extension_classes |
| MSF-P06 | collection extensions | assessed | detected | msf_network_process_spawns_interpreter |
| MSF-P07 | anti-forensics | assessed | detected | msf_event_log_clear_burst, msf_timestomp_by_network_process |
| MSF-P08 | pivoting | assessed | detected | msf_session_pivot_internal_fanout |
| MSF-P09 | post gather modules | assessed | detected | msf_lsass_memory_access, msf_network_process_spawns_interpreter, msf_meterpreter_powershell_extension_classes |
| MSF-P10 | post manage modules | assessed | detected | msf_run_key_script_persistence, msf_rdp_enable_and_account_add |
| MSF-P11 | local exploits | assessed | detected | msf_uac_bypass_shell_open_command, msf_run_key_script_persistence |
| MSF-P12 | remote and client-side exploits | assessed | detected | msf_exploited_parent_spawns_shell, msf_psexec_random_service, msf_scanner_flow_breadth |
| MSF-P13 | auxiliary scanners admin gather dos and fuzzers | assessed | detected | msf_scanner_flow_breadth, msf_auth_failure_fanout |
| MSF-P14 | auxiliary spoof modules | assessed | detected | msf_name_resolution_poisoning |
| MSF-P15 | Meterpreter async windowed polling mode | assessed | detected | msf_low_and_slow_unsigned_egress |
