# Metasploit Framework public-rule comparison index

Pinned public revisions: Elastic `9d792a8f6731542935156db61eaba88bf337e819`; Splunk `21509485465aaed2cfa4604e3d2ab5ee52975f0a`.

Two rules have Metasploit-specific public counterparts, each ending in a terminal decision. The adopted proposals were implemented independently as `msf_getsystem_pipe_echo_process` and `msf_meterpreter_powershell_extension_classes`.

No Metasploit-specific public candidate exists for these rules, so they have no comparison:
- `msf_auth_failure_fanout`
- `msf_event_log_clear_burst`
- `msf_exploited_parent_spawns_shell`
- `msf_getsystem_pipe_echo_process`
- `msf_linux_temp_binary_egress`
- `msf_lsass_memory_access`
- `msf_meterpreter_powershell_extension_classes`
- `msf_name_resolution_poisoning`
- `msf_network_process_spawns_interpreter`
- `msf_psexec_random_service`
- `msf_rdp_enable_and_account_add`
- `msf_recurrent_unsigned_egress`
- `msf_remote_thread_then_target_egress`
- `msf_run_key_script_persistence`
- `msf_scanner_flow_breadth`
- `msf_session_pivot_internal_fanout`
- `msf_timestomp_by_network_process`
- `msf_uac_bypass_shell_open_command`

| Internal rule | Procedures | Closest public candidate | Proposal | Decision |
| --- | --- | --- | --- | --- |
| [`msf_getsystem_named_pipe_service`](./msf_getsystem_named_pipe_service.md) | `MSF-P04` | Elastic named pipe impersonation; Splunk cmd echo pipe escalation | new_rule | modify |
| [`msf_hidden_encoded_powershell`](./msf_hidden_encoded_powershell.md) | `MSF-P02` | Splunk PowerShell load module in Meterpreter | new_rule | modify |
| [`msf_low_and_slow_unsigned_egress`](./msf_low_and_slow_unsigned_egress.md) | `MSF-P15` | Microsoft Sentinel ASIM beaconing | compensating_rule | reject |
