# NukeRat procedure summary

Generated context view. Use the coverage ledger and cited report as authoritative evidence.

- Tool ID: nukerat
- Revision: 583fe3ca8a8bb8176c125478d1d8b782cfc7111c
- Lifecycle: analyzed
- Full evidence: reports/nukerat/source-analysis.md
- Coverage ledger: coverage/nukerat.yml

| Procedure | Summary | Telemetry | Detection | Canonical rules |
| --- | --- | --- | --- | --- |
| NR-P01 | HTTP and HTTPS channel | assessed | detected | nukerat_recurrent_unsigned_process_egress |
| NR-P02 | TCP channel | assessed | detected | nukerat_recurrent_unsigned_process_egress |
| NR-P03 | SMB named-pipe channel and SMB relay | assessed | detected | nukerat_named_pipe_server_with_network_peer |
| NR-P04 | TCP relay and port forwarding listeners | assessed | detected | nukerat_tcp_relay_listener_with_internal_peer |
| NR-P05 | SOCKS-style connect proxy and port scanning | assessed | detected | nukerat_internal_fanout_from_network_process |
| NR-P06 | Loader stage retrieval and execution | assessed | detected | nukerat_rwx_memory_in_network_process, nukerat_recurrent_unsigned_process_egress |
| NR-P07 | Command and process execution | assessed | detected | nukerat_network_process_spawns_child |
| NR-P08 | Credential-supplied and token-based process creation | assessed | detected | nukerat_secondary_logon_token_child |
| NR-P09 | getsystem (inject | assessed | detected | nukerat_network_process_remote_thread_injection, nukerat_icmluautil_com_elevation_child |
| NR-P10 | In-process shellcode | assessed | detected | nukerat_private_rw_to_rx_in_network_process |
| NR-P11 | Manual PE and DLL mapping | assessed | detected | nukerat_private_rw_to_rx_in_network_process |
| NR-P12 | Remote process injection | assessed | detected | nukerat_network_process_remote_thread_injection |
| NR-P13 | Sacrificial process spawn and spawn-inject | assessed | detected | nukerat_network_process_remote_thread_injection, nukerat_network_process_spawns_child |
| NR-P14 | In-process AMSI | not_observable | not_observable |  |
| NR-P15 | Indirect syscalls | not_observable | not_observable |  |
| NR-P16 | Sleep masking | not_observable | not_observable |  |
| NR-P17 | Keystroke capture | assessed | detected | nukerat_screen_or_keyboard_capture_then_egress |
| NR-P18 | Screen capture | assessed | detected | nukerat_screen_or_keyboard_capture_then_egress |
| NR-P19 | Registry operations | assessed | detected | nukerat_network_process_autorun_registry_write |
| NR-P20 | File writes and staging | assessed | detected | nukerat_network_process_writes_executable_content |
| NR-P21 | File reads | not_observable | not_observable |  |
| NR-P22 | Host | not_observable | not_observable |  |
| NR-P23 | Transient library loading on Linux and macOS | assessed | detected | nukerat_unix_transient_library_load |
| NR-P24 | Unix in-memory shellcode and ELF BOF execution | assessed | detected | nukerat_rwx_memory_in_network_process, nukerat_private_rw_to_rx_in_network_process |
| NR-P25 | Agent lifecycle | not_observable | not_observable |  |
