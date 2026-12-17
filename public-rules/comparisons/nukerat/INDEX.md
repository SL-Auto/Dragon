# NukeRat public-rule comparison index

Pinned public revisions (refreshed 2026-12-17): Elastic `b23000882c2ffdcb0e8a0d30538bceb23058fc1d` and Splunk Security Content `723186a3467ae284b48c43a64b6526a994fd351b`. Microsoft Sentinel `3a822f7c562651c09171acc7efb0a2ffc1c2338e` and Google Chronicle community `fb48a4439740901c3b593dcc6a7797a2691bc639` were searched by keyword for the same procedures and contained no closer NukeRat-relevant candidate. No public rule targets NukeRat specifically; each comparison uses the closest rule by procedure branch, so several conclusions are `different_scope`.

| Internal rule | Procedures | Closest public candidate | Proposal | Decision |
| --- | --- | --- | --- | --- |
| [`nukerat_recurrent_unsigned_process_egress`](./nukerat_recurrent_unsigned_process_egress.md) | NR-P01,NR-P02 | Elastic Unusual Process Network Connection | compensating_rule | reject |
| [`nukerat_named_pipe_server_with_network_peer`](./nukerat_named_pipe_server_with_network_peer.md) | NR-P03 | Elastic Privilege Escalation via Named Pipe Impersonation | new_rule | reject |
| [`nukerat_tcp_relay_listener_with_internal_peer`](./nukerat_tcp_relay_listener_with_internal_peer.md) | NR-P04 | Elastic File Transfer or Listener Established via Netcat | compensating_rule | reject |
| [`nukerat_internal_fanout_from_network_process`](./nukerat_internal_fanout_from_network_process.md) | NR-P05 | Splunk Internal Horizontal Port Scan | compensating_rule | reject |
| [`nukerat_rwx_memory_in_network_process`](./nukerat_rwx_memory_in_network_process.md) | NR-P06,NR-P24 | Elastic Potential Process Injection via PowerShell | compensating_rule | reject |
| [`nukerat_private_rw_to_rx_in_network_process`](./nukerat_private_rw_to_rx_in_network_process.md) | NR-P10,NR-P11,NR-P24 | Elastic Memory Threat Detected | compensating_rule | reject |
| [`nukerat_network_process_spawns_child`](./nukerat_network_process_spawns_child.md) | NR-P07 | Elastic Suspicious Child Process of Communication Apps | patch | modify |
| [`nukerat_network_process_remote_thread_injection`](./nukerat_network_process_remote_thread_injection.md) | NR-P09,NR-P12,NR-P13 | Splunk Rundll32 Create Remote Thread To A Process | compensating_rule | reject |
| [`nukerat_secondary_logon_token_child`](./nukerat_secondary_logon_token_child.md) | NR-P08 | Elastic Privilege Escalation via Create Process as Different User | compensating_rule | modify |
| [`nukerat_icmluautil_com_elevation_child`](./nukerat_icmluautil_com_elevation_child.md) | NR-P09 | Elastic UAC Bypass via ICMLuaUtil Elevated COM Interface | patch | modify |
| [`nukerat_screen_or_keyboard_capture_then_egress`](./nukerat_screen_or_keyboard_capture_then_egress.md) | NR-P17,NR-P18 | Elastic Keylogging via PowerShell script-block text | compensating_rule | reject |
| [`nukerat_network_process_autorun_registry_write`](./nukerat_network_process_autorun_registry_write.md) | NR-P19 | Elastic Startup or Run Key Registry Modification | patch | modify |
| [`nukerat_network_process_writes_executable_content`](./nukerat_network_process_writes_executable_content.md) | NR-P20 | Elastic Startup Folder File Written by Unsigned Process | patch | modify |
| [`nukerat_unix_transient_library_load`](./nukerat_unix_transient_library_load.md) | NR-P23 | Elastic Fileless Execution via Unusual memfd_create | compensating_rule | reject |

Adopted or modified after comparison: `nukerat_network_process_spawns_child` (child-path branch), `nukerat_secondary_logon_token_child` and `nukerat_icmluautil_com_elevation_child` (anchored helper exclusions), `nukerat_network_process_autorun_registry_write` (`RunOnceEx`), `nukerat_network_process_writes_executable_content` (Startup-folder branch). All other proposals were rejected with reasons and preserved unchanged.
