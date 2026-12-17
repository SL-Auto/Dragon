"""Native secondary translations for all NukeRat rules.

Ordered two-event sequences keep their per-pair join; distinct-count and field-to-field comparisons that the
backends cannot express are recorded as gaps in each translation header and in reviews/nukerat/translation-review.md.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from translate_lib import render

D = pathlib.Path(__file__).resolve().parents[2] / "detections"
WIN = {"product": "windows"}
EDR = {"product": "edr_normalized"}
HOST = r"\\(rundll32|regsvr32|notepad)\.exe$"
UNIXTMP = r"^/(tmp|var/tmp|dev/shm|home|Users|var/folders|private/tmp)/"
UNSIGNED = ("or", [[("eq", "platform", "WINDOWS"), ("false", "process_signed")], [("re", "process_path", HOST)], [("re", "process_path", UNIXTMP)]])
NC = ["event_type", "direction", "hostname", "process_id", "process_path", "target_ip", "target_port", "process_signed", "platform"]
OUT = dict(where=[("eq", "event_type", "NETWORK_CONNECTION"), ("eq", "direction", "OUTBOUND")])
OUTU = dict(where=[("eq", "event_type", "NETWORK_CONNECTION"), ("eq", "direction", "OUTBOUND"), UNSIGNED])
SEQ_NOTE = "Process identity must be a stable process entity ID, not a bare PID."
PRIV = r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)"
AUTORUN = (r"\\(CurrentVersion\\(Run|RunOnce|RunOnceEx|RunServices|Policies\\Explorer\\Run)\\|Winlogon\\(Shell|Userinit|Notify)|Image File Execution Options\\[^\\]+\\|"
           r"Services\\[^\\]+\\(ImagePath|ServiceDll)|Environment\\UserInitMprLogonScript|Windows\\AppInit_DLLs|Active Setup\\Installed Components|"
           r"Classes\\[^\\]+\\shell\\open\\command|InprocServer32)")
EXT = r"\.(exe|dll|sys|scr|ps1|bat|cmd|vbs|js|hta|lnk|so|dylib|sh)$"
DIRS = r"(\\Users\\|\\ProgramData\\|\\Windows\\Temp\\|^/tmp/|^/var/tmp/|^/dev/shm/|^/Users/|^/home/)"
STARTUP = r"\\Start Menu\\Programs\\Startup\\[^\\]+$"
CHILDW = r"(\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\\ProgramData\\|\\Windows\\Temp\\|^/tmp/|^/var/tmp/|^/dev/shm/)"
SVCPIPES = r"^\\?(srvsvc|wkssvc|lsass|samr|netlogon|spoolss|svcctl|eventlog|atsvc|browser|ntsvcs|scerpc|epmapper|lsarpc|winreg|w32time|trkwks|initshutdown|plugplay|msagent_.*|mojo\..*|chrome\..*)$"

specs = [
 dict(name="nukerat_recurrent_unsigned_process_egress", kind="single", window=360, keys=["hostname", "process_id", "target_ip"], count=("#", 5),
      values=["process_path"], columns=NC, legs=[OUTU], sigma=dict(category="network_connection", **WIN),
      note="The distinct active-minute condition (4 or more) is not expressed; only the event count threshold is."),
 dict(name="nukerat_named_pipe_server_with_network_peer", kind="seq", window=30, keys=["hostname", "pipe_name"],
      columns=["product_event_type", "hostname", "pipe_name", "share_name", "process_path", "source_ip"],
      legs=[dict(where=[("eq", "product_event_type", "17"), ("notre", "pipe_name", SVCPIPES)]),
            dict(where=[("eq", "product_event_type", "5145"), ("re", "share_name", r"^IPC\$$")])],
      sigma=dict(category="pipe_created", **WIN), note="Pipe names must be normalized to the bare name in both legs. " + SEQ_NOTE),
 dict(name="nukerat_tcp_relay_listener_with_internal_peer", kind="seq", window=30, keys=["hostname", "process_id"],
      columns=NC + ["source_ip"],
      legs=[dict(where=[("eq", "event_type", "NETWORK_CONNECTION"), ("eq", "direction", "LISTEN"), UNSIGNED]),
            dict(where=[("eq", "event_type", "NETWORK_CONNECTION"), ("eq", "direction", "INBOUND"), ("re", "source_ip", PRIV)])],
      sigma=dict(category="network_connection", **WIN), note=SEQ_NOTE),
 dict(name="nukerat_internal_fanout_from_network_process", kind="single", window=15, keys=["hostname", "process_id"], count=("target_ip", 10),
      values=["process_path"], columns=NC,
      legs=[dict(where=[("eq", "event_type", "NETWORK_CONNECTION"), ("eq", "direction", "OUTBOUND"), ("re", "target_ip", PRIV), UNSIGNED])],
      sigma=dict(category="network_connection", **WIN),
      note="Only the distinct internal host threshold (10) is expressed; the alternative threshold of 10 distinct internal ports must be added as a second query."),
 dict(name="nukerat_rwx_memory_in_network_process", kind="seq", window=10, keys=["hostname", "process_id"],
      columns=NC + ["product_event_type", "protection"],
      legs=[OUT, dict(where=[("in", "product_event_type", ["MEMORY_PROTECTION", "VIRTUAL_ALLOC"]), ("re", "protection", r"(PAGE_EXECUTE_READWRITE|RWX)"), UNSIGNED])],
      sigma=dict(category="memory_protection", **EDR), note="Vendor EDR event and field names are assumptions. " + SEQ_NOTE),
 dict(name="nukerat_private_rw_to_rx_in_network_process", kind="seq", window=10, keys=["hostname", "process_id"],
      columns=NC + ["product_event_type", "protection", "old_protection", "region_type"],
      legs=[OUT, dict(where=[("in", "product_event_type", ["MEMORY_PROTECTION", "MEMORY_PROTECTION_CHANGE"]), ("eq", "region_type", "PRIVATE"),
                             ("re", "old_protection", r"^PAGE_READWRITE$"), ("re", "protection", r"^PAGE_EXECUTE(_READ)?$"), UNSIGNED])],
      sigma=dict(category="memory_protection", **EDR), note="Requires old protection and region type from the EDR. " + SEQ_NOTE),
 dict(name="nukerat_network_process_spawns_child", kind="seq", window=15, keys=["hostname", "process_id"],
      columns=NC + ["parent_process_id", "command_line"],
      legs=[OUTU, dict(where=[("eq", "event_type", "PROCESS_LAUNCH"),
            ("or", [[("re", "process_path", r"(\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|bitsadmin|wmic|schtasks|sc|reg|net|net1|nltest|tasklist|ipconfig|systeminfo|whoami|hostname|arp|route|netstat|nslookup|findstr|icacls|takeown|vssadmin|esentutl|forfiles|pcalua|msiexec|odbcconf|cmstp|expand|extrac32|makecab|xcopy|robocopy)\.exe|/(ba|z|da|k)?sh|/(id|whoami|uname|ps|curl|wget|nc|python3?|perl|osascript))$")], [("re", "process_path", CHILDW)]])],
            alias={"process_id": "parent_process_id"})],
      sigma=dict(category="process_creation", **WIN), note="The second leg joins on the parent process ID. " + SEQ_NOTE),
 dict(name="nukerat_network_process_remote_thread_injection", kind="seq", window=15, keys=["hostname", "process_id"],
      columns=NC + ["product_event_type", "target_process_id", "target_process_path"],
      legs=[OUT, dict(where=[("eq", "product_event_type", "8"), UNSIGNED])],
      sigma=dict(category="create_remote_thread", **WIN),
      note="The canonical source-differs-from-target predicate compares two fields and is not expressed; filter target_process_id != process_id downstream."),
 dict(name="nukerat_secondary_logon_token_child", kind="single", window=30, keys=["hostname"], count=("#", 1), values=["command_line", "user_id"],
      columns=["event_type", "hostname", "parent_command_line", "process_path", "command_line", "user_id"],
      legs=[dict(where=[("eq", "event_type", "PROCESS_LAUNCH"), ("re", "parent_command_line", r"svchost\.exe.*seclogon"), ("notre", "process_path", r"\\Windows\\(System32|SysWOW64)\\(conhost|WerFault)\.exe$")])],
      sigma=dict(category="process_creation", **WIN)),
 dict(name="nukerat_icmluautil_com_elevation_child", kind="single", window=15, keys=["hostname"], count=("#", 1), values=["command_line", "user_id"],
      columns=["event_type", "hostname", "parent_process_path", "parent_command_line", "process_path", "command_line", "user_id"],
      legs=[dict(where=[("eq", "event_type", "PROCESS_LAUNCH"), ("re", "parent_process_path", r"\\dllhost\.exe$"),
            ("re", "parent_command_line", r"/Processid:\{3E5FC7F9-9A51-4367-9063-A120244FBEC7\}"), ("notre", "process_path", r"\\Windows\\(System32|SysWOW64)\\(conhost|WerFault)\.exe$")])],
      sigma=dict(category="process_creation", **WIN)),
 dict(name="nukerat_screen_or_keyboard_capture_then_egress", kind="seq", window=10, keys=["hostname", "process_id"],
      columns=NC + ["product_event_type", "hook_type"],
      legs=[OUT, dict(where=[("or", [[("eq", "product_event_type", "SCREEN_CAPTURE")], [("eq", "product_event_type", "SET_WINDOWS_HOOK"), ("re", "hook_type", r"WH_KEYBOARD(_LL)?")]]), UNSIGNED])],
      sigma=dict(category="process_collection", **EDR), note="Vendor EDR event names are assumptions. " + SEQ_NOTE),
 dict(name="nukerat_network_process_autorun_registry_write", kind="seq", window=30, keys=["hostname", "process_id"],
      columns=NC + ["registry_key"],
      legs=[OUT, dict(where=[("in", "event_type", ["REGISTRY_CREATION", "REGISTRY_MODIFICATION", "REGISTRY_DELETION"]), ("re", "registry_key", AUTORUN), UNSIGNED])],
      sigma=dict(category="registry_set", **WIN), note=SEQ_NOTE),
 dict(name="nukerat_network_process_writes_executable_content", kind="seq", window=15, keys=["hostname", "process_id"],
      columns=NC + ["target_path"],
      legs=[OUT, dict(where=[("in", "event_type", ["FILE_CREATION", "FILE_MOVE"]), ("or", [[("re", "target_path", EXT), ("re", "target_path", DIRS)], [("re", "target_path", STARTUP)]]), UNSIGNED])],
      sigma=dict(category="file_event", **WIN), note=SEQ_NOTE),
 dict(name="nukerat_unix_transient_library_load", kind="single", window=15, keys=["hostname", "process_id"], count=("#", 1), values=["target_path", "process_path"],
      columns=["event_type", "hostname", "process_id", "process_path", "target_path"],
      legs=[dict(where=[("eq", "event_type", "PROCESS_MODULE_LOAD"),
            ("or", [[("re", "target_path", r"(^/memfd:|^/proc/(self|[0-9]+)/fd/[0-9]+$)")], [("re", "target_path", r"(/(private/)?(tmp|var/folders/.+/T)/ld-[0-9]+\.dylib$)")]])])],
      sigma=dict(category="module_load", product="edr_normalized")),
]

# Rules whose canonical predicate or threshold cannot be fully expressed are partial in every backend.
PARTIAL = {sp["name"] for sp in specs if "UNSIGNED" in repr(sp["legs"]) or UNSIGNED in [c for leg in sp["legs"] for c in leg["where"]]} | {
    "nukerat_recurrent_unsigned_process_egress", "nukerat_internal_fanout_from_network_process",
    "nukerat_network_process_remote_thread_injection"}
EXT = {"spl": ".spl", "kql": ".kql", "sql": ".sql", "eql": ".eql", "sigma": ".yml"}


def downgrade(rule):
    for fmt, ext in EXT.items():
        p = D / "nukerat" / fmt / f"{rule}{ext}"
        t = p.read_text(encoding="utf-8")
        p.write_text(t.replace("fidelity: high", "fidelity: partial"), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    for sp in specs:
        res = render(D / "nukerat", sp)
        if sp["name"] in PARTIAL:
            downgrade(sp["name"])
            res = {k: "partial" for k in res}
        print("nukerat", sp["name"], res)
