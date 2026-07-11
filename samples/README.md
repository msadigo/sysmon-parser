# samples/

One raw event XML per common Sysmon event type — the shape `python-evtx`'s
`record.xml()` would hand to `normalize_event()`, same format as
`tests/fixtures/*.xml`.

This is different from `tests/fixtures/`: those two files are the minimal,
stable inputs the test suite asserts exact field values against, and should
stay small so tests don't churn. `samples/` is not read by the test suite at
all — it exists as a browsable reference for what each event type's field set
looks like (`User`, `IntegrityLevel`, `Hashes`, etc.), including fields the
minimal fixtures deliberately omit. Handy for manually exploring
`normalize_event()`'s output or trying out `--image`/`--user`/
`--integrity-level` filtering logic without needing a real `.evtx` file.

These are standalone `<Event>` XML documents, not `.evtx` binaries — feed them
to `normalize_event()` directly, not to `sysmon-parser parse` (which expects
an actual `.evtx` file):

```python
from sysmon_parser.events import normalize_event

xml_str = open("samples/01_process_create.xml", encoding="utf-8").read()
print(normalize_event(xml_str))
```

| File | Event ID | Type |
|---|---|---|
| `01_process_create.xml` | 1 | ProcessCreate |
| `03_network_connect.xml` | 3 | NetworkConnect |
| `05_process_terminate.xml` | 5 | ProcessTerminate |
| `07_image_load.xml` | 7 | ImageLoad |
| `08_create_remote_thread.xml` | 8 | CreateRemoteThread |
| `10_process_access.xml` | 10 | ProcessAccess |
| `11_file_create.xml` | 11 | FileCreate |
| `12_registry_event_create_key.xml` | 12 | RegistryEvent(CreateDeleteKey) |
| `13_registry_event_set_value.xml` | 13 | RegistryEvent(SetValue) |
| `17_pipe_event_created.xml` | 17 | PipeEvent(Created) |
| `22_dns_query.xml` | 22 | DnsQuery |
| `23_file_delete.xml` | 23 | FileDelete |

All events share a fictional host (`WORKSTATION01`), a single process tree
(`powershell.exe`, PID 4100, launched by `explorer.exe`), and made-up
IOC-flavored values (a suspicious LOLBin download, a registry Run-key
persistence, an `lsass.exe` access) purely to give the filters something
meaningful to match against — none of it is real telemetry.
