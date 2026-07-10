from pathlib import Path

from sysmon_parser.events import normalize_event

FIXTURES = Path(__file__).parent / "fixtures"


def test_normalize_process_create():
    xml_str = (FIXTURES / "process_create.xml").read_text(encoding="utf-8")
    record = normalize_event(xml_str)

    assert record["event_id"] == 1
    assert record["event_type"] == "ProcessCreate"
    assert record["computer"] == "WORKSTATION01"
    assert record["time_created"] == "2026-07-10T12:00:00.123456Z"
    assert record["Image"] == r"C:\Windows\System32\cmd.exe"
    assert record["CommandLine"] == "cmd.exe /c whoami"


def test_normalize_network_connect():
    xml_str = (FIXTURES / "network_connect.xml").read_text(encoding="utf-8")
    record = normalize_event(xml_str)

    assert record["event_id"] == 3
    assert record["event_type"] == "NetworkConnect"
    assert record["DestinationIp"] == "93.184.216.34"
    assert record["DestinationPort"] == "443"


def test_unknown_event_id_falls_back():
    xml_str = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>999</EventID><EventRecordID>1</EventRecordID>
      <Computer>HOST</Computer><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System>
      <EventData/>
    </Event>"""
    record = normalize_event(xml_str)
    assert record["event_type"] == "Unknown"
