"""Normalize raw Sysmon event XML into flat dicts."""

from __future__ import annotations

from xml.etree import ElementTree as ET

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon - Event ID reference
EVENT_ID_NAMES = {
    1: "ProcessCreate",
    2: "FileCreateTime",
    3: "NetworkConnect",
    4: "SysmonServiceStateChange",
    5: "ProcessTerminate",
    6: "DriverLoad",
    7: "ImageLoad",
    8: "CreateRemoteThread",
    9: "RawAccessRead",
    10: "ProcessAccess",
    11: "FileCreate",
    12: "RegistryEvent(CreateDeleteKey)",
    13: "RegistryEvent(SetValue)",
    14: "RegistryEvent(RenameKey)",
    15: "FileCreateStreamHash",
    16: "ServiceConfigurationChange",
    17: "PipeEvent(Created)",
    18: "PipeEvent(Connected)",
    19: "WmiEvent(WmiEventFilter)",
    20: "WmiEvent(WmiEventConsumer)",
    21: "WmiEvent(WmiEventConsumerToFilter)",
    22: "DnsQuery",
    23: "FileDelete",
    24: "ClipboardChange",
    25: "ProcessTampering",
    26: "FileDeleteDetected",
    27: "FileBlockExecutable",
    28: "FileBlockShredding",
    29: "FileExecutableDetected",
    255: "Error",
}


def normalize_event(xml_str: str) -> dict:
    """Parse one <Event> XML document into a flat, JSON/CSV-friendly dict.

    Fields common to every Sysmon event (event_id, event_type, computer,
    time_created, record_id) are pulled from <System>. Everything under
    <EventData> is merged in verbatim, keyed by its `Name` attribute.
    """
    root = ET.fromstring(xml_str)
    system = root.find("e:System", _NS)
    event_id = int(system.findtext("e:EventID", default="0", namespaces=_NS))
    time_created = system.find("e:TimeCreated", _NS)

    record = {
        "event_id": event_id,
        "event_type": EVENT_ID_NAMES.get(event_id, "Unknown"),
        "record_id": system.findtext("e:EventRecordID", default="", namespaces=_NS),
        "computer": system.findtext("e:Computer", default="", namespaces=_NS),
        "time_created": time_created.get("SystemTime") if time_created is not None else "",
    }

    event_data = root.find("e:EventData", _NS)
    if event_data is not None:
        for data in event_data.findall("e:Data", _NS):
            name = data.get("Name")
            if name:
                record[name] = data.text or ""

    return record
