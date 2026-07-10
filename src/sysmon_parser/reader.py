"""Read raw event records out of a Sysmon .evtx file."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import Evtx.Evtx as evtx

SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"


def iter_record_xml(evtx_path: str | Path, provider: str | None = SYSMON_PROVIDER) -> Iterator[str]:
    """Yield the raw XML string for each record in an .evtx file.

    If ``provider`` is set, records from other providers (e.g. an .evtx file that
    mixes Sysmon with other Application/Security channel events) are skipped.
    """
    with evtx.Evtx(str(evtx_path)) as log:
        for record in log.records():
            xml_str = record.xml()
            if provider is not None and provider not in xml_str:
                continue
            yield xml_str
