"""Write normalized event dicts out as JSON Lines or CSV."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable
from typing import TextIO


def write_jsonl(records: Iterable[dict], out: TextIO) -> int:
    """Write one JSON object per line. Returns the number of records written."""
    count = 0
    for record in records:
        out.write(json.dumps(record, ensure_ascii=False))
        out.write("\n")
        count += 1
    return count


def write_csv(records: Iterable[dict], out: TextIO) -> int:
    """Write records as CSV. Column set is the union of all record keys, so this
    buffers every record in memory to determine headers before writing rows.
    """
    buffered = list(records)
    if not buffered:
        return 0

    fieldnames = _ordered_fieldnames(buffered)
    writer = csv.DictWriter(out, fieldnames=fieldnames, restval="", extrasaction="ignore")
    writer.writeheader()
    for record in buffered:
        writer.writerow(record)
    return len(buffered)


def _ordered_fieldnames(records: list[dict]) -> list[str]:
    seen: dict[str, None] = {}
    for record in records:
        for key in record:
            seen[key] = None
    return list(seen)
