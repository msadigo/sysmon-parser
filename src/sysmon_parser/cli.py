"""Command-line entry point: sysmon-parser parse|stats INPUT.evtx [options]."""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Iterable, Iterator

import click

from sysmon_parser.events import normalize_event
from sysmon_parser.reader import iter_record_xml
from sysmon_parser.writers import write_csv, write_json, write_jsonl


_IMAGE_FIELDS = ("Image", "SourceImage", "TargetImage")


def _apply_filters(
    records: Iterable[dict],
    event_ids: tuple[int, ...],
    images: tuple[str, ...],
    users: tuple[str, ...],
    integrity_levels: tuple[str, ...],
) -> Iterator[dict]:
    """Narrow a stream of normalized records by event ID and/or Sysmon fields.

    Each filter is OR'd across its own repeated values, AND'd against the others.
    Image/User match as a case-insensitive substring; IntegrityLevel matches exactly
    (case-insensitive). Records missing the relevant field never match. --image checks
    Image, SourceImage, and TargetImage, since event types like CreateRemoteThread and
    ProcessAccess carry the executable path under Source/TargetImage instead of Image.
    """
    if event_ids:
        id_filter = set(event_ids)
        records = (r for r in records if r["event_id"] in id_filter)
    if images:
        needles = tuple(i.lower() for i in images)
        records = (
            r
            for r in records
            if any(n in r.get(field, "").lower() for field in _IMAGE_FIELDS for n in needles)
        )
    if users:
        needles = tuple(u.lower() for u in users)
        records = (r for r in records if any(n in r.get("User", "").lower() for n in needles))
    if integrity_levels:
        levels = {lvl.lower() for lvl in integrity_levels}
        records = (r for r in records if r.get("IntegrityLevel", "").lower() in levels)
    return records


def _summarize(records: Iterable[dict]) -> dict:
    """Reduce a stream of normalized records to quick summary statistics."""
    total = 0
    by_type: Counter[str] = Counter()
    computers: set[str] = set()
    first_seen = last_seen = ""

    for record in records:
        total += 1
        by_type[record["event_type"]] += 1
        if record["computer"]:
            computers.add(record["computer"])
        time_created = record["time_created"]
        if time_created:
            if not first_seen or time_created < first_seen:
                first_seen = time_created
            if time_created > last_seen:
                last_seen = time_created

    return {
        "total": total,
        "by_type": by_type,
        "computers": computers,
        "first_seen": first_seen,
        "last_seen": last_seen,
    }


def _filter_options(fn):
    """Shared --event-id/--image/--user/--integrity-level options for parse and stats."""
    fn = click.option(
        "--event-id",
        "event_ids",
        multiple=True,
        type=int,
        help="Only include this Sysmon event ID. Repeatable.",
    )(fn)
    fn = click.option(
        "--image",
        "images",
        multiple=True,
        help="Only include events whose Image, SourceImage, or TargetImage field "
        "contains this substring (case-insensitive). Repeatable.",
    )(fn)
    fn = click.option(
        "--user",
        "users",
        multiple=True,
        help="Only include events whose User field contains this substring "
        "(case-insensitive). Repeatable.",
    )(fn)
    fn = click.option(
        "--integrity-level",
        "integrity_levels",
        multiple=True,
        help="Only include events whose IntegrityLevel field matches exactly "
        "(case-insensitive). Repeatable.",
    )(fn)
    return fn


def _filtered_records(
    input_path: str,
    event_ids: tuple[int, ...],
    images: tuple[str, ...],
    users: tuple[str, ...],
    integrity_levels: tuple[str, ...],
) -> Iterator[dict]:
    records = (normalize_event(xml_str) for xml_str in iter_record_xml(input_path))
    return _apply_filters(records, event_ids, images, users, integrity_levels)


@click.group()
def main() -> None:
    pass


@main.command()
@click.argument("input_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "jsonl", "csv"]),
    default="jsonl",
    help="Output format: 'json' (single JSON array, buffers), 'jsonl' (one JSON "
    "object per line, streams; default), or 'csv' (buffers to compute the column "
    "union).",
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write to this file instead of stdout.",
)
@_filter_options
def parse(
    input_path: str,
    output_format: str,
    output_path: str | None,
    event_ids: tuple[int, ...],
    images: tuple[str, ...],
    users: tuple[str, ...],
    integrity_levels: tuple[str, ...],
) -> None:
    """Parse INPUT_PATH (a Sysmon .evtx file) into JSON, JSON Lines, or CSV."""
    records = _filtered_records(input_path, event_ids, images, users, integrity_levels)

    out = open(output_path, "w", newline="", encoding="utf-8") if output_path else sys.stdout
    try:
        writer = {"json": write_json, "jsonl": write_jsonl, "csv": write_csv}[output_format]
        count = writer(records, out)
    finally:
        if output_path:
            out.close()

    click.echo(f"wrote {count} records", err=True)


@main.command()
@click.argument("input_path", type=click.Path(exists=True, dir_okay=False))
@_filter_options
def stats(
    input_path: str,
    event_ids: tuple[int, ...],
    images: tuple[str, ...],
    users: tuple[str, ...],
    integrity_levels: tuple[str, ...],
) -> None:
    """Print quick summary statistics for INPUT_PATH without writing full records."""
    records = _filtered_records(input_path, event_ids, images, users, integrity_levels)
    summary = _summarize(records)

    click.echo(f"Total events: {summary['total']}")
    click.echo(f"Computers: {', '.join(sorted(summary['computers'])) or '(none)'}")
    click.echo(f"Time range: {summary['first_seen'] or '(none)'} to {summary['last_seen'] or '(none)'}")
    click.echo("By event type:")
    for event_type, count in summary["by_type"].most_common():
        click.echo(f"  {count:>6}  {event_type}")


if __name__ == "__main__":
    main()
