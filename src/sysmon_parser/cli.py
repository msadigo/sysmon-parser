"""Command-line entry point: sysmon-parser parse INPUT.evtx [options]."""

from __future__ import annotations

import sys

import click

from sysmon_parser.events import normalize_event
from sysmon_parser.reader import iter_record_xml
from sysmon_parser.writers import write_csv, write_jsonl


@click.group()
def main() -> None:
    pass


@main.command()
@click.argument("input_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "csv"]),
    default="json",
    help="Output format (default: json / JSON Lines).",
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write to this file instead of stdout.",
)
@click.option(
    "--event-id",
    "event_ids",
    multiple=True,
    type=int,
    help="Only include this Sysmon event ID. Repeatable.",
)
def parse(input_path: str, output_format: str, output_path: str | None, event_ids: tuple[int, ...]) -> None:
    """Parse INPUT_PATH (a Sysmon .evtx file) into JSON or CSV."""
    id_filter = set(event_ids) or None

    records = (normalize_event(xml_str) for xml_str in iter_record_xml(input_path))
    if id_filter is not None:
        records = (r for r in records if r["event_id"] in id_filter)

    out = open(output_path, "w", newline="", encoding="utf-8") if output_path else sys.stdout
    try:
        writer = write_csv if output_format == "csv" else write_jsonl
        count = writer(records, out)
    finally:
        if output_path:
            out.close()

    click.echo(f"wrote {count} records", err=True)


if __name__ == "__main__":
    main()
