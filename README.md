# sysmon-parser

Parse Windows Sysmon events out of `.evtx` files into structured JSON, JSON Lines, or
CSV.

## Install

```bash
pip install -e ".[dev]"
```

## Usage

```bash
sysmon-parser parse events.evtx --format jsonl --output events.jsonl   # default format
sysmon-parser parse events.evtx --format json --output events.json    # single JSON array
sysmon-parser parse events.evtx --format csv --event-id 1 --event-id 3 --output events.csv
sysmon-parser stats events.evtx                                       # quick summary, no output file
```

Without `--output`, records are written to stdout. Without `--event-id`, all Sysmon
event types are included.

Both `parse` and `stats` accept the same filters, repeatable and AND'd together:

```bash
--event-id 1 --event-id 3          # only these Sysmon event IDs
--image cmd.exe                    # Image/SourceImage/TargetImage field contains this substring (case-insensitive)
--user alice                       # User field contains this substring (case-insensitive)
--integrity-level medium           # IntegrityLevel field matches exactly (case-insensitive)
```

A record missing the field a filter checks (e.g. `--user` on an event type with no
`User` field) never matches that filter.

## Development

```bash
pytest
ruff check src tests
```
