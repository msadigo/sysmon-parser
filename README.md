# sysmon-parser

Parse Windows Sysmon events out of `.evtx` files into structured JSON Lines or CSV.

## Install

```bash
pip install -e ".[dev]"
```

## Usage

```bash
sysmon-parser parse events.evtx --format json --output events.jsonl
sysmon-parser parse events.evtx --format csv --event-id 1 --event-id 3 --output events.csv
```

Without `--output`, records are written to stdout. Without `--event-id`, all Sysmon
event types are included.

## Development

```bash
pytest
ruff check src tests
```
