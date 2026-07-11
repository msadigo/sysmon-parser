# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Python CLI that parses Windows Sysmon events out of `.evtx` files into structured JSON, JSON Lines, or CSV, plus a quick summary-statistics mode. It wraps `python-evtx` (binary EVTX record extraction) with Sysmon-specific normalization.

## Commands

Set up (once):

```bash
python -m venv .venv
source .venv/Scripts/activate   # Windows Git Bash; use .venv\Scripts\Activate.ps1 in PowerShell
python -m pip install -e ".[dev]"
```

Day to day:

```bash
pytest                              # run all tests
pytest tests/test_events.py -q      # run one test file
pytest tests/test_events.py::test_normalize_process_create  # run a single test
ruff check src tests                # lint
sysmon-parser parse events.evtx --format jsonl --output events.jsonl   # default format
sysmon-parser parse events.evtx --format json --output events.json    # single JSON array
python -m sysmon_parser parse events.evtx --format csv --event-id 1 --event-id 3
sysmon-parser stats events.evtx --image cmd.exe --integrity-level medium
```

There is no real `.evtx` binary fixture in the repo (one is impractical to hand-author or fake); `reader.py`'s integration with `python-evtx` is exercised manually, not by the test suite. Unit tests instead feed pre-rendered Sysmon XML (as `python-evtx` would produce it) from `tests/fixtures/*.xml` directly into `events.py`.

## Architecture

Pipeline, one stage per module under `src/sysmon_parser/`:

1. **`reader.py`** — opens an `.evtx` file via `Evtx.Evtx`, yields the raw XML string for each record. Filters by `Provider Name` (default `Microsoft-Windows-Sysmon`) so it also works on `.evtx` files that mix channels.
2. **`events.py`** — `normalize_event(xml_str) -> dict`. Parses one `<Event>` XML document, pulls common fields from `<System>` (`event_id`, `event_type`, `computer`, `time_created`, `record_id`), and merges every `<Data Name="...">` under `<EventData>` in verbatim as top-level dict keys. `EVENT_ID_NAMES` maps numeric Sysmon event IDs (1–29, 255) to their documented names (ProcessCreate, NetworkConnect, etc.) — this is the source of truth for what `event_type` will read for a given ID; unmapped IDs fall back to `"Unknown"`.
3. **`writers.py`** — `write_jsonl` streams records out one JSON object per line. `write_json` writes a single JSON array and `write_csv` writes CSV; both must buffer all records first — `write_json` because a JSON array needs its closing bracket only after the last record, `write_csv` because the column set is the union of keys across every record (Sysmon event types have different fields, so there's no fixed schema).
4. **`cli.py`** — Click-based entry point (`sysmon-parser` / `python -m sysmon_parser`) with two commands, `parse` and `stats`. Both wire `reader` → `normalize_event` → filters → (write or summarize) as generators, so `--format jsonl` (the default) streams without buffering the whole file; `--format json`/`csv` and `stats` buffer. Filters (`--event-id`, `--image`, `--user`, `--integrity-level`) are shared between the two commands via a `_filter_options` decorator and applied in `_apply_filters`: each flag is repeatable and OR'd against its own values, AND'd against the other flags; `--image`/`--user` match as a case-insensitive substring, `--integrity-level` matches exactly (case-insensitive); a record missing the field a filter checks never matches. `--image` checks `Image`, `SourceImage`, and `TargetImage`, since event types like CreateRemoteThread and ProcessAccess carry the executable path under Source/TargetImage instead of Image. `stats` prints total record count, distinct computers, time range, and a per-`event_type` breakdown via `_summarize`, without writing full records.

Records carry no fixed schema beyond the four common fields — everything else is whatever `<Data Name>` keys that event type happened to emit, passed through untouched. Don't add per-event-type dataclasses/models unless a real need for stricter typing shows up.
