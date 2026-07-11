# HANDOFF

## What we built

A Python CLI, `sysmon-parser`, that parses Windows Sysmon events out of `.evtx` files
and writes them out as structured JSON Lines or CSV. Scaffolded from an empty
directory in this session; committed as `b862017`.

Pipeline (`src/sysmon_parser/`):

- **`reader.py`** — opens an `.evtx` file with `python-evtx` and yields the raw XML
  string for each record, filtered to `Provider Name="Microsoft-Windows-Sysmon"` by
  default.
- **`events.py`** — `normalize_event(xml_str)` parses one `<Event>` document into a
  flat dict: common fields (`event_id`, `event_type`, `computer`, `time_created`,
  `record_id`) pulled from `<System>`, plus every `<Data Name="...">` under
  `<EventData>` merged in verbatim. `EVENT_ID_NAMES` maps Sysmon's numeric event IDs
  (1–29, 255) to their documented names (ProcessCreate, NetworkConnect, etc.).
- **`writers.py`** — `write_jsonl` streams one JSON object per line;  `write_csv`
  buffers all records first (it needs the union of every record's keys as columns,
  since different Sysmon event types carry different fields).
- **`cli.py`** — Click-based entry point (`sysmon-parser` / `python -m sysmon_parser`),
  wires reader → normalize → optional `--event-id` filter → writer as a generator
  chain (JSON path streams; CSV path buffers inside `write_csv`).

Tests (`tests/`) exercise `events.py` and `writers.py` against hand-authored XML
fixtures in `tests/fixtures/` (a `ProcessCreate` and a `NetworkConnect` event). 6
tests, all passing; `ruff check` clean.

## How to use it

```bash
python -m venv .venv
source .venv/Scripts/activate   # Windows Git Bash; .venv\Scripts\Activate.ps1 in PowerShell
python -m pip install -e ".[dev]"

sysmon-parser parse events.evtx --format json --output events.jsonl
sysmon-parser parse events.evtx --format csv --event-id 1 --event-id 3 --output events.csv
# no --output -> writes to stdout; no --event-id -> includes every event type
```

Dev loop:

```bash
pytest                                                        # all tests
pytest tests/test_events.py::test_normalize_process_create    # one test
ruff check src tests                                          # lint
```

## What's left to do

- **`reader.py` ↔ `python-evtx` binary integration is now verified against a real
  `.evtx` file**, but not a real *Sysmon* one — this machine has no Sysmon installed
  (no `Microsoft-Windows-Sysmon%4Operational.evtx`, no Sysmon service). Verified
  instead against a live copy of `Application.evtx`, exported via
  `wevtutil epl Application <path>` (the live file in `winevt\Logs` is locked by the
  Event Log service — direct `open()` gets `PermissionError`; `wevtutil epl` is the
  standard way to get an offline-readable snapshot). Against ~5000 real records:
  binary parsing, `normalize_event`, `write_jsonl`, and `write_csv` all ran with zero
  errors, and the CLI's default `Microsoft-Windows-Sysmon` provider filter correctly
  produced `wrote 0 records` (this log has no Sysmon-provider events) rather than
  crashing. **Still open:** no genuine Sysmon-shaped event has been run through the
  tool, so `EVENT_ID_NAMES` and the `<EventData>` field-merging are only confirmed
  against hand-authored fixtures for the Sysmon case specifically. To close this gap,
  either install Sysmon on a test machine and export
  `Microsoft-Windows-Sysmon%4Operational.evtx`, or source a sample Sysmon `.evtx`
  from elsewhere. Once available, worth generating a small sanitized fixture from it
  (kept out of git via `.gitignore`'s `*.evtx` if large/sensitive, or committed if
  small and sanitized).
- **CSV output buffers the entire file in memory** to compute the column union before
  writing (see `writers.py` docstring). Fine for typical Sysmon logs; would need a
  two-pass or fixed-schema approach for very large files.
- **No packaging/release setup** — installable via `pip install -e .` only, no
  published wheel, no CI workflow.
- **No progress/streaming feedback** for large `.evtx` files beyond the final
  `wrote N records` line.
- **`EVENT_ID_NAMES`** covers the documented Sysmon event IDs as of this session;
  double check against the Sysmon version in use if new event types appear as
  `"Unknown"`.
- **Git identity was set locally to `adigoyakubuattah@gmail.com` / "Adigo Yakubu
  Attah"** (see decisions below) — confirm that's the identity you want attached to
  commits in this repo, or update it.
- No remote configured — repo is local-only (`git init`, no `git remote add` run).

## Decisions made and why

- **Python**, chosen by you over Go/Node/Rust — fits quick scripting and has a
  ready-made `.evtx` parsing library (`python-evtx`).
- **Scope: EVTX → JSON/CSV**, chosen by you over "already-exported XML" or
  "syslog/forwarded JSON" inputs — the tool reads raw binary `.evtx` files directly,
  which is the more general/harder case and subsumes the XML-input case (the XML
  normalization logic in `events.py` is reused either way).
- **`python-evtx` for binary parsing** rather than hand-rolling an EVTX reader —
  it's the standard library for this in Python and handles the binary chunk/record
  format so `events.py` only has to deal with XML.
- **Click for the CLI** — standard, low-boilerplate choice for a single-command tool
  with a few options; no strong reason to prefer argparse/typer here.
- **Flat, schema-less record dicts** instead of per-event-type dataclasses/models —
  Sysmon's ~20 event types each carry different fields, and a flat dict merged
  straight from `<Data Name>` avoids maintaining a model per event type for no clear
  benefit yet. Revisit only if callers need stricter typing.
- **JSON streams, CSV buffers** — a deliberate asymmetry: JSONL has no shared-schema
  requirement so it can stream record-by-record, but CSV needs to know every column
  up front, forcing a full buffer in `write_csv`.
- **Default provider filter (`Microsoft-Windows-Sysmon`) in `reader.py`** — so the
  tool still behaves correctly if pointed at an `.evtx` file that mixes Sysmon with
  other channels/providers, not just a pure Sysmon-operational log export.
- **Tests use hand-authored XML fixtures, not a real `.evtx` binary** — a valid EVTX
  binary (chunks, checksums) isn't practical to hand-author or fake, and no sample
  file was available in this session. The fixtures mirror the XML `python-evtx`
  actually emits, so `events.py`/`writers.py` are well covered; `reader.py`'s
  integration with the binary format is the one untested seam (see "What's left").
- **Git identity set locally (not `--global`)** — avoided a machine-wide config
  change; scoped to this repo only, using the email you provided in this
  conversation.
