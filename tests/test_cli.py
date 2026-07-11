from pathlib import Path

from sysmon_parser.cli import _apply_filters, _summarize
from sysmon_parser.events import normalize_event

FIXTURES = Path(__file__).parent / "fixtures"

RECORDS = [
    {
        "event_id": 1,
        "event_type": "ProcessCreate",
        "computer": "HOST1",
        "time_created": "2026-01-01T00:00:00Z",
        "Image": r"C:\Windows\System32\cmd.exe",
        "User": "NT AUTHORITY\\SYSTEM",
        "IntegrityLevel": "System",
    },
    {
        "event_id": 3,
        "event_type": "NetworkConnect",
        "computer": "HOST1",
        "time_created": "2026-01-01T00:01:00Z",
        "Image": r"C:\Windows\System32\svchost.exe",
        "User": "NT AUTHORITY\\SYSTEM",
        "IntegrityLevel": "System",
    },
    {
        "event_id": 1,
        "event_type": "ProcessCreate",
        "computer": "HOST2",
        "time_created": "2026-01-01T00:02:00Z",
        "Image": r"C:\Users\alice\Downloads\evil.exe",
        "User": "HOST2\\alice",
        "IntegrityLevel": "Medium",
    },
    {
        # DriverLoad carries no Image/User/IntegrityLevel field, unlike the others.
        "event_id": 6,
        "event_type": "DriverLoad",
        "computer": "HOST2",
        "time_created": "2026-01-01T00:03:00Z",
    },
]


def test_apply_filters_no_filters_passes_everything():
    assert list(_apply_filters(RECORDS, (), (), (), ())) == RECORDS


def test_apply_filters_by_event_id():
    result = list(_apply_filters(RECORDS, (1,), (), (), ()))
    assert [r["computer"] for r in result] == ["HOST1", "HOST2"]


def test_apply_filters_by_image_substring_case_insensitive():
    result = list(_apply_filters(RECORDS, (), ("EVIL",), (), ()))
    assert len(result) == 1
    assert result[0]["Image"].endswith("evil.exe")


def test_apply_filters_by_image_matches_source_and_target_image():
    create_remote_thread = {
        "event_id": 8,
        "event_type": "CreateRemoteThread",
        "computer": "HOST1",
        "time_created": "2026-01-01T00:04:00Z",
        "SourceImage": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "TargetImage": r"C:\Windows\System32\lsass.exe",
    }
    records = [*RECORDS, create_remote_thread]

    result = list(_apply_filters(records, (), ("lsass",), (), ()))
    assert result == [create_remote_thread]

    result = list(_apply_filters(records, (), ("powershell",), (), ()))
    assert result == [create_remote_thread]


def test_apply_filters_by_user():
    result = list(_apply_filters(RECORDS, (), (), ("alice",), ()))
    assert len(result) == 1
    assert result[0]["User"] == "HOST2\\alice"


def test_apply_filters_by_integrity_level_exact_case_insensitive():
    result = list(_apply_filters(RECORDS, (), (), (), ("system",)))
    assert len(result) == 2
    assert all(r["IntegrityLevel"] == "System" for r in result)


def test_apply_filters_excludes_records_missing_the_field():
    result = list(_apply_filters(RECORDS, (), (), (), ("medium", "system")))
    assert len(result) == 3
    assert all(r["event_type"] != "DriverLoad" for r in result)


def test_apply_filters_combines_with_and():
    result = list(_apply_filters(RECORDS, (1,), (), (), ("system",)))
    assert len(result) == 1
    assert result[0]["computer"] == "HOST1"


def test_apply_filters_against_real_fixtures():
    process_create = normalize_event((FIXTURES / "process_create.xml").read_text(encoding="utf-8"))
    network_connect = normalize_event((FIXTURES / "network_connect.xml").read_text(encoding="utf-8"))

    result = list(_apply_filters([process_create, network_connect], (), ("cmd.exe",), (), ()))
    assert result == [process_create, network_connect]

    result = list(_apply_filters([process_create, network_connect], (3,), (), (), ()))
    assert result == [network_connect]


def test_summarize():
    summary = _summarize(RECORDS)

    assert summary["total"] == 4
    assert summary["computers"] == {"HOST1", "HOST2"}
    assert summary["first_seen"] == "2026-01-01T00:00:00Z"
    assert summary["last_seen"] == "2026-01-01T00:03:00Z"
    assert summary["by_type"]["ProcessCreate"] == 2
    assert summary["by_type"]["NetworkConnect"] == 1
    assert summary["by_type"]["DriverLoad"] == 1


def test_summarize_empty():
    summary = _summarize([])

    assert summary["total"] == 0
    assert summary["computers"] == set()
    assert summary["first_seen"] == ""
    assert summary["last_seen"] == ""
    assert summary["by_type"].most_common() == []
