import io

from sysmon_parser.writers import write_csv, write_jsonl


def test_write_jsonl():
    out = io.StringIO()
    count = write_jsonl([{"a": 1}, {"a": 2, "b": "x"}], out)
    lines = out.getvalue().splitlines()

    assert count == 2
    assert lines == ['{"a": 1}', '{"a": 2, "b": "x"}']


def test_write_csv_unions_columns():
    out = io.StringIO()
    count = write_csv([{"a": 1}, {"a": 2, "b": "x"}], out)
    lines = out.getvalue().splitlines()

    assert count == 2
    assert lines[0] == "a,b"
    assert lines[1] == "1,"
    assert lines[2] == "2,x"


def test_write_csv_empty():
    out = io.StringIO()
    count = write_csv([], out)
    assert count == 0
    assert out.getvalue() == ""
