import pytest

from detect_forge.events import EventError, field_names, load_events


def test_skips_blank_lines_and_reads_bom(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_bytes(b'\xef\xbb\xbf{"Image": "a.exe"}\n\n{"Image": "b.exe", "User": "x"}\n')
    events = load_events(path)
    assert events == [{"Image": "a.exe"}, {"Image": "b.exe", "User": "x"}]
    assert field_names(events) == ["Image", "User"]


def test_reports_line_number(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"a": 1}\n{broken\n', encoding="utf-8")
    with pytest.raises(EventError, match=r"events.jsonl:2:"):
        load_events(path)


def test_rejects_non_objects(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(EventError, match="expected a JSON object"):
        load_events(path)


def test_unwrap_lifts_nested_fields(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"host": "ws1", "winlog": {"event_data": {"Image": "a.exe"}}}\n{"host": "ws2"}\n',
        encoding="utf-8",
    )
    first, second = load_events(path, unwrap="winlog.event_data")
    assert first["Image"] == "a.exe"
    assert first["host"] == "ws1"
    assert second == {"host": "ws2"}
