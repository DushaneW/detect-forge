"""Load telemetry from JSON Lines files."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


class EventError(ValueError):
    """A telemetry file could not be parsed."""


def load_events(path: Path, unwrap: str | None = None) -> list[dict[str, Any]]:
    """Read one JSON object per line.

    `unwrap` is a dotted path such as `winlog.event_data`; the object found
    there is merged into the top level so rules can use plain Sysmon field
    names like `Image` and `CommandLine`.
    """
    events = []
    # utf-8-sig: files written by PowerShell start with a BOM.
    with path.open(encoding="utf-8-sig") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise EventError(f"{path}:{lineno}: {exc.msg}") from exc
            if not isinstance(record, dict):
                raise EventError(f"{path}:{lineno}: expected a JSON object")
            events.append(_unwrap(record, unwrap) if unwrap else record)
    return events


def field_names(events: Iterable[Mapping[str, Any]]) -> list[str]:
    return sorted({key for event in events for key in event})


def _unwrap(record: dict[str, Any], dotted: str) -> dict[str, Any]:
    node: Any = record
    for key in dotted.split("."):
        node = node.get(key) if isinstance(node, dict) else None
    if not isinstance(node, dict):
        return record
    return {**record, **node}
