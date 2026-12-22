"""Bounded parsing for a user-provided onboarding document."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from openjarvis.core.batch1._shared import Batch01ValidationError

MAX_SOURCE_CHARS = 256_000
MAX_ROWS = 1000


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if not isinstance(key, str) or not key.strip() or key in result:
            raise Batch01ValidationError(
                "Record fields must be unique nonempty strings."
            )
        result[key] = value
    return result


def _read_csv(source: str) -> list[dict[str, Any]]:
    rows = csv.reader(io.StringIO(source, newline=""), strict=True)
    headers = [cell.strip() for cell in next(rows, [])]
    if not headers:
        raise Batch01ValidationError("CSV requires a header row.")
    _unique([(field, None) for field in headers])
    result = []
    for row in rows:
        if not row:
            continue
        if len(row) != len(headers):
            raise Batch01ValidationError("Every CSV row must match the header width.")
        result.append(dict(zip(headers, row, strict=True)))
        if len(result) > MAX_ROWS:
            raise Batch01ValidationError(f"Source exceeds {MAX_ROWS} records.")
    return result


def _read_yaml(source: str) -> Any:
    import yaml

    class _Loader(yaml.BaseLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise Batch01ValidationError("YAML aliases are not supported.")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            return _unique(self.construct_pairs(node, deep=deep))

    try:
        return yaml.load(source, Loader=_Loader)
    except yaml.YAMLError as exc:
        raise Batch01ValidationError("Invalid YAML document.") from exc


def parse_source(source: str, source_format: str) -> list[dict[str, Any]]:
    """Read JSON/YAML rows, CSV tables, or a titled Markdown document."""
    source = source.lstrip("\ufeff")
    if not source.strip() or len(source) > MAX_SOURCE_CHARS:
        raise Batch01ValidationError("Source is empty or too long.")
    try:
        if source_format == "json":
            value = json.loads(source, object_pairs_hook=_unique)
        elif source_format == "csv":
            value = _read_csv(source)
        elif source_format == "yaml":
            value = _read_yaml(source)
        elif source_format == "markdown":
            heading, _, body = source.lstrip().partition("\n")
            if (
                not heading.startswith("# ")
                or not heading[2:].strip()
                or not body.strip()
            ):
                raise Batch01ValidationError("Markdown requires a title and a body.")
            value = {"title": heading[2:].strip(), "content": body.strip()}
        else:
            raise Batch01ValidationError("Unsupported import source format.")
        records = [value] if isinstance(value, dict) else value
        if (
            not isinstance(records, list)
            or not records
            or len(records) > MAX_ROWS
            or any(not isinstance(record, dict) for record in records)
        ):
            raise Batch01ValidationError(
                f"Source must contain 1–{MAX_ROWS} record objects."
            )
        # Refuse invalid JSON values before they can enter SQLite or a response.
        json.dumps(records, allow_nan=False)
        return records
    except (csv.Error, ValueError, RecursionError) as exc:
        raise Batch01ValidationError("Invalid import source.") from exc
