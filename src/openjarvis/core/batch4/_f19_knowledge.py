"""Tenant-scoped destination for reviewed F19 knowledge imports."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

from openjarvis.connectors.store import KnowledgeStore


class KnowledgeIndexUnavailable(RuntimeError):
    """The tenant's knowledge index could not complete the operation."""


class ImportKnowledgeIndex:
    def __init__(self, platform_db: str | Path) -> None:
        db = Path(platform_db).resolve()
        self._root = db.parent / f"{db.name}.onboarding-knowledge"

    def _path(self, tenant_id: str) -> Path:
        partition = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()
        return self._root / f"{partition}.sqlite3"

    @staticmethod
    def _source(item_id: str) -> str:
        return f"onboarding:{item_id}"

    def install(self, tenant_id: str, item_id: str, rows: list[dict[str, Any]]) -> int:
        """Write stable rows; the caller publishes them only after session commit."""
        try:
            self._root.mkdir(mode=0o700, parents=True, exist_ok=True)
            with KnowledgeStore(self._path(tenant_id)) as store:
                for idx, row in enumerate(rows):
                    identity = f"{item_id}:{idx}"
                    store.store(
                        row["content"],
                        title=row["title"],
                        source=self._source(item_id),
                        source_id=identity,
                        doc_id=identity,
                        doc_type="onboarding_knowledge",
                    )
        except (OSError, sqlite3.Error) as exc:
            raise KnowledgeIndexUnavailable() from exc
        return len(rows)

    def search(self, tenant_id: str, item_id: str, query: str) -> list[dict[str, str]]:
        db = self._path(tenant_id)
        if not db.is_file():
            raise KnowledgeIndexUnavailable()
        try:
            with KnowledgeStore(db) as store:
                matches = store.retrieve(query, source=self._source(item_id), top_k=10)
        except (OSError, sqlite3.Error) as exc:
            raise KnowledgeIndexUnavailable() from exc
        return [
            {"title": str(match.metadata["title"]), "excerpt": match.content[:300]}
            for match in matches
        ]

    def delete(self, tenant_id: str, item_id: str) -> None:
        db = self._path(tenant_id)
        if db.is_file():
            try:
                with KnowledgeStore(db) as store:
                    store.delete_by_source(self._source(item_id))
            except (OSError, sqlite3.Error) as exc:
                raise KnowledgeIndexUnavailable() from exc
