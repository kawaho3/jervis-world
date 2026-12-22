"""Health check tests for all data source connectors.

Verifies that each connector can be instantiated, reports connection
status correctly, and has the required interface methods.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from openjarvis.connectors.store import KnowledgeStore

# All connectors that should be testable without credentials
_LOCAL_CONNECTORS = [
    ("apple_notes", "openjarvis.connectors.apple_notes", "AppleNotesConnector"),
    ("imessage", "openjarvis.connectors.imessage", "IMessageConnector"),
]

_TOKEN_CONNECTORS = [
    ("gmail_imap", "openjarvis.connectors.gmail_imap", "GmailIMAPConnector"),
    ("outlook", "openjarvis.connectors.outlook", "OutlookConnector"),
    ("slack", "openjarvis.connectors.slack_connector", "SlackConnector"),
    ("notion", "openjarvis.connectors.notion", "NotionConnector"),
    ("granola", "openjarvis.connectors.granola", "GranolaConnector"),
    ("gdrive", "openjarvis.connectors.gdrive", "GDriveConnector"),
    ("gcalendar", "openjarvis.connectors.gcalendar", "GCalendarConnector"),
    ("gcontacts", "openjarvis.connectors.gcontacts", "GContactsConnector"),
    ("dropbox", "openjarvis.connectors.dropbox", "DropboxConnector"),
]

_ALL_CONNECTORS = _LOCAL_CONNECTORS + _TOKEN_CONNECTORS


@pytest.mark.parametrize(
    "connector_id,module_path,class_name",
    _ALL_CONNECTORS,
    ids=[c[0] for c in _ALL_CONNECTORS],
)
def test_connector_instantiates(
    connector_id: str,
    module_path: str,
    class_name: str,
) -> None:
    """Every connector can be instantiated without errors."""
    import importlib

    mod = importlib.import_module(module_path)
    cls = getattr(mod, class_name)
    instance = cls()
    assert instance is not None


@pytest.mark.parametrize(
    "connector_id,module_path,class_name",
    _ALL_CONNECTORS,
    ids=[c[0] for c in _ALL_CONNECTORS],
)
def test_connector_has_required_methods(
    connector_id: str,
    module_path: str,
    class_name: str,
) -> None:
    """Every connector implements the BaseConnector interface."""
    import importlib

    mod = importlib.import_module(module_path)
    cls = getattr(mod, class_name)
    instance = cls()
    assert hasattr(instance, "is_connected")
    assert hasattr(instance, "disconnect")
    assert hasattr(instance, "sync")
    assert hasattr(instance, "sync_status")
    assert callable(instance.is_connected)
    assert callable(instance.disconnect)
    assert callable(instance.sync)


@pytest.mark.parametrize(
    "connector_id,module_path,class_name",
    _TOKEN_CONNECTORS,
    ids=[c[0] for c in _TOKEN_CONNECTORS],
)
def test_connector_not_connected_without_creds(
    connector_id: str,
    module_path: str,
    class_name: str,
) -> None:
    """Token connectors report not connected without credentials."""
    import importlib

    mod = importlib.import_module(module_path)
    cls = getattr(mod, class_name)
    # Use a temp credentials path that doesn't exist
    try:
        instance = cls(credentials_path="/fixtures/nonexistent_creds.json")
    except TypeError:
        instance = cls()
    assert instance.is_connected() is False


@pytest.mark.parametrize(
    "connector_id,module_path,class_name",
    _ALL_CONNECTORS,
    ids=[c[0] for c in _ALL_CONNECTORS],
)
def test_connector_has_metadata(
    connector_id: str,
    module_path: str,
    class_name: str,
) -> None:
    """Every connector has connector_id, display_name, and auth_type."""
    import importlib

    mod = importlib.import_module(module_path)
    cls = getattr(mod, class_name)
    assert hasattr(cls, "connector_id")
    assert hasattr(cls, "display_name")
    assert hasattr(cls, "auth_type")
    assert cls.connector_id == connector_id
    assert isinstance(cls.display_name, str)
    assert cls.auth_type in ("oauth", "local", "bridge", "filesystem")


@pytest.fixture
def indexed_store_path(tmp_path: Path) -> Path:
    """Seed an isolated SQLite store through the public connector storage API."""
    db_path = tmp_path / "knowledge.db"
    with KnowledgeStore(db_path) as store:
        assert store.count() == 0
        assert store.distinct_sources() == []
        store.store("oatmeal recipe", source="apple_notes", source_id="note-1")
        store.store(
            "oatmeal ingredients",
            source="apple_notes",
            source_id="note-1",
            chunk_index=1,
        )
        store.store("oatmeal shopping list", source="notion", source_id="page-1")
    return db_path


def test_knowledge_store_retains_chunks_and_sources(indexed_store_path: Path) -> None:
    """Counts and source discovery survive closing and reopening the store."""
    with KnowledgeStore(indexed_store_path) as store:
        assert store.count() == 3
        assert store.distinct_sources() == ["apple_notes", "notion"]


def test_knowledge_store_sources_have_searchable_chunks(
    indexed_store_path: Path,
) -> None:
    """FTS finds both notes chunks without leaking matches from another source."""
    with KnowledgeStore(indexed_store_path) as store:
        notes = store.retrieve("oatmeal", source="apple_notes")
        assert sorted((row.source, row.content) for row in notes) == [
            ("apple_notes", "oatmeal ingredients"),
            ("apple_notes", "oatmeal recipe"),
        ]
        pages = store.retrieve("oatmeal", source="notion")
        assert [(row.source, row.content) for row in pages] == [
            ("notion", "oatmeal shopping list"),
        ]
        assert store.retrieve("oatmeal", source="unindexed") == []
