"""F02 through both real ASGI workers, the editor and the configured database."""

import json
from pathlib import Path

from openjarvis.server.batch1_f02_routes import ALIAS_PREFIX, PRIMARY_PREFIX


def test_scan_replay_across_workers_and_stream(exercise_feature):
    contract = json.loads(
        (
            Path(__file__).resolve().parents[3]
            / "frontend/src/pages/contracts/R38-F02.json"
        ).read_text(encoding="utf-8")
    )
    payload = {**contract["create"], "server_url": "https://1.1.1.1/mcp"}
    changed = {"schema_json": {"type": "string"}}

    def inspect(client, headers, result):
        assert result["version"] == 1
        assert result["payload"]["schema_json"] == payload["schema_json"]
        url = f"{PRIMARY_PREFIX}/{result['id']}"
        stream = f"{ALIAS_PREFIX}/stream"
        update = {**contract["update"], "capabilities": ["read"], "expected_version": 1}
        saved = client.request(contract["method"], url, headers=headers, json=update)
        assert saved.status_code == 200
        assert saved.json()["version"] == 2
        assert saved.json()["audit_checksum"] != result["audit_checksum"]
        assert client.put(url, headers=headers, json=update).status_code == 409
        assert (
            client.post(
                stream, headers=headers, json={**payload, **changed}
            ).status_code
            == 409
        )
        replay = client.post(stream, headers=headers, json=payload)
        assert replay.status_code == 200
        events = [
            json.loads(s[6:])["data"]
            for s in replay.text.splitlines()
            if s.startswith("data: ")
        ]
        assert [e["phase"] for e in events] == ["started", "completed"]
        assert events[-1]["replayed"] is True
        assert events[-1]["id"] == result["id"]
        assert events[-1]["version"] == 2
        assert client.get(PRIMARY_PREFIX, headers=headers).json()["count"] == 1
        for bad in ("http://[", "http://user:pass@1.1.1.1", "https://1.1.1.1:70000"):
            response = client.post(
                PRIMARY_PREFIX,
                headers={**headers, "Idempotency-Key": "unsafe"},
                json={**payload, "server_url": bad},
            )
            assert response.status_code == 400
            assert "user:pass" not in response.text
        invalid = client.post(
            PRIMARY_PREFIX, headers=headers, json={**payload, "tool_name": " "}
        )
        assert invalid.status_code == 422

    exercise_feature(2, PRIMARY_PREFIX, payload, changed, inspect=inspect)


def test_malformed_record_aborts_transaction(repository_db):
    import uuid

    import pytest

    from openjarvis.core.batch1.f02_mcp_gateway import MCPGatewayRepository

    repo = MCPGatewayRepository(repository_db)
    request = {
        "tenant_id": uuid.uuid4().hex,
        "idempotency_key": "retry",
        "tool_name": "weather",
        "server_url": "https://1.1.1.1/mcp",
        "scan_status": "SAFE",
        "risk_score": 0,
        "payload_hash": "initial",
        "audit_checksum": "checksum",
        "payload_json": "{",
    }
    with pytest.raises(json.JSONDecodeError):
        repo.create(request)
    assert repo.get_by_idempotency_key(request["tenant_id"], "retry") is None
    saved = repo.create({**request, "payload_json": "{}"})
    assert saved["version"] == 1
    reopened = MCPGatewayRepository(repository_db)
    assert reopened.get_by_id(request["tenant_id"], saved["id"]) == saved


def test_legacy_migration_preserves_original_requests(repository_db, monkeypatch):
    import uuid

    import pytest

    from openjarvis.core.batch1 import f02_mcp_gateway as gateway

    table = "test_f02_" + uuid.uuid4().hex[:12]
    monkeypatch.setattr(gateway, "TABLE_NAME", table)
    migration = (
        Path(__file__).resolve().parents[3] / "migrations/features/r38_f02.sql"
    ).read_text(encoding="utf-8")
    old = migration.split("CREATE INDEX")[0].replace("    request_hash TEXT,", "")
    old = old.replace("jervis_world_core_f02_state_f02", table).replace(
        "_at TEXT", "_at DOUBLE PRECISION"
    )
    with repository_db.transaction("platform:schema") as conn:
        conn.executescript(old)
        for version in (1, 2):
            conn.execute(
                f"INSERT INTO {table} VALUES (?, 'owner', ?, 'weather', "
                "'https://1.1.1.1', "
                "'SAFE', 0, 'ACTIVE', ?, '{}', 'initial', 'checksum', 0, 0, 0)",
                (str(version), str(version), version),
            )
    try:
        repo = gateway.MCPGatewayRepository(repository_db)
        original = repo.get_by_id("owner", "1")
        repo.validate_replay(original, "initial")
        if repository_db.pool:
            assert original["created_at"].startswith("1970-01-01T00:00:00")
        with pytest.raises(gateway.ReplayConflictError):
            repo.validate_replay(repo.get_by_id("owner", "2"), "initial")
    finally:
        with repository_db.transaction("platform:schema") as conn:
            conn.execute(f"DROP TABLE {table}")
