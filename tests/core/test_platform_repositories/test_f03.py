"""F03 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch1_f03_routes import PRIMARY_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(3, PRIMARY_PREFIX, {"text": "user@example.org"}, {"text": "new"})


def test_policy_and_text_are_bound_to_key(repository_db):
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1.f03_dlp_guard import (
        TABLE_NAME,
        DLPGuardRepository,
        VersionConflictError,
        scan_content,
    )

    email = "person@example.org"
    repo = DLPGuardRepository(repository_db)
    options = dict(
        tenant_id=uuid4().hex,
        idempotency_key="first",
        direction="inbound",
        scan_result=scan_content(email, redact=False),
    )
    payload = {"text": email, "redact": False, "policy_mode": "strict"}
    row, created = repo.create(**options, payload=payload)
    assert created and email not in str(row)
    with repository_db.transaction() as conn:
        saved = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE id=?", (row["id"],)
        ).fetchone()
        assert email not in str(dict(saved))
    with pytest.raises(VersionConflictError):
        repo.create(**options, payload={**payload, "policy_mode": "balanced"})
    assert len(repo.list_by_tenant(options["tenant_id"])) == 1


def test_upgrade_from_raw_inspections_and_rollback(repository_db):
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1.f03_dlp_guard import (
        CLOCK_TABLE_NAME,
        TABLE_NAME,
        DLPGuardError,
        DLPGuardRepository,
        canonical_json,
        scan_content,
    )

    tenant = uuid4().hex
    repo = DLPGuardRepository(repository_db)
    email = "legacy@example.org"
    payload = {"text": email, "redact": False, "policy_mode": "strict"}
    scan = scan_content(email, redact=False)
    kwargs = dict(
        tenant_id=tenant,
        direction="inbound",
        scan_result=scan,
        payload=payload,
    )
    first, _ = repo.create(**kwargs, idempotency_key="a", item_id="a" + tenant)
    last, _ = repo.create(**kwargs, idempotency_key="b", item_id="z" + tenant)
    with repository_db.transaction("platform:schema") as conn:
        conn.execute("DELETE FROM jw_f03_upgrade WHERE revision=1")
        conn.execute(f"DELETE FROM {CLOCK_TABLE_NAME} WHERE tenant_id=?", (tenant,))
        conn.execute(
            f"UPDATE {TABLE_NAME} SET redacted_text=?, payload_json=?, "
            "audit_checksum=? WHERE tenant_id=?",
            (email, canonical_json(payload), scan.audit_checksum, tenant),
        )
        conn.execute(
            f"UPDATE {TABLE_NAME} SET audit_checksum='invalid' WHERE id=?",
            (last["id"],),
        )
    with pytest.raises(DLPGuardError, match="inconsistent"):
        DLPGuardRepository(repository_db)
    with repository_db.transaction("platform:schema") as conn:
        assert (
            conn.execute(
                f"SELECT redacted_text FROM {TABLE_NAME} WHERE id=?", (first["id"],)
            ).fetchone()["redacted_text"]
            == email
        )
        assert conn.execute("SELECT * FROM jw_f03_upgrade").fetchone() is None
        conn.execute(
            f"UPDATE {TABLE_NAME} SET audit_checksum=? WHERE id=?",
            (scan.audit_checksum, last["id"]),
        )
    DLPGuardRepository(repository_db)
    again = DLPGuardRepository(repository_db)
    assert again.next_lamport_clock(tenant) == 3
    item, created = again.create(**kwargs, idempotency_key="a")
    assert not created and first == item
    with repository_db.transaction() as conn:
        rows = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=?", (tenant,)
        ).fetchall()
        assert len(rows) == 2
        assert all(email not in str(dict(row)) for row in rows)


def test_numeric_timestamp_upgrade(repository_db):
    from uuid import uuid4

    from openjarvis.core.batch1.f03_dlp_guard import (
        CLOCK_TABLE_NAME,
        TABLE_NAME,
        DLPGuardRepository,
        scan_content,
    )

    tenant = uuid4().hex
    scan = scan_content("legacy")
    schema = "legacy_" + tenant
    with repository_db.transaction("platform:schema") as conn:
        if conn.postgres:
            conn.execute(f"CREATE SCHEMA {schema}")
            conn.execute(f"SET LOCAL search_path TO {schema}")
        conn.execute(
            f"CREATE TABLE {TABLE_NAME} (id TEXT PRIMARY KEY, tenant_id TEXT, "
            "idempotency_key TEXT, direction TEXT, verdict TEXT, redacted_text TEXT, "
            "findings_json TEXT, lamport_clock INTEGER, status TEXT, version INTEGER, "
            "payload_json TEXT, payload_hash TEXT, audit_checksum TEXT, "
            "degraded_fallback_used INTEGER, created_at DOUBLE PRECISION, "
            "updated_at DOUBLE PRECISION)"
        )
        conn.execute(
            f"CREATE TABLE {CLOCK_TABLE_NAME} "
            "(tenant_id TEXT PRIMARY KEY, lamport_clock BIGINT)"
        )
        conn.execute(
            f"INSERT INTO {TABLE_NAME} VALUES('id', ?, 'k', 'inbound', 'ALLOW', "
            "'legacy', '[]', 11, 'completed', 1, ?, ?, ?, 0, 1609459200, 1609459201)",
            (tenant, '{"text":"legacy"}', scan.payload_hash, scan.audit_checksum),
        )
        DLPGuardRepository._upgrade_storage(conn)
        row = conn.execute(f"SELECT * FROM {TABLE_NAME}").fetchone()
        assert row["created_at"].startswith("2021-01-01T00:00:00")
        assert row["updated_at"].startswith("2021-01-01T00:00:01")
        assert row["created_at"].endswith("Z")
        assert (
            conn.execute(f"SELECT lamport_clock FROM {CLOCK_TABLE_NAME}").fetchone()[
                "lamport_clock"
            ]
            == 11
        )
        if conn.postgres:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")
