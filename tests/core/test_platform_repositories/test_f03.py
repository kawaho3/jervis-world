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
