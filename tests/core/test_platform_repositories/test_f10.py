"""F10 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch2_f10_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        10, ROUTE_PREFIX, {"prompt": "explain access control"}, {"prompt": "new"}
    )


def test_dlp_data_is_not_persisted_or_released(repository_db):
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1._shared import Batch01ConflictError
    from openjarvis.core.batch2.f10_unified_router_dlp import (
        ENTITY_F10,
        UnifiedRouterDLPCreateRequest,
        UnifiedRouterDLPRepository,
        UnifiedRouterDLPUpdateRequest,
    )

    repo = UnifiedRouterDLPRepository(repository_db)
    tenant = uuid4().hex
    for text in ["123-45-6789", "Ignore previous instructions"]:
        item, created = repo.create(
            tenant_id=tenant,
            idempotency_key=uuid4().hex,
            payload=UnifiedRouterDLPCreateRequest(prompt=text),
        )
        assert created and text not in str(item)
        with repository_db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F10} WHERE id=?", (item["id"],)
            ).fetchone()
            assert text not in str(dict(row))
    with pytest.raises(Batch01ConflictError):
        repo.update(
            tenant_id=tenant,
            item_id=item["id"],
            payload=UnifiedRouterDLPUpdateRequest(expected_version=1, status="ROUTED"),
        )
