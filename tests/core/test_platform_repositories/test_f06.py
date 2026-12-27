"""F06 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch2_f06_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(6, ROUTE_PREFIX, {"queue_depth": 10}, {"queue_depth": 500})


def test_completed_dispatch_cannot_switch_provider(repository_db):
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1._shared import (
        Batch01ConflictError,
        Batch01ValidationError,
    )
    from openjarvis.core.batch2.f06_hybrid_burst import (
        HybridBurstCreateRequest,
        HybridBurstRepository,
        HybridBurstUpdateRequest,
    )

    repo = HybridBurstRepository(repository_db)
    owner = uuid4().hex
    row, _ = repo.create(
        tenant_id=owner,
        idempotency_key="first",
        payload=HybridBurstCreateRequest(queue_depth=0),
    )
    args = dict(item_id=row["id"], tenant_id=owner)
    with pytest.raises(Batch01ValidationError):
        repo.update(
            **args,
            payload=HybridBurstUpdateRequest(
                expected_version=1, status="COMPLETED", target_tier="cloud-burst"
            ),
        )
    row = repo.update(
        **args, payload=HybridBurstUpdateRequest(expected_version=1, status="COMPLETED")
    )
    assert row["version"] == 2
    with pytest.raises(Batch01ConflictError):
        repo.update(
            **args,
            payload=HybridBurstUpdateRequest(expected_version=2, status="CLOUD_BURST"),
        )
