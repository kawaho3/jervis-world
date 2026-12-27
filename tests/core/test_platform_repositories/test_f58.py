"""F58 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch12_f58_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        58,
        ROUTE_PREFIX,
        {
            "primary_provider": "local",
            "fallback_provider": "backup",
            "observed_ttft_ms": 200,
        },
        {"observed_ttft_ms": 1000},
    )


def test_cross_worker_cooldown_and_recovery(repository_db):
    from uuid import uuid4

    from openjarvis.core.batch12.f58_provider_circuit_failover import (
        ProviderCircuitFailoverRepository,
        ProviderFailoverRequest,
    )

    a, b = (
        ProviderCircuitFailoverRepository(repository_db),
        ProviderCircuitFailoverRepository(repository_db),
    )
    tenant = uuid4().hex

    def observe(repo, owner, key, code):
        return repo.create(
            tenant_id=owner,
            idempotency_key=key,
            payload=ProviderFailoverRequest(
                primary_provider="local",
                fallback_provider="backup",
                observed_ttft_ms=100,
                http_status_code=code,
            ),
        )[0]

    assert observe(a, tenant, "fail", 503)["active_provider"] == "backup"
    assert observe(b, tenant, "too-soon", 200)["active_provider"] == "backup"
    assert observe(b, uuid4().hex, "fail", 200)["active_provider"] == "local"
    assert b.is_degraded(tenant)
    with repository_db.transaction("f58:" + tenant) as conn:
        conn.execute(
            "UPDATE jw_f58_breakers SET blocked_until=0 WHERE tenant_id=?", (tenant,)
        )
    assert observe(b, tenant, "recovered", 200)["active_provider"] == "local"
    assert observe(a, tenant, "fail", 503)["active_provider"] == "backup"
    assert not a.is_degraded(tenant)
