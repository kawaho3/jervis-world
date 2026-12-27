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

    def observe(repo, owner, key, code, token=None):
        return repo.create(
            tenant_id=owner,
            idempotency_key=key,
            payload=ProviderFailoverRequest(
                primary_provider="local",
                fallback_provider="backup",
                observed_ttft_ms=100,
                http_status_code=code,
                probe_token=token,
            ),
        )[0]

    assert observe(a, tenant, "fail", 503)["active_provider"] == "backup"
    assert observe(b, tenant, "too-soon", 200)["active_provider"] == "backup"
    assert observe(b, uuid4().hex, "fail", 200)["active_provider"] == "local"
    import pytest

    from openjarvis.core.batch1._shared import Batch01ConflictError

    assert b.is_degraded(tenant)
    with pytest.raises(Batch01ConflictError):
        a.claim_probe(tenant, "local")
    with repository_db.transaction("f58:" + tenant) as conn:
        conn.execute(
            "UPDATE jw_f58_breakers SET blocked_until=1 WHERE tenant_id=?", (tenant,)
        )
    assert observe(b, tenant, "unproven", 200)["active_provider"] == "backup"
    token = a.claim_probe(tenant, "local")["probe_token"]
    with pytest.raises(Batch01ConflictError):
        observe(a, uuid4().hex, "other", 200, token)
    success = observe(b, tenant, "recovered", 200, token)
    assert success["active_provider"] == "local"
    assert token not in str(success)
    assert observe(a, tenant, "recovered", 200, token) == success
    with pytest.raises(Batch01ConflictError):
        observe(b, tenant, "reuse", 200, token)
    assert observe(a, tenant, "fail", 503)["active_provider"] == "backup"
    assert not a.is_degraded(tenant)


def test_probe_contention_expiry_and_failure(repository_db, exercise_feature):
    from concurrent.futures import ThreadPoolExecutor

    def inspect(client, headers, response):
        owner = response["item"]["tenant_id"]
        url = ROUTE_PREFIX + "/breaker/probes"
        body = {"provider": " primary "}
        assert client.post(url, json=body).status_code == 401
        with repository_db.transaction("f58:" + owner) as conn:
            conn.execute(
                "UPDATE jw_f58_breakers SET blocked_until=1 WHERE tenant_id=?",
                (owner,),
            )

        def reserve(_):
            return client.post(url, json=body, headers=headers)

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(reserve, range(2)))
        assert sorted(r.status_code for r in replies) == [201, 409]
        winner = next(r for r in replies if r.status_code == 201)
        assert winner.headers["Cache-Control"] == "no-store"
        old = winner.json()["probe_token"]
        with repository_db.transaction("f58:" + owner) as conn:
            conn.execute(
                "UPDATE jw_f58_probes SET expires_at=1 WHERE tenant_id=?", (owner,)
            )
        fresh = reserve(0).json()["probe_token"]
        assert fresh != old

        def report(token, status):
            return client.post(
                ROUTE_PREFIX,
                headers={**headers, "Idempotency-Key": "probe-result"},
                json={**payload, "probe_token": token, "http_status_code": status},
            )

        assert report(old, 200).status_code == 409
        failed = report(fresh, 401)
        assert failed.status_code == 201
        assert failed.json()["item"]["active_provider"] == "backup"
        assert fresh not in failed.text
        assert reserve(0).status_code == 409

    payload = {
        "primary_provider": "primary",
        "fallback_provider": "backup",
        "observed_ttft_ms": 150,
        "http_status_code": 507,
    }
    exercise_feature(
        58, ROUTE_PREFIX, payload, {"http_status_code": 200}, inspect=inspect
    )
