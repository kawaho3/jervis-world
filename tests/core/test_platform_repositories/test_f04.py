"""F04 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch1_f04_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(4, ROUTE_PREFIX, {"budget_tokens": 300}, {"budget_tokens": 200})


def test_reserve_replay_cancel_and_settle(repository_db):
    from concurrent.futures import ThreadPoolExecutor
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1._shared import Batch01ConflictError
    from openjarvis.core.batch1.f04_token_budget import (
        BudgetExceededError,
        TokenBudgetCreateRequest,
        TokenBudgetRepository,
        TokenBudgetUpdateRequest,
    )

    tenant = uuid4().hex
    a, b = TokenBudgetRepository(repository_db), TokenBudgetRepository(repository_db)
    row, _ = a.create(
        tenant_id=tenant,
        idempotency_key="budget",
        payload=TokenBudgetCreateRequest(budget_tokens=100),
    )
    args = dict(tenant_id=tenant, item_id=row["id"])

    def submit(pair):
        repo, key = pair
        try:
            return repo.reservation(**args, key=key, tokens=90, settle=False)[
                "request_key"
            ]
        except BudgetExceededError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        winners = [k for k in pool.map(submit, [(a, "one"), (b, "two")]) if k]
    assert len(winners) == 1
    key = winners[0]
    assert submit((b, key)) == key
    with pytest.raises(BudgetExceededError):
        b.update(
            **args,
            payload=TokenBudgetUpdateRequest(expected_version=1, consume_tokens=11),
        )
    with pytest.raises(Batch01ConflictError):
        a.delete(**args)
    with pytest.raises(BudgetExceededError):
        a.reservation(**args, key=key, tokens=91, settle=True)
    for repo in a, b:
        assert (
            repo.reservation(**args, key=key, tokens=40, settle=True)["measured"] == 40
        )
    with pytest.raises(Batch01ConflictError):
        b.reservation(**args, key=key, tokens=41, settle=True)
    b.reservation(**args, key="cancel", tokens=60, settle=False)
    a.reservation(**args, key="cancel", tokens=0, settle=True)
    assert b.total_ledger_consumed(tenant, row["id"]) == 40
    assert a.delete(**args)


def test_recover_holds_after_restart(repository_db):
    from concurrent.futures import ThreadPoolExecutor
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1._shared import Batch01ValidationError
    from openjarvis.core.batch1.f04_token_budget import (
        TokenBudgetCreateRequest,
        TokenBudgetRepository,
    )

    owner = uuid4().hex
    repo = TokenBudgetRepository(repository_db)
    budget, _ = repo.create(
        tenant_id=owner,
        idempotency_key="budget",
        payload=TokenBudgetCreateRequest(budget_tokens=150),
    )
    args = dict(item_id=budget["id"], tenant_id=owner)
    for key in ("a", "b", "c"):
        repo.reservation(**args, key=key, tokens=40, settle=False)
    with repository_db.transaction("f04:" + owner) as conn:
        conn.execute("UPDATE jw_f04_holds SET created_at=1 WHERE tenant_id=?", (owner,))
    recovery = TokenBudgetRepository(repository_db)
    first = recovery.pending_reservations(**args, limit=1)
    assert first["next_after"] == "a" and first["held_tokens"] == 120
    assert first["unreserved_tokens"] == 30
    assert [x["request_key"] for x in first["items"]] == ["a"]
    with pytest.raises(LookupError):
        repo.pending_reservations(item_id=budget["id"], tenant_id=uuid4().hex)
    with pytest.raises(Batch01ValidationError):
        repo.pending_reservations(**args, after="unknown")

    def reconcile(worker):
        return worker.reservation(**args, key="a", tokens=12, settle=True)

    with ThreadPoolExecutor(max_workers=2) as workers:
        one, two = workers.map(reconcile, [repo, recovery])
    assert one == two
    assert recovery.total_ledger_consumed(owner, budget["id"]) == 12
    page = repo.pending_reservations(**args, after=first["next_after"])
    assert [x["request_key"] for x in page["items"]] == ["b", "c"]
    assert page["next_after"] is None
    assert page["held_tokens"] == 80 and page["unreserved_tokens"] == 58
    for key in ("b", "c"):
        repo.reservation(**args, key=key, tokens=0, settle=True)
    last = recovery.pending_reservations(**args)
    assert last["items"] == [] and last["unreserved_tokens"] == 138
    assert repo.delete(**args)
    with pytest.raises(LookupError):
        recovery.pending_reservations(**args)


def test_recovery_endpoint_access_and_pagination(exercise_feature):
    def inspect(client, headers, response):
        budget = response["item"]["id"]
        prefix = f"{ROUTE_PREFIX}/{budget}/reservations"
        url = prefix + "/pending"
        auth = client.app.state.platform_auth_guard.repo
        tenant = response["item"]["tenant_id"]
        reader = auth.create_api_key(
            tenant_id=tenant, actor_id="reader", roles=["reader"]
        )
        other = auth.create_api_key(
            tenant_id="other-" + tenant, actor_id="writer", roles=["writer"]
        )
        assert client.get(url).status_code == 401
        assert client.get(url, headers={"X-API-Key": reader}).status_code == 403
        assert client.get(url, headers={"X-API-Key": other}).status_code == 404
        for key in ("first", "last"):
            assert (
                client.post(
                    prefix + "/reserve",
                    headers={**headers, "Idempotency-Key": key},
                    json={"tokens": 30},
                ).status_code
                == 200
            )
        first = client.get(url, headers=headers, params={"limit": 1})
        assert first.status_code == 200
        assert first.headers["cache-control"] == "no-store"
        assert first.json()["next_after"] == "first"
        again = client.get(url, headers={**headers, "X-Reservation-After": "first"})
        assert [item["request_key"] for item in again.json()["items"]] == ["last"]
        assert (
            client.get(url, headers=headers, params={"limit": 201}).status_code == 422
        )
        assert (
            client.get(
                url, headers={**headers, "X-Reservation-After": "unknown"}
            ).status_code
            == 400
        )

    exercise_feature(
        4, ROUTE_PREFIX, {"budget_tokens": 300}, {"budget_tokens": 400}, inspect=inspect
    )
