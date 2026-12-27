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
