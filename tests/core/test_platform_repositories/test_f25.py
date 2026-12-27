"""F25 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch5_f25_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        25,
        ROUTE_PREFIX,
        {"flag_key": "chart", "subject_key": "subject", "rollout_pct": 50},
        {"rollout_pct": 90},
    )


def test_ambiguous_keys_and_variants():
    import pytest

    from openjarvis.core.batch1._shared import Batch01ValidationError
    from openjarvis.core.batch5.f25_feature_flags import evaluate_sticky_bucket

    def assign(tenant, key, variants=("off", "on")):
        return evaluate_sticky_bucket(
            tenant_id=tenant,
            flag_key=key,
            subject_key="u",
            rollout_pct=100,
            variants=list(variants),
        )[:2]

    assert assign("one:two", "three") != assign("one", "two:three")
    assert assign("one", "two:three") == assign("one", "two:three")
    for variants in (["off", "off"], ["off", " "], ["off"]):
        with pytest.raises(Batch01ValidationError):
            assign("t", "flag", variants)
