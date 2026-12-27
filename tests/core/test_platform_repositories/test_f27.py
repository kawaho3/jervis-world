"""F27 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch6_f27_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        27,
        ROUTE_PREFIX,
        {
            "idp_protocol": "oidc",
            "idp_issuer": "https://example.org",
            "scim_group_id": "staff",
            "member_subjects": ["s1"],
            "target_resource": "project:7",
        },
        {"scim_group_id": "admin"},
    )


def test_change_role_then_revoke_and_detect_ledger_edit(repository_db):
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1._shared import Batch01ConflictError
    from openjarvis.core.batch6.f27_sso_scim import (
        SCIMSyncCreateRequest,
        SCIMSyncUpdateRequest,
        SSOSCIMRepository,
    )

    tenant = uuid4().hex
    repo = SSOSCIMRepository(repository_db)
    created, _ = repo.create(
        tenant_id=tenant,
        idempotency_key="sync",
        payload=SCIMSyncCreateRequest(
            idp_protocol="oidc",
            idp_issuer="https://issuer.example.org",
            scim_group_id="staff",
            member_subjects=["joe", " joe "],
            target_resource="project:7",
        ),
    )
    assert len(created["rebac_tuples"]) == 1

    def change(v, **kwargs):
        return repo.update(
            tenant_id=tenant,
            item_id=created["id"],
            payload=SCIMSyncUpdateRequest(expected_version=v, **kwargs),
        )

    assert change(1, rebac_relation="viewer")["rebac_tuples"][0]["relation"] == "viewer"
    assert change(2, status="paused")["rebac_tuples"] == []
    assert change(3, status="synced")["rebac_tuples"][0]["relation"] == "viewer"
    assert change(4, status="revoked")["rebac_tuples"] == []
    with pytest.raises(Batch01ConflictError):
        change(5, status="synced")
    assert repo.verify_ledger(tenant)
    with repository_db.transaction("ledger-test") as conn:
        conn.execute(
            "UPDATE jervis_world_enterprise_audit_ledger_f27 "
            "SET action='tampered' WHERE tenant_id=?",
            (tenant,),
        )
    assert not repo.verify_ledger(tenant)
