"""Positive and negative regression tests for openjarvis.core.platform_auth."""

from __future__ import annotations

from pathlib import Path

import pytest

from openjarvis.core.platform_auth import (
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    load_validated_signing_secret,
    sign_hmac_sha256,
    verify_hmac_sha256,
)

VALID_SECRET = "jervis-world-test-signing-secret-0123456789abcdef"


def test_signing_secret_validation_and_hmac() -> None:
    with pytest.raises(ValueError):
        load_validated_signing_secret("short-secret")
    sec = load_validated_signing_secret(VALID_SECRET)
    sig = sign_hmac_sha256("payload-v1", sec)
    assert verify_hmac_sha256("payload-v1", sig, sec) is True
    assert verify_hmac_sha256("tampered", sig, sec) is False


def test_api_key_auth_revocation_and_rbac(tmp_path: Path) -> None:
    repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = PlatformAuthGuard(repo, signing_secret=VALID_SECRET)

    writer_key = repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="user-1",
        roles=["writer"],
    )
    reader_key = repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="user-2",
        roles=["reader"],
    )

    principal = guard.authenticate_headers(
        {"Authorization": f"Bearer {writer_key}"},
        required_role="writer",
    )
    assert principal.tenant_id == "tenant-a"
    assert principal.actor_id == "user-1"

    with pytest.raises(PlatformAuthError) as exc_info:
        guard.authenticate_headers(
            {"Authorization": f"Bearer {reader_key}"},
            required_role="writer",
        )
    assert exc_info.value.status_code == 403

    repo.revoke_api_key(writer_key)
    with pytest.raises(PlatformAuthError) as exc_revoked:
        guard.authenticate_headers({"Authorization": f"Bearer {writer_key}"})
    assert exc_revoked.value.status_code == 401
    repo.close()


def test_spoofed_headers_without_db_credential_rejected(tmp_path: Path) -> None:
    repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = PlatformAuthGuard(repo, signing_secret=VALID_SECRET)
    with pytest.raises(PlatformAuthError) as exc_info:
        guard.authenticate_headers(
            {
                "X-Tenant-Id": "tenant-a",
                "X-Actor-Id": "spoofed-admin",
                "X-Actor-Roles": "admin",
                "X-Actor-Permissions": "*",
            }
        )
    assert exc_info.value.status_code == 401
    repo.close()


def test_session_and_membership_cross_tenant_blocked(tmp_path: Path) -> None:
    repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = PlatformAuthGuard(repo, signing_secret=VALID_SECRET)

    sess = repo.create_session_and_membership(
        tenant_id="tenant-a",
        actor_id="member-1",
        roles=["admin"],
    )
    p = guard.authenticate_headers(
        {"X-Session-Token": sess, "X-Tenant-Id": "tenant-a"},
        required_role="admin",
    )
    assert p.tenant_id == "tenant-a"

    with pytest.raises(PlatformAuthError) as exc_cross:
        guard.authenticate_headers(
            {"X-Session-Token": sess, "X-Tenant-Id": "tenant-b"},
            required_role="reader",
        )
    assert exc_cross.value.status_code == 401
    repo.close()


def test_revoke_and_conflicting_credentials(tmp_path):
    repo = SQLiteAuthRepository(tmp_path / "auth.db")
    guard = PlatformAuthGuard(repo, signing_secret=VALID_SECRET)
    try:
        key = repo.create_api_key(tenant_id="a", actor_id="u")
        session = repo.create_session_and_membership(tenant_id="a", actor_id="u")
        principal = guard.authenticate_headers({"X-API-Key": key, "X-Tenant-Id": "b"})
        assert principal.tenant_id == "a"
        with pytest.raises(PlatformAuthError, match="Cross-tenant"):
            guard.assert_tenant_ownership(principal, "b")
        with pytest.raises(PlatformAuthError, match="one credential"):
            guard.authenticate_headers({"X-API-Key": key, "X-Session-Token": session})
        repo.revoke_session(session)
        assert repo.lookup_session(session, "a") is None
        with pytest.raises(ValueError):
            repo.create_api_key(
                tenant_id="a", actor_id="u", expires_in_seconds=float("nan")
            )
        with pytest.raises(ValueError):
            repo.create_session_and_membership(
                tenant_id="a", actor_id="u", ttl_seconds=float("inf")
            )
        assert not verify_hmac_sha256("body", "é", VALID_SECRET)
    finally:
        repo.close()
