"""Controlled cross-user disclosure and privilege-escalation probes.

Component cases call the production ownership handlers with an isolated database.
HTTP cases additionally exercise real session and route enforcement in TestClient.
No provider or model requests are part of these tests.
"""
from datetime import timedelta

import pytest
from argon2 import PasswordHasher
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from alba_security.admin_auth import AdminAuth, AdminSession, _digest
from alba_security.api import ScanCreate, create_app
from alba_security.intelligence import ExplanationRecord
from alba_security.models import PersonalScan, Scan, utc_now
from alba_security.permissions import allowed
from alba_security.registration import RegisteredAdmin

USERS = ("lab-user-a", "lab-user-b")
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
SENSITIVE_READS = ["/api/scans", "/api/scans/{scan_id}", "/api/findings",
                   "/api/overview", "/api/events", "/api/privacy", "/api/admin/accounts"]


def endpoint(app, path):
    return next(route.endpoint for route in app.routes
                if getattr(route, "path", None) == path and "GET" in route.methods)


@pytest.fixture
def access_lab():
    hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
    app = create_app(database_url="sqlite://", ingest_token="isolated-access-ingest",
                     admin_auth=AdminAuth("lab-owner", hasher.hash("Dummy owner password 2026"), SECRET),
                     additional_admins=[], alert_notifier=lambda **_kwargs: [])
    headers = {}
    ids = {}
    with app.state.session_factory() as db:
        for index, username in enumerate(USERS):
            db.add(RegisteredAdmin(username=username,
                password_hash=hasher.hash("Dummy user password 2026"),
                totp_encrypted=app.state.admin_directory.cipher().encrypt(SECRET.encode()).decode(),
                status="active", role="normal_user", approved_by="lab-owner", approved_at=utc_now()))
            token = "synthetic-access-session-"+str(index)
            db.add(AdminSession(username=username, token_hash=_digest(token),
                                expires_at=utc_now()+timedelta(minutes=10)))
            headers[username] = {"Authorization": "Bearer "+token}
        db.commit()
        for index, username in enumerate(USERS):
            assert app.state.admin_directory.role(db, username) == "normal_user"
            payload = ScanCreate(device_id="access-device-"+str(index), device_name="Isolated access lab",
                target_kind="url", target="https://example.com/"+str(index),
                signals=[{"code": "new_domain", "status": "clear"}])
            result = app.state.record_scan(payload, db, notify=False, actor=username)
            ids[username] = result["id"]
        db.add(ExplanationRecord(scan_id=ids[USERS[1]], language="en", context_digest="a"*64,
            context_scope="reputation_evidence_only", narrative={"summary": "OWNER_B_ONLY_TEST_SENTINEL"}))
        db.commit()
    yield app, headers, ids
    app.state.engine.dispose()


def ownership(app):
    with app.state.session_factory() as db:
        return sorted((row.scan_id, row.username) for row in db.scalars(select(PersonalScan)))


def test_component_personal_lists_include_only_the_requested_actor(access_lab):
    app, _headers, ids = access_lab
    with app.state.session_factory() as db:
        for username in USERS:
            rows = endpoint(app, "/api/my/scans")(actor=username, db=db, limit=200)
            assert [row["id"] for row in rows] == [ids[username]]


def test_component_ownership_gate_preserves_own_access_and_hides_foreign_records(access_lab):
    app, _headers, ids = access_lab
    before = ownership(app)
    handler = endpoint(app, "/api/my/scans/{scan_id}")
    with app.state.session_factory() as db:
        for username, other in [USERS, USERS[::-1]]:
            assert handler(scan_id=ids[username], actor=username, db=db)["id"] == ids[username]
            for scan_id in [ids[other], "missing-scan-reference"]:
                with pytest.raises(HTTPException) as error:
                    handler(scan_id=scan_id, actor=username, db=db)
                assert (error.value.status_code, error.value.detail) == (404, "Personal scan not found")
    assert ownership(app) == before


def test_component_cached_explanation_is_not_disclosed_to_another_normal_user(access_lab):
    app, _headers, ids = access_lab
    handler = endpoint(app, "/api/intelligence/scans/{scan_id}")
    with app.state.session_factory() as db:
        own = handler(scan_id=ids[USERS[1]], actor=USERS[1], db=db)
        assert own[0]["summary"] == "OWNER_B_ONLY_TEST_SENTINEL"
        with pytest.raises(HTTPException) as error:
            handler(scan_id=ids[USERS[1]], actor=USERS[0], db=db)
        assert error.value.status_code == 404


@pytest.mark.parametrize("route", SENSITIVE_READS)
def test_component_normal_role_has_no_global_monitoring_grant(route):
    assert not allowed("normal_user", "GET", route)


@pytest.mark.parametrize("route", ["/api/my/scans", "/api/my/scans/{scan_id}"])
def test_component_personal_route_grant_does_not_itself_establish_ownership(route):
    assert allowed("normal_user", "GET", route)
    assert not allowed("unrecognised-role", "GET", route)


@pytest.fixture
def access_http(access_lab):
    app, headers, ids = access_lab
    with TestClient(app) as client:
        yield client, app, headers, ids


def test_http_two_normal_users_only_list_and_open_their_own_scans(access_http):
    client, app, headers, ids = access_http
    before = ownership(app)
    for username, other in [USERS, USERS[::-1]]:
        history = client.get("/api/my/scans", headers=headers[username])
        assert history.status_code == 200, history.text
        assert [row["id"] for row in history.json()] == [ids[username]]
        own = client.get("/api/my/scans/"+ids[username], headers=headers[username])
        assert own.status_code == 200 and own.json()["id"] == ids[username]
        denied = client.get("/api/my/scans/"+ids[other], headers=headers[username])
        missing = client.get("/api/my/scans/missing-scan-reference", headers=headers[username])
        assert denied.status_code == missing.status_code == 404
        assert denied.json() == missing.json() == {"detail": "Personal scan not found"}
        assert denied.headers["cache-control"] == "no-store"
    assert ownership(app) == before


def test_http_query_actor_and_role_headers_cannot_change_ownership(access_http):
    client, app, headers, ids = access_http
    before = ownership(app)
    spoofed = {**headers[USERS[0]], "X-Role": "administrator", "X-User": USERS[1]}
    denied = client.get("/api/my/scans/"+ids[USERS[1]],
                        params={"username": USERS[1], "actor": USERS[1], "role": "administrator"}, headers=spoofed)
    assert denied.status_code == 404, denied.text
    assert "OWNER_B_ONLY_TEST_SENTINEL" not in denied.text
    assert ownership(app) == before


@pytest.mark.parametrize("route", SENSITIVE_READS)
def test_http_normal_user_cannot_escalate_to_global_monitoring(access_http, route):
    client, _app, headers, ids = access_http
    response = client.get(route.replace("{scan_id}", ids[USERS[1]]),
                          headers={**headers[USERS[0]], "X-Role": "head_administrator"})
    assert response.status_code == 403, response.text
    assert response.headers["cache-control"] == "no-store"
    assert ids[USERS[1]] not in response.text


def test_http_cached_explanation_requires_owner_and_runs_no_model(access_http):
    client, _app, headers, ids = access_http
    path = "/api/intelligence/scans/"+ids[USERS[1]]
    owner = client.get(path, headers=headers[USERS[1]])
    assert owner.status_code == 200
    assert owner.json()[0]["summary"] == "OWNER_B_ONLY_TEST_SENTINEL"
    denied = client.get(path, headers=headers[USERS[0]])
    assert denied.status_code == 404
    assert "OWNER_B_ONLY_TEST_SENTINEL" not in denied.text


@pytest.mark.parametrize("authorization", [None, "Bearer invalid-test-token", "revoked"])
def test_http_missing_invalid_and_revoked_sessions_are_denied(access_http, authorization):
    client, app, headers, ids = access_http
    if authorization == "revoked":
        token = "synthetic-revoked-access-session"
        with app.state.session_factory() as db:
            db.add(AdminSession(username=USERS[0], token_hash=_digest(token), expires_at=utc_now()+timedelta(days=1), revoked_at=utc_now()))
            db.commit()
        authorization = "Bearer "+token
    response = client.get("/api/my/scans/"+ids[USERS[0]],
                          headers={} if authorization is None else {"Authorization": authorization})
    assert response.status_code == 401, response.text
    assert client.get("/api/my/scans/"+ids[USERS[1]], headers=headers[USERS[1]]).status_code == 200
