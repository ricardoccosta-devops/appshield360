from app.core.accounts import AccountService, Role, accounts
from app.core.config import settings
from app.core.db import Database
from app.core.models import CreateTargetRequest
from app.core.engine import run_scan
from app.core.security import FailureTracker
from app.core.store import SqliteStore

from conftest import USERS, login

ADMIN_USER, ADMIN_PASSWORD = USERS[Role.ADMIN]


def test_roles_gate_read_write_and_admin_operations(anonymous_client, as_role):
    api = anonymous_client
    viewer, analyst, admin = as_role(Role.VIEWER), as_role(Role.ANALYST), as_role(Role.ADMIN)

    assert api.get("/api/targets").status_code == 401
    assert api.get("/api/targets", headers={"Authorization": "Bearer not-a-session"}).status_code == 401

    assert api.get("/api/targets", headers=viewer).status_code == 200
    assert api.get("/api/dashboard/overview", headers=viewer).status_code == 200
    assert api.post("/api/targets", json={"name": "Viewer Attempt"}, headers=viewer).status_code == 403
    assert api.post("/api/scans/run", json={"target_id": "finpay-core-api"}, headers=viewer).status_code == 403
    assert api.post("/api/scans/analyze-payload", json={"name": "x"}, headers=viewer).status_code == 403

    created = api.post("/api/targets", json={"name": "Analyst Target"}, headers=analyst)
    assert created.status_code == 201
    target_id = created.json()["id"]
    assert api.post("/api/scans/run", json={"target_id": target_id}, headers=analyst).status_code == 200
    assert api.delete(f"/api/targets/{target_id}", headers=analyst).status_code == 403
    assert api.get("/api/users", headers=analyst).status_code == 403
    new_user = {"username": "escalation", "password": "Escalat1on-passphrase", "role": "admin"}
    assert api.post("/api/users", json=new_user, headers=analyst).status_code == 403

    assert api.get("/api/users", headers=admin).status_code == 200
    assert api.delete(f"/api/targets/{target_id}", headers=admin).status_code == 200


def test_login_failures_are_indistinguishable_and_lock_out_the_client(anonymous_client):
    api = anonymous_client
    wrong_password = api.post("/api/auth/login", json={"username": ADMIN_USER, "password": "wrong-password-1"})
    unknown_user = api.post("/api/auth/login", json={"username": "nobody-here", "password": "wrong-password-1"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()

    for attempt in range(settings.auth_failure_limit - 2):
        api.post("/api/auth/login", json={"username": f"guess-{attempt}", "password": "wrong-password-1"})

    locked = api.post("/api/auth/login", json={"username": ADMIN_USER, "password": ADMIN_PASSWORD})
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers


def test_repeated_failures_lock_the_targeted_account_from_any_address(anonymous_client, monkeypatch):
    from app.core import security

    monkeypatch.setattr(security.ip_failures, "limit", 10_000)
    for _ in range(settings.user_failure_limit):
        anonymous_client.post("/api/auth/login", json={"username": ADMIN_USER, "password": "wrong-password-1"})

    locked = anonymous_client.post("/api/auth/login", json={"username": ADMIN_USER, "password": ADMIN_PASSWORD})
    assert locked.status_code == 429
    other_account = anonymous_client.post("/api/auth/login", json=dict(zip(("username", "password"), USERS[Role.VIEWER])))
    assert other_account.status_code == 200


def test_new_account_must_replace_temporary_password_and_other_sessions_are_evicted(client):
    temporary, chosen = "Temp0rary-passphrase", "Ch0sen-by-the-owner-phrase"
    created = client.post("/api/users", json={"username": "new.hire", "password": temporary, "role": "analyst"})
    assert created.status_code == 201
    assert created.json()["must_change_password"] is True

    first = login(client, "new.hire", temporary)
    second = login(client, "new.hire", temporary)
    blocked = client.get("/api/targets", headers=first)
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "password_change_required"

    wrong_current = {"current_password": "not-the-password", "new_password": chosen}
    assert client.post("/api/auth/password", json=wrong_current, headers=first).status_code == 403
    weak = {"current_password": temporary, "new_password": "short"}
    assert client.post("/api/auth/password", json=weak, headers=first).status_code == 422
    contains_username = {"current_password": temporary, "new_password": "new.hire-2026-phrase"}
    assert client.post("/api/auth/password", json=contains_username, headers=first).status_code == 422

    changed = client.post(
        "/api/auth/password", json={"current_password": temporary, "new_password": chosen}, headers=first
    )
    assert changed.status_code == 200
    assert client.get("/api/targets", headers=first).status_code == 200
    assert client.get("/api/targets", headers=second).status_code == 401
    assert client.post("/api/auth/login", json={"username": "new.hire", "password": temporary}).status_code == 401


def test_sessions_end_on_logout_idle_timeout_and_account_disable(client, monkeypatch):
    client.post("/api/users", json={"username": "temp.user", "password": "Temp0rary-passphrase", "role": "viewer"})
    accounts.set_password("temp.user", "Settled-passphrase-1", must_change_password=False)

    session = login(client, "temp.user", "Settled-passphrase-1")
    assert client.get("/api/auth/me", headers=session).status_code == 200
    assert client.post("/api/auth/logout", json={}, headers=session).status_code == 200
    assert client.get("/api/auth/me", headers=session).status_code == 401

    idle = login(client, "temp.user", "Settled-passphrase-1")
    monkeypatch.setattr(settings, "session_idle_minutes", -1)
    assert client.get("/api/auth/me", headers=idle).status_code == 401
    monkeypatch.undo()

    live = login(client, "temp.user", "Settled-passphrase-1")
    assert client.patch("/api/users/temp.user", json={"disabled": True}).status_code == 200
    assert client.get("/api/auth/me", headers=live).status_code == 401
    relogin = client.post("/api/auth/login", json={"username": "temp.user", "password": "Settled-passphrase-1"})
    assert relogin.status_code == 401


def test_last_administrator_cannot_be_removed_disabled_or_demoted(client):
    assert client.patch(f"/api/users/{ADMIN_USER}", json={"disabled": True}).status_code == 409
    assert client.patch(f"/api/users/{ADMIN_USER}", json={"role": "viewer"}).status_code == 409
    assert client.delete(f"/api/users/{ADMIN_USER}").status_code == 409
    assert client.get("/api/users").status_code == 200


def test_first_run_creates_one_administrator_with_a_temporary_password():
    service = AccountService(Database(":memory:"))

    generated = service.ensure_bootstrap_admin()

    admin = service.get_user(settings.bootstrap_admin_username)
    assert generated and len(generated) >= 20
    assert admin.role is Role.ADMIN and admin.must_change_password is True
    assert service.authenticate(admin.username, generated) is not None
    assert service.ensure_bootstrap_admin() is None


def test_targets_reports_sessions_and_lockouts_survive_a_restart(tmp_path):
    path = str(tmp_path / "appshield.db")
    first_run = Database(path)
    store = SqliteStore(first_run)
    target = store.create_target("durable-app", CreateTargetRequest(name="Durable App"))
    report = store.save_scan(run_scan(target))
    service = AccountService(first_run)
    service.create_user("durable.user", "Durable-passphrase-1", Role.ANALYST, must_change_password=False)
    token = service.create_session("durable.user")
    tracker = FailureTracker(first_run, "ip", limit=3, window_seconds=300)
    for _ in range(3):
        tracker.record("203.0.113.9")
    first_run.close()

    second_run = Database(path)
    restored = SqliteStore(second_run)
    assert restored.get_target("durable-app").name == "Durable App"
    assert restored.get_scan(report.scan_id).risk_assessment == report.risk_assessment
    assert AccountService(second_run).resolve_session(token)[0].username == "durable.user"
    assert FailureTracker(second_run, "ip", limit=3, window_seconds=300).exceeded("203.0.113.9")
    # Only a hash of the session token is at rest.
    assert token not in str(second_run.query("SELECT token_hash FROM sessions")[0]["token_hash"])
    second_run.close()
