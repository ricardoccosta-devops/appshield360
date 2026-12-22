import os

os.environ["APPSHIELD_DB_PATH"] = ":memory:"
for _name in (
    "APPSHIELD_LLM_ENABLED",
    "APPSHIELD_OSV_ENABLED",
    "APPSHIELD_TLS_CERT_FILE",
    "APPSHIELD_TLS_KEY_FILE",
    "APPSHIELD_BEHIND_TLS_PROXY",
    "APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD",
    "APPSHIELD_ENABLE_DOCS",
    "APPSHIELD_ALLOW_LIVE_PROBE",
):
    os.environ.pop(_name, None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core import passwords  # noqa: E402

# Production cost takes ~0.5 s per hash; the suite only needs the algorithm, not the work factor.
passwords.SCRYPT_N = 2**10
passwords.SCRYPT_P = 1

from app.core.accounts import Role, accounts  # noqa: E402
from app.core.security import ip_failures, request_limiter, user_failures  # noqa: E402
from app.main import app  # noqa: E402

USERS = {
    Role.ADMIN: ("root-admin", "Adm1n-suite-passphrase"),
    Role.ANALYST: ("ana-analyst", "An4lyst-suite-passphrase"),
    Role.VIEWER: ("vera-viewer", "V1ewer-suite-passphrase"),
}
for _role, (_username, _password) in USERS.items():
    accounts.create_user(_username, _password, _role, must_change_password=False)


def login(client: TestClient, username: str, password: str) -> dict[str, str]:
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.fixture(autouse=True)
def _reset_limiters():
    request_limiter.reset()
    ip_failures.reset()
    user_failures.reset()
    yield


@pytest.fixture
def anonymous_client():
    with TestClient(app) as anonymous:
        yield anonymous


@pytest.fixture
def client(anonymous_client):
    """Client authenticated as administrator."""
    anonymous_client.headers.update(login(anonymous_client, *USERS[Role.ADMIN]))
    return anonymous_client


@pytest.fixture
def as_role(anonymous_client):
    def _headers(role: Role) -> dict[str, str]:
        return login(anonymous_client, *USERS[role])

    return _headers
