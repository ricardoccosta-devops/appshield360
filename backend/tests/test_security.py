import socket

import httpx
import pytest

from app.core.config import settings
from app.core.engine import run_scan
from app.core.models import (
    AccessPrincipal,
    EndpointSpec,
    InfrastructureConfig,
    ModuleName,
    TargetApplication,
)
from app.core.security import request_limiter
from app.modules.access_discovery import analyze_access
from app.serve import build_server_options


def test_submitted_secrets_are_never_stored_or_echoed(client):
    payload = {
        "name": "Secret Holder",
        "infrastructure": {"secrets_in_env_or_code": ["DB_PASSWORD=SuperSecret123", "c2VjcmV0dmFsdWU="]},
    }
    created = client.post("/api/targets", json=payload)
    assert created.status_code == 201
    assert created.json()["infrastructure"]["secrets_in_env_or_code"] == [
        "DB_PASSWORD=***REDACTED***",
        "***REDACTED***",
    ]

    for path in ("/api/targets", "/api/scans"):
        body = client.get(path).text
        assert "SuperSecret123" not in body
        assert "c2VjcmV0dmFsdWU" not in body

    rejected = client.post("/api/targets", json={**payload, "environment": "not-an-environment"})
    assert rejected.status_code == 422
    assert "SuperSecret123" not in rejected.text


def test_rejected_login_does_not_echo_the_password(anonymous_client):
    rejected = anonymous_client.post(
        "/api/auth/login", json={"username": "someone", "password": "Leaked-passphrase-1", "extra": True}
    )
    assert rejected.status_code == 422
    assert "Leaked-passphrase-1" not in rejected.text


def test_live_probe_cannot_reach_unapproved_or_metadata_hosts(monkeypatch):
    def _no_network(*args, **kwargs):
        raise AssertionError("probe attempted a network connection")

    monkeypatch.setattr(httpx, "Client", _no_network)
    target = TargetApplication(
        id="probe-app",
        name="Probe App",
        base_url="http://metadata.internal",
        enable_live_passive_probe=True,
    )

    assert analyze_access(target).live_probe_status == "blocked_live_probe_disabled"

    monkeypatch.setattr(settings, "live_probe_enabled", True)
    assert analyze_access(target).live_probe_status == "blocked_host_not_allowlisted"

    monkeypatch.setattr(settings, "probe_allowed_hosts", ["metadata.internal"])
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    )
    assert analyze_access(target).live_probe_status == "blocked_forbidden_address"


def test_oversized_and_malformed_input_is_rejected(client):
    oversized = client.post(
        "/api/scans/analyze-payload",
        json={"name": "big", "description": "A" * (settings.max_request_bytes + 1)},
    )
    assert oversized.status_code == 413

    for bad_url in ("file:///etc/passwd", "https://user:pass@host.example", "javascript:alert(1)"):
        resp = client.post("/api/scans/analyze-payload", json={"name": "bad-url", "base_url": bad_url})
        assert resp.status_code == 422, bad_url

    too_many = [{"path": f"/e/{i}"} for i in range(501)]
    assert client.post("/api/scans/analyze-payload", json={"name": "many", "endpoints": too_many}).status_code == 422
    assert client.post("/api/scans/analyze-payload", json={"name": "extra", "id": "finpay-core-api"}).status_code == 422


def test_request_rate_limit_applies_per_client(anonymous_client, monkeypatch):
    monkeypatch.setattr(request_limiter, "limit", 3)
    statuses = [anonymous_client.get("/api/health").status_code for _ in range(4)]
    assert statuses == [200, 200, 200, 429]


def test_deleting_target_removes_its_scan_reports(client):
    target_id = client.post("/api/targets", json={"name": "Ephemeral Target"}).json()["id"]
    assert any(s["target_id"] == target_id for s in client.get("/api/scans").json())

    assert client.delete(f"/api/targets/{target_id}").status_code == 200
    assert all(s["target_id"] != target_id for s in client.get("/api/scans").json())
    overview = client.get("/api/dashboard/overview").json()
    assert all(s["target_id"] != target_id for s in overview["latest_scans"])


def test_scan_history_is_bounded_and_latest_only_returns_one_report_per_target(client, monkeypatch):
    monkeypatch.setattr(settings, "max_scans_per_target", 2)
    newest = None
    for _ in range(4):
        response = client.post("/api/scans/run", json={"target_id": "erp-legacy-bridge"})
        assert response.status_code == 200
        newest = response.json()["scan_id"]

    scans = [s for s in client.get("/api/scans").json() if s["target_id"] == "erp-legacy-bridge"]
    assert len(scans) == 2
    latest = [s for s in client.get("/api/scans?latest_only=true").json() if s["target_id"] == "erp-legacy-bridge"]
    assert [s["scan_id"] for s in latest] == [newest]


def test_risk_only_scan_still_evaluates_findings():
    target = TargetApplication(
        id="exposed-app",
        name="Exposed App",
        endpoints=[EndpointSpec(path="/admin/export", auth_type="none", sensitive_data=True)],
        principals=[
            AccessPrincipal(
                principal_id="svc",
                principal_type="service_account",
                name="svc",
                permissions=["*"],
                resources=["*"],
                cross_account=True,
            )
        ],
        infrastructure=InfrastructureConfig(https_enforced=False, tls_version="None", logging_and_siem_enabled=False),
    )

    report = run_scan(target, [ModuleName.RISK_ASSESSMENT])

    assert report.risk_assessment.risk_grade in {"D", "F"}
    assert ModuleName.VULNERABILITY_DETECTION in report.modules_executed
    assert report.vulnerability_detection.by_severity["critical"] >= 1


def test_api_responses_carry_security_headers_and_docs_are_disabled(anonymous_client):
    resp = anonymous_client.get("/api/health")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Content-Security-Policy"].startswith("default-src 'none'")
    assert "Strict-Transport-Security" not in resp.headers
    assert anonymous_client.get("/docs").status_code == 404
    assert anonymous_client.get("/openapi.json").status_code == 404


def test_hsts_is_sent_once_the_transport_is_tls(anonymous_client, monkeypatch):
    monkeypatch.setattr(settings, "tls_cert_file", "server.crt")
    monkeypatch.setattr(settings, "tls_key_file", "server.key")
    assert "max-age=31536000" in anonymous_client.get("/api/health").headers["Strict-Transport-Security"]


def test_server_refuses_to_expose_plain_http_beyond_loopback():
    exposed = settings.model_copy(update={"host": "0.0.0.0"})
    with pytest.raises(RuntimeError, match="without TLS"):
        build_server_options(exposed)

    loopback = build_server_options(settings.model_copy(update={"host": "127.0.0.1"}))
    assert "ssl_certfile" not in loopback and loopback["proxy_headers"] is False

    with_tls = build_server_options(
        exposed.model_copy(update={"tls_cert_file": "server.crt", "tls_key_file": "server.key"})
    )
    assert with_tls["ssl_certfile"] == "server.crt" and with_tls["ssl_keyfile"] == "server.key"

    behind_proxy = build_server_options(
        exposed.model_copy(update={"behind_tls_proxy": True, "forwarded_allow_ips": "10.0.0.5"})
    )
    assert behind_proxy["proxy_headers"] is True and behind_proxy["forwarded_allow_ips"] == "10.0.0.5"
