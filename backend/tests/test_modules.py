from app.core.engine import run_scan
from app.core.models import (
    AccessPrincipal,
    CriticalityLevel,
    DependencyItem,
    EndpointSpec,
    EnvironmentType,
    InfrastructureConfig,
    ModuleName,
    Severity,
    TargetApplication,
)
from app.demo.seed_data import get_demo_targets


def test_all_six_modules_detect_security_gaps():
    target = TargetApplication(
        id="test-payment-app",
        name="Test Payment App",
        base_url="http://test-pay.internal",
        environment=EnvironmentType.PRODUCTION,
        business_criticality=CriticalityLevel.MISSION_CRITICAL,
        endpoints=[
            EndpointSpec(
                path="/api/admin/export",
                method="GET",
                auth_type="none",
                exposed_internet=True,
                sensitive_data=True,
            ),
            EndpointSpec(
                path="/api/charge",
                method="POST",
                auth_type="oauth2",
                exposed_internet=True,
                rate_limited=False,
                sensitive_data=True,
            ),
        ],
        principals=[
            AccessPrincipal(
                principal_id="svc-test",
                principal_type="service_account",
                name="svc-test",
                permissions=["*"],
                resources=["*"],
                mfa_enabled=False,
                cross_account=True,
            )
        ],
        dependencies=[
            DependencyItem(name="pyjwt", version="1.7.1", ecosystem="pip"),
            DependencyItem(
                name="core-db",
                version="15.0",
                ecosystem="database",
                target_service="Core Ledger DB",
                criticality="mission_critical",
            ),
        ],
        infrastructure=InfrastructureConfig(
            https_enforced=False,
            tls_version="None",
            cors_allowed_origins=["*"],
            cors_allow_credentials=True,
            waf_enabled=False,
            secrets_in_env_or_code=["API_SECRET=hardcoded_123"],
            logging_and_siem_enabled=False,
        ),
    )

    report = run_scan(target)
    assert report.access_discovery is not None
    assert report.access_discovery.sensitive_unauthenticated == 1
    assert report.access_discovery.overprivileged_principals == 1

    assert report.vulnerability_detection is not None
    assert report.vulnerability_detection.by_severity["critical"] >= 3

    assert report.attack_surface is not None
    assert report.attack_surface.exposure_score > 0
    assert report.attack_surface.shadow_or_admin_endpoints == 1

    assert report.dependency_mapping is not None
    assert report.dependency_mapping.vulnerable_dependencies == 1
    assert len(report.dependency_mapping.single_points_of_failure) == 1

    assert report.risk_assessment is not None
    assert report.risk_assessment.risk_grade in {"D", "F"}
    assert len(report.risk_assessment.prioritized_risks) > 0

    assert report.ai_insights is not None
    assert len(report.ai_insights.playbooks) >= 3


def test_critical_finding_is_not_averaged_into_a_moderate_grade():
    portal = next(t for t in get_demo_targets() if t.id == "iam-customer-portal")

    risk = run_scan(portal).risk_assessment

    assert any(r.severity == Severity.CRITICAL for r in risk.prioritized_risks)
    assert risk.risk_grade in {"D", "F"}


def test_modular_execution_subset():
    target = TargetApplication(
        id="subset-app",
        name="Subset App",
        openapi_spec={
            "paths": {
                "/api/v1/orders": {"get": {"security": [{"bearerAuth": []}]}},
                "/admin/users": {"get": {}},
            }
        },
    )
    report = run_scan(target, [ModuleName.ACCESS_DISCOVERY])
    assert report.access_discovery is not None
    assert report.access_discovery.total_endpoints == 2
    assert report.access_discovery.sensitive_unauthenticated == 1
    assert report.vulnerability_detection is None


def test_api_endpoints_and_demo_seed(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["service"] == "AppShield360"

    overview = client.get("/api/dashboard/overview")
    assert overview.status_code == 200
    data = overview.json()
    assert data["total_targets"] >= 3
    assert data["total_scans"] >= 3

    create_resp = client.post(
        "/api/targets",
        json={
            "name": "Checkout Microservice",
            "environment": "production",
            "business_criticality": "high",
            "endpoints": [
                {"path": "/checkout", "method": "POST", "auth_type": "jwt", "exposed_internet": True}
            ],
        },
    )
    assert create_resp.status_code == 201
    created_id = create_resp.json()["id"]

    scan_resp = client.post("/api/scans/run", json={"target_id": created_id})
    assert scan_resp.status_code == 200
    assert scan_resp.json()["target_id"] == created_id
