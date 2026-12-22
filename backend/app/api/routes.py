from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request

from app.core.accounts import Role
from app.core.config import settings
from app.core.engine import run_scan
from app.core.models import (
    CreateTargetRequest,
    ScanReport,
    ScanRequest,
    TargetApplication,
)
from app.core.security import Principal, audit, client_ip, enforce_rate_limit, require_role
from app.core.store import StoreCapacityError, store

public_router = APIRouter(prefix="/api", tags=["Health"], dependencies=[Depends(enforce_rate_limit)])
# Every route below needs at least the viewer role; write operations declare a stricter one.
router = APIRouter(
    prefix="/api",
    tags=["AppShield360"],
    dependencies=[Depends(enforce_rate_limit), Depends(require_role(Role.VIEWER))],
)

TargetId = Annotated[str, Path(max_length=120, pattern=r"^[a-z0-9-]+$")]
ScanId = Annotated[str, Path(max_length=64, pattern=r"^scan-[0-9a-f]+$")]


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80].strip("-")
    return slug or "custom-app"


@public_router.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "healthy", "service": settings.app_name}


@router.get("/platform/info")
def platform_info() -> dict:
    return {
        "name": settings.app_name,
        "tagline": settings.tagline,
        "description": settings.description,
        "version": settings.version,
        "features": {
            "llm_insights": settings.llm_enabled,
            "osv_advisories": settings.osv_enabled,
            "live_probe": settings.live_probe_enabled,
        },
        "modules": [
            {"id": "access_discovery", "name": "Access Discovery", "icon": "search"},
            {"id": "vulnerability_detection", "name": "Vulnerability Detection", "icon": "shield"},
            {"id": "attack_surface", "name": "Attack Surface Mapping", "icon": "globe"},
            {"id": "dependency_mapping", "name": "Dependency Mapping", "icon": "link"},
            {"id": "risk_assessment", "name": "Risk Assessment", "icon": "bar-chart"},
            {"id": "ai_insights", "name": "AI Insights", "icon": "bot"},
        ],
    }


@router.get("/targets", response_model=list[TargetApplication])
def list_targets() -> list[TargetApplication]:
    return store.list_targets()


@router.post("/targets", response_model=TargetApplication, status_code=201)
def create_target(
    payload: CreateTargetRequest, request: Request, principal: Principal = Depends(require_role(Role.ANALYST))
) -> TargetApplication:
    try:
        target = store.create_target(_slugify(payload.name), payload)
    except StoreCapacityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    report = run_scan(target)
    store.save_scan(report)
    audit(
        "target_created",
        client_ip=client_ip(request),
        username=principal.username,
        target_id=target.id,
        scan_id=report.scan_id,
    )
    return target


@router.delete("/targets/{target_id}")
def delete_target(
    target_id: TargetId, request: Request, principal: Principal = Depends(require_role(Role.ADMIN))
) -> dict[str, str]:
    if not store.delete_target(target_id):
        raise HTTPException(status_code=404, detail="Target not found")
    audit("target_deleted", client_ip=client_ip(request), username=principal.username, target_id=target_id)
    return {"deleted": target_id}


@router.post("/scans/run", response_model=ScanReport)
def execute_scan(
    payload: ScanRequest, request: Request, principal: Principal = Depends(require_role(Role.ANALYST))
) -> ScanReport:
    target = store.get_target(payload.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    report = run_scan(target, payload.modules)
    store.save_scan(report)
    audit(
        "scan_executed",
        client_ip=client_ip(request),
        username=principal.username,
        target_id=target.id,
        scan_id=report.scan_id,
        modules=[m.value for m in report.modules_executed],
    )
    return report


@router.post("/scans/analyze-payload", response_model=ScanReport)
def analyze_adhoc_payload(
    payload: CreateTargetRequest, request: Request, principal: Principal = Depends(require_role(Role.ANALYST))
) -> ScanReport:
    temp_target = TargetApplication(id=f"adhoc-{_slugify(payload.name)}", **payload.model_dump())
    report = run_scan(temp_target)
    audit("adhoc_analysis", client_ip=client_ip(request), username=principal.username, target_id=temp_target.id)
    return report


@router.get("/scans", response_model=list[ScanReport])
def list_scans(latest_only: bool = False) -> list[ScanReport]:
    return store.list_scans(latest_only=latest_only)


@router.get("/scans/{scan_id}", response_model=ScanReport)
def get_scan(scan_id: ScanId) -> ScanReport:
    report = store.get_scan(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found")
    return report


@router.get("/dashboard/overview")
def dashboard_overview() -> dict:
    latest_reports = store.list_scans(latest_only=True)
    total_vulns = sum(r.vulnerability_detection.total_findings for r in latest_reports if r.vulnerability_detection)
    critical_vulns = sum(
        r.vulnerability_detection.by_severity.get("critical", 0)
        for r in latest_reports
        if r.vulnerability_detection
    )
    high_vulns = sum(
        r.vulnerability_detection.by_severity.get("high", 0)
        for r in latest_reports
        if r.vulnerability_detection
    )
    unauth_endpoints = sum(
        r.access_discovery.unauthenticated_endpoints for r in latest_reports if r.access_discovery
    )
    overprivileged = sum(
        r.access_discovery.overprivileged_principals for r in latest_reports if r.access_discovery
    )
    vulnerable_deps = sum(
        r.dependency_mapping.vulnerable_dependencies for r in latest_reports if r.dependency_mapping
    )
    risk_scores = [r.risk_assessment.overall_risk_score for r in latest_reports if r.risk_assessment]
    avg_risk = round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0.0

    return {
        "total_targets": store.count_targets(),
        "total_scans": store.count_scans(),
        "average_risk_score": avg_risk,
        "total_vulnerabilities": total_vulns,
        "critical_vulnerabilities": critical_vulns,
        "high_vulnerabilities": high_vulns,
        "unauthenticated_endpoints": unauth_endpoints,
        "overprivileged_principals": overprivileged,
        "vulnerable_dependencies": vulnerable_deps,
        "latest_scans": [
            {
                "scan_id": r.scan_id,
                "target_id": r.target_id,
                "target_name": r.target_name,
                "environment": r.environment,
                "risk_score": r.risk_assessment.overall_risk_score if r.risk_assessment else 0,
                "risk_grade": r.risk_assessment.risk_grade if r.risk_assessment else "N/A",
                "financial_exposure": (
                    r.risk_assessment.estimated_financial_exposure_level if r.risk_assessment else "Unknown"
                ),
                "total_findings": r.vulnerability_detection.total_findings if r.vulnerability_detection else 0,
                "created_at": r.created_at,
            }
            for r in latest_reports
        ],
    }
