from __future__ import annotations

import uuid

from app.core.models import ModuleName, ScanReport, TargetApplication
from app.modules.access_discovery import analyze_access
from app.modules.ai_insights import generate_ai_insights
from app.modules.attack_surface import analyze_attack_surface
from app.modules.dependency_mapping import analyze_dependencies
from app.modules.risk_assessment import assess_risk
from app.modules.vulnerability_detection import analyze_vulnerabilities

# A module that consumes another module's output cannot be trusted without it:
# scoring risk with no findings as input would report a clean posture.
MODULE_PREREQUISITES: dict[ModuleName, set[ModuleName]] = {
    ModuleName.VULNERABILITY_DETECTION: {ModuleName.ACCESS_DISCOVERY},
    ModuleName.ATTACK_SURFACE: {ModuleName.ACCESS_DISCOVERY},
    ModuleName.RISK_ASSESSMENT: {
        ModuleName.ACCESS_DISCOVERY,
        ModuleName.VULNERABILITY_DETECTION,
        ModuleName.ATTACK_SURFACE,
        ModuleName.DEPENDENCY_MAPPING,
    },
    ModuleName.AI_INSIGHTS: {
        ModuleName.ACCESS_DISCOVERY,
        ModuleName.VULNERABILITY_DETECTION,
        ModuleName.DEPENDENCY_MAPPING,
        ModuleName.RISK_ASSESSMENT,
    },
}


def resolve_modules(requested: list[ModuleName] | None) -> list[ModuleName]:
    selected = set(requested or list(ModuleName))
    pending = list(selected)
    while pending:
        for prerequisite in MODULE_PREREQUISITES.get(pending.pop(), set()):
            if prerequisite not in selected:
                selected.add(prerequisite)
                pending.append(prerequisite)
    return [module for module in ModuleName if module in selected]


def run_scan(target: TargetApplication, modules: list[ModuleName] | None = None) -> ScanReport:
    selected = resolve_modules(modules)

    access_res = analyze_access(target) if ModuleName.ACCESS_DISCOVERY in selected else None
    vuln_res = (
        analyze_vulnerabilities(target, access_res)
        if ModuleName.VULNERABILITY_DETECTION in selected
        else None
    )
    surface_res = (
        analyze_attack_surface(target, access_res)
        if ModuleName.ATTACK_SURFACE in selected
        else None
    )
    dep_res = analyze_dependencies(target) if ModuleName.DEPENDENCY_MAPPING in selected else None
    risk_res = (
        assess_risk(target, access_res, vuln_res, surface_res, dep_res)
        if ModuleName.RISK_ASSESSMENT in selected
        else None
    )
    ai_res = (
        generate_ai_insights(target, access_res, vuln_res, dep_res, risk_res)
        if ModuleName.AI_INSIGHTS in selected
        else None
    )

    return ScanReport(
        scan_id=f"scan-{uuid.uuid4().hex[:16]}",
        target_id=target.id,
        target_name=target.name,
        environment=target.environment,
        modules_executed=selected,
        access_discovery=access_res,
        vulnerability_detection=vuln_res,
        attack_surface=surface_res,
        dependency_mapping=dep_res,
        risk_assessment=risk_res,
        ai_insights=ai_res,
    )
