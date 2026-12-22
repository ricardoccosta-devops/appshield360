from __future__ import annotations

from app.core.models import (
    AccessDiscoveryResult,
    AttackSurfaceResult,
    CriticalityLevel,
    DependencyMappingResult,
    EnvironmentType,
    PrioritizedRisk,
    RiskAssessmentResult,
    Severity,
    TargetApplication,
    VulnerabilityDetectionResult,
)

SEVERITY_BASE_SCORE = {
    Severity.CRITICAL: 9.2,
    Severity.HIGH: 7.4,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 1.0,
}

CRITICALITY_MULTIPLIER = {
    CriticalityLevel.MISSION_CRITICAL: 1.25,
    CriticalityLevel.HIGH: 1.1,
    CriticalityLevel.MEDIUM: 0.95,
    CriticalityLevel.LOW: 0.75,
}

ENV_MULTIPLIER = {
    EnvironmentType.PRODUCTION: 1.15,
    EnvironmentType.STAGING: 0.85,
    EnvironmentType.DEVELOPMENT: 0.65,
}

# Lowest score that maps to grade D.
CRITICAL_FINDING_SCORE_FLOOR = 65.0

FINANCIAL_TIERS = (
    (9.0, "Crítico — fraude, vazamento em massa ou sanção regulatória (LGPD)"),
    (7.0, "Alto — perda financeira direta ou vazamento de dados"),
    (4.0, "Moderado — impacto operacional"),
    (0.0, "Baixo — impacto limitado"),
)


def financial_impact_tier(severity: Severity, impact_score: float) -> str:
    # Derived from the same impact score that drives the overall exposure level, so the per-finding
    # label and the overall figure cannot disagree; a critical finding is never shown below "Alto".
    effective = max(impact_score, 7.0) if severity == Severity.CRITICAL else impact_score
    return next(label for threshold, label in FINANCIAL_TIERS if effective >= threshold)


def assess_risk(
    target: TargetApplication,
    access: AccessDiscoveryResult | None,
    vulns: VulnerabilityDetectionResult | None,
    surface: AttackSurfaceResult | None,
    deps: DependencyMappingResult | None,
) -> RiskAssessmentResult:
    candidates: list[dict] = []
    crit_mult = CRITICALITY_MULTIPLIER[target.business_criticality]
    env_mult = ENV_MULTIPLIER[target.environment]

    if vulns:
        for f in vulns.findings:
            likelihood = min(10.0, SEVERITY_BASE_SCORE[f.severity] * (1.05 if target.endpoints else 0.9))
            impact = min(10.0, SEVERITY_BASE_SCORE[f.severity] * crit_mult * env_mult)
            score = round(min(100.0, likelihood * impact), 1)
            candidates.append(
                {
                    "title": f.title,
                    "module_source": "Vulnerability Detection",
                    "severity": f.severity,
                    "likelihood": round(likelihood, 1),
                    "impact": round(impact, 1),
                    "score": score,
                    "action": f.remediation,
                }
            )

    if access:
        for gap in access.permission_gaps:
            likelihood = min(10.0, SEVERITY_BASE_SCORE[gap.severity] * 0.95)
            impact = min(10.0, SEVERITY_BASE_SCORE[gap.severity] * crit_mult * env_mult)
            score = round(min(100.0, likelihood * impact), 1)
            candidates.append(
                {
                    "title": f"{gap.principal_name}: {gap.issue}",
                    "module_source": "Access Discovery",
                    "severity": gap.severity,
                    "likelihood": round(likelihood, 1),
                    "impact": round(impact, 1),
                    "score": score,
                    "action": gap.recommendation,
                }
            )

    if deps:
        for node in deps.nodes:
            if node.vulnerable:
                likelihood = min(10.0, SEVERITY_BASE_SCORE[node.severity] * 0.9)
                impact = min(10.0, SEVERITY_BASE_SCORE[node.severity] * crit_mult * env_mult)
                score = round(min(100.0, likelihood * impact), 1)
                candidates.append(
                    {
                        "title": f"Dependência vulnerável: {node.name} ({node.version})",
                        "module_source": "Dependency Mapping",
                        "severity": node.severity,
                        "likelihood": round(likelihood, 1),
                        "impact": round(impact, 1),
                        "score": score,
                        "action": f"Atualizar {node.name} para versão corrigida. ({node.advisory})",
                    }
                )

    candidates.sort(key=lambda c: c["score"], reverse=True)

    prioritized: list[PrioritizedRisk] = []
    for idx, c in enumerate(candidates[:15], start=1):
        sev = c["severity"]
        sla = {
            Severity.CRITICAL: "24 horas (Emergencial)",
            Severity.HIGH: "7 dias",
            Severity.MEDIUM: "30 dias",
            Severity.LOW: "90 dias",
            Severity.INFO: "Informativo",
        }[sev]
        fin_tier = financial_impact_tier(sev, c["impact"])
        prioritized.append(
            PrioritizedRisk(
                rank=idx,
                title=c["title"],
                module_source=c["module_source"],
                severity=sev,
                likelihood_score=c["likelihood"],
                impact_score=c["impact"],
                risk_score=c["score"],
                financial_impact_tier=fin_tier,
                recommended_sla=sla,
                action=c["action"],
            )
        )

    if not prioritized:
        overall = 10.0
    else:
        top_scores = [p.risk_score for p in prioritized[:5]]
        surface_bonus = (surface.exposure_score * 0.15) if surface else 0.0
        overall = round(min(100.0, (sum(top_scores) / len(top_scores)) * 0.88 + surface_bonus), 1)
        # Averaging must not dilute an open critical finding into a "moderate" posture.
        if any(p.severity == Severity.CRITICAL for p in prioritized):
            overall = max(overall, CRITICAL_FINDING_SCORE_FLOOR)

    if overall >= 80:
        grade, status, fin_exp = "F", "Exposição Crítica — Ação Imediata Necessária", "Critical"
    elif overall >= 65:
        grade, status, fin_exp = "D", "Risco Elevado — Gaps Severos de Segurança", "High"
    elif overall >= 45:
        grade, status, fin_exp = "C", "Risco Moderado — Hardening Recomendado", "Moderate"
    elif overall >= 25:
        grade, status, fin_exp = "B", "Postura Controlada — Melhorias Pontuais", "Low"
    else:
        grade, status, fin_exp = "A", "Alta Resiliência e Conformidade", "Low"

    return RiskAssessmentResult(
        overall_risk_score=overall,
        risk_grade=grade,
        posture_status=status,
        estimated_financial_exposure_level=fin_exp,
        prioritized_risks=prioritized,
    )
