from __future__ import annotations

import logging

from app.core.config import settings
from app.core.models import (
    AIInsightsResult,
    AccessDiscoveryResult,
    DependencyMappingResult,
    RemediationPlaybook,
    RiskAssessmentResult,
    TargetApplication,
    VulnerabilityDetectionResult,
)
from app.modules.advisories import SAFE_PACKAGE_RE, SAFE_VERSION_RE
from app.modules.llm_enrichment import LlmError, build_sanitized_context, request_enrichment

logger = logging.getLogger("appshield.insights")


def generate_ai_insights(
    target: TargetApplication,
    access: AccessDiscoveryResult | None,
    vulns: VulnerabilityDetectionResult | None,
    deps: DependencyMappingResult | None,
    risk: RiskAssessmentResult | None,
) -> AIInsightsResult:
    score = risk.overall_risk_score if risk else 0.0
    grade = risk.risk_grade if risk else "B"
    unauth_sens = access.sensitive_unauthenticated if access else 0
    overpriv = access.overprivileged_principals if access else 0
    vuln_deps = deps.vulnerable_dependencies if deps else 0
    crit_count = vulns.by_severity.get("critical", 0) if vulns else 0

    exec_summary = (
        f"A aplicação '{target.name}' ({target.environment.value}) obteve Risk Score {score}/100 (Grade {grade}). "
        f"Foram identificados {crit_count} achados críticos, {unauth_sens} endpoint(s) sensível(is) sem autenticação, "
        f"{overpriv} identidade(s) com privilégios excessivos e {vuln_deps} dependência(s) com CVEs conhecidos. "
        "Priorizar os playbooks abaixo reduz diretamente a probabilidade de fraude financeira, vazamento de dados (LGPD) e indisponibilidade."
    )

    quick_wins: list[str] = []
    if unauth_sens > 0:
        quick_wins.append("Bloquear acesso público a endpoints administrativos/sensíveis e aplicar autenticação OAuth2/JWT + RBAC.")
    if not target.infrastructure.logging_and_siem_enabled:
        quick_wins.append("Ativar ingestão de logs de autenticação/autorização no SIEM para detecção antecipada de anomalias.")
    if target.infrastructure.secrets_in_env_or_code:
        quick_wins.append("Rotacionar imediatamente segredos expostos e migrar para Azure Key Vault / AWS Secrets Manager.")
    if not target.infrastructure.waf_enabled:
        quick_wins.append("Habilitar WAF com regras OWASP CRS e Rate Limiting na camada de API Gateway.")
    if overpriv > 0:
        quick_wins.append("Aplicar Least Privilege removendo wildcards (*) de Service Accounts e habilitando MFA em contas humanas.")
    if not quick_wins:
        quick_wins.append("Manter monitoramento contínuo de dependências (SBOM) e testes automatizados de postura em CI/CD.")

    resilience_recs = [
        "Zero Trust Network Access: validar identidade, dispositivo e contexto em toda chamada serviço-a-serviço (mTLS + OIDC).",
        "Resiliência de API: aplicar Rate Limiting por tenant/IP, Circuit Breakers e timeouts explícitos para evitar cascata de falhas.",
        "Detecção Antecipada (Early Warning): configurar alertas para picos de 401/403, acesso fora de horário e exportações em massa.",
        "Supply Chain Security: travar versões (lockfiles) e bloquear build em CI quando houver CVEs Critical/High.",
    ]

    playbooks: list[RemediationPlaybook] = []
    priority = 1

    if unauth_sens > 0:
        playbooks.append(
            RemediationPlaybook(
                priority=priority,
                title="Proteger Endpoints Sensíveis com Autenticação + RBAC",
                target_area="Access & API Security",
                why_it_matters_financially="Evita acesso não autorizado a exportações financeiras, dados PII e funções administrativas.",
                resilience_pattern="Zero Trust / Policy Enforcement Point no API Gateway",
                code_or_config_fix=(
                    "from fastapi import Depends, HTTPException, Security\n"
                    "from fastapi.security import HTTPBearer\n\n"
                    "security = HTTPBearer()\n\n"
                    "def require_admin_scope(token = Security(security)):\n"
                    "    claims = verify_jwt(token.credentials)  # validar iss, aud, exp e assinatura\n"
                    "    if 'ledger:admin' not in claims.get('scopes', []):\n"
                    "        raise HTTPException(status_code=403, detail='Insufficient scope')"
                ),
                detection_rule="SIEM Rule: alert if http.path matches '/admin|/actuator|/debug' AND http.status == 200 AND auth.user == 'anonymous'",
            )
        )
        priority += 1

    if overpriv > 0:
        playbooks.append(
            RemediationPlaybook(
                priority=priority,
                title="Aplicar Princípio do Menor Privilégio (IAM/RBAC)",
                target_area="Identity & Access Management",
                why_it_matters_financially="Contém o raio de explosão (blast radius) caso uma credencial de serviço ou usuário seja comprometida.",
                resilience_pattern="Least Privilege + Short-Lived Credentials (OIDC)",
                code_or_config_fix=(
                    "{\n"
                    '  "Effect": "Allow",\n'
                    '  "Action": ["payments:write", "ledger:append"],\n'
                    '  "Resource": "arn:app:ledger:prod/transactions/*",\n'
                    '  "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }\n'
                    "}"
                ),
                detection_rule="SIEM Rule: alert on IAM wildcard '*' usage or login from dormant account (>90d inactive).",
            )
        )
        priority += 1

    if "*" in target.infrastructure.cors_allowed_origins or not target.infrastructure.waf_enabled:
        playbooks.append(
            RemediationPlaybook(
                priority=priority,
                title="Hardening de Borda: CORS Estrito, Security Headers e Rate Limiting",
                target_area="Infrastructure & Edge Resilience",
                why_it_matters_financially="Previne sequestro de sessão (CSRF/XSS), abuso automatizado de APIs e indisponibilidade por DDoS.",
                resilience_pattern="Defense-in-Depth + Edge Rate Limiting",
                code_or_config_fix=(
                    "# Nginx / Ingress Hardening\n"
                    "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
                    "add_header X-Content-Type-Options \"nosniff\" always;\n"
                    "add_header X-Frame-Options \"DENY\" always;\n"
                    "add_header Content-Security-Policy \"default-src 'self'\" always;\n"
                    "limit_req_zone $binary_remote_addr zone=api_limit:10m rate=30r/s;"
                ),
                detection_rule="Gateway Alert: trigger when 429 Too Many Requests > 50/min from single ASN or IP.",
            )
        )
        priority += 1

    if deps and vuln_deps > 0:
        # Commands are meant to be copy-pasted, so names/versions that are not plain package
        # identifiers are left out, and the name comes from the dependency rather than its display label.
        fixable = [
            (dep.name, node.fixed_version, node.ecosystem.lower())
            for dep, node in zip(target.dependencies, deps.nodes[1:])
            if node.vulnerable
            and node.fixed_version
            and SAFE_PACKAGE_RE.match(dep.name)
            and SAFE_VERSION_RE.match(node.fixed_version)
        ]
        pip_specs = [f'"{name}>={fixed}"' for name, fixed, eco in fixable if eco in {"pip", "pypi"}]
        npm_specs = [f"{name}@^{fixed}" for name, fixed, eco in fixable if eco == "npm"]
        upgrade_commands = ["# Versões mínimas corrigidas para as dependências vulneráveis deste alvo:"]
        if pip_specs:
            upgrade_commands.append(f"pip install --upgrade {' '.join(pip_specs)}")
        if npm_specs:
            upgrade_commands.append(f"npm install {' '.join(npm_specs)}")
        playbooks.append(
            RemediationPlaybook(
                priority=priority,
                title="Remediar Dependências Vulneráveis & Proteger Supply Chain",
                target_area="Dependency & SBOM Security",
                why_it_matters_financially="Elimina vetores conhecidos de RCE, bypass de autenticação e vazamento de tokens.",
                resilience_pattern="Automated SBOM Gate in CI/CD",
                code_or_config_fix="\n".join(upgrade_commands),
                detection_rule="CI/CD Gate: fail pipeline on CVSS >= 7.0 in pip-audit / npm audit / Trivy.",
            )
        )

    result = AIInsightsResult(
        executive_summary=exec_summary,
        top_3_quick_wins=quick_wins[:3],
        resilience_recommendations=resilience_recs,
        playbooks=playbooks,
    )
    if not settings.llm_enabled:
        return result

    try:
        enrichment = request_enrichment(build_sanitized_context(target, access, vulns, deps, risk))
    except LlmError as exc:
        logger.warning("LLM enrichment failed (%s); keeping rule-based insights", exc)
        return result.model_copy(update={"llm_status": "error_fallback"})
    return result.model_copy(
        update={
            "executive_summary": enrichment.executive_summary,
            "top_3_quick_wins": enrichment.top_3_quick_wins,
            "resilience_recommendations": enrichment.resilience_recommendations,
            "source": "llm",
            "llm_model": settings.llm_model,
            "llm_status": "ok",
        }
    )
