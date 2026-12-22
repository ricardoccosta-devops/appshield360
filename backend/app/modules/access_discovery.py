from __future__ import annotations

import json

import httpx

from app.core.config import settings
from app.core.probe_policy import evaluate_probe_target
from app.core.models import (
    AccessDiscoveryResult,
    DiscoveredEndpoint,
    DiscoveredPermissionGap,
    Severity,
    TargetApplication,
)

SENSITIVE_PATH_HINTS = ("admin", "actuator", "debug", "pprof", "metrics", "export", "impersonate", "ledger", "secret")
PUBLIC_HEALTH_PATHS = {"/health", "/api/v1/health", "/ready"}
DORMANT_AFTER_DAYS = 90


def _extract_openapi_endpoints(spec: dict) -> list[DiscoveredEndpoint]:
    discovered: list[DiscoveredEndpoint] = []
    paths = spec.get("paths", {})
    global_security = bool(spec.get("security"))
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, meta in methods.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                continue
            if not isinstance(meta, dict):
                continue
            op_security = meta.get("security")
            has_auth = bool(op_security) if op_security is not None else global_security
            auth_type = "oauth2/bearer" if has_auth else "none"
            sensitive = any(hint in path.lower() for hint in SENSITIVE_PATH_HINTS)
            discovered.append(
                DiscoveredEndpoint(
                    path=path,
                    method=method.upper(),
                    auth_type=auth_type,
                    authenticated=has_auth,
                    exposed_internet=True,
                    rate_limited=False,
                    sensitive_data=sensitive,
                    risk_flag="Unauthenticated sensitive endpoint" if (not has_auth and sensitive) else None,
                    source="openapi",
                )
            )
    return discovered


def _fetch_openapi_capped(client: httpx.Client, url: str) -> dict | None:
    with client.stream("GET", url) as resp:
        if resp.status_code != 200:
            return None
        body = bytearray()
        for chunk in resp.iter_bytes():
            body.extend(chunk)
            if len(body) > settings.probe_max_response_bytes:
                return None
    data = json.loads(body)
    return data if isinstance(data, dict) and "paths" in data else None


def _safe_passive_probe(base_url: str) -> tuple[str, list[DiscoveredEndpoint]]:
    """Non-destructive passive check for OpenAPI spec on authorized targets."""
    blocked_reason = evaluate_probe_target(base_url)
    if blocked_reason:
        return blocked_reason, []

    # trust_env=False keeps proxy/credential environment variables out of scanner traffic.
    with httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False) as client:
        for suffix in ("/openapi.json", "/swagger.json"):
            try:
                spec = _fetch_openapi_capped(client, f"{base_url.rstrip('/')}{suffix}")
            except (httpx.HTTPError, ValueError):
                continue
            if spec is not None:
                endpoints = _extract_openapi_endpoints(spec)
                for ep in endpoints:
                    ep.source = "live_probe"
                return f"discovered_openapi_at_{suffix}", endpoints
    return "probe_completed_no_openapi_exposed", []


def analyze_access(target: TargetApplication) -> AccessDiscoveryResult:
    endpoints: list[DiscoveredEndpoint] = []
    seen_keys: set[tuple[str, str]] = set()

    for ep in target.endpoints:
        is_auth = ep.auth_type.lower() not in {"none", "", "public"}
        sensitive = ep.sensitive_data or any(h in ep.path.lower() for h in SENSITIVE_PATH_HINTS)
        risk_flag = None
        if not is_auth and sensitive:
            risk_flag = "Endpoint sensível sem autenticação"
        elif not is_auth and ep.exposed_internet and ep.path not in PUBLIC_HEALTH_PATHS:
            risk_flag = "Endpoint público sem autenticação"
        elif is_auth and not ep.rate_limited and ep.exposed_internet:
            risk_flag = "Sem Rate Limiting (risco de brute-force/DoS)"

        key = (ep.method.upper(), ep.path)
        seen_keys.add(key)
        endpoints.append(
            DiscoveredEndpoint(
                path=ep.path,
                method=ep.method.upper(),
                auth_type=ep.auth_type,
                authenticated=is_auth,
                exposed_internet=ep.exposed_internet,
                rate_limited=ep.rate_limited,
                sensitive_data=sensitive,
                risk_flag=risk_flag,
                source="manifest",
            )
        )

    if target.openapi_spec:
        for ep in _extract_openapi_endpoints(target.openapi_spec):
            if (ep.method, ep.path) not in seen_keys:
                seen_keys.add((ep.method, ep.path))
                endpoints.append(ep)

    live_probe_status = "not_requested"
    if target.enable_live_passive_probe and target.base_url:
        live_probe_status, probed = _safe_passive_probe(target.base_url)
        for ep in probed:
            if (ep.method, ep.path) not in seen_keys:
                seen_keys.add((ep.method, ep.path))
                endpoints.append(ep)

    permission_gaps: list[DiscoveredPermissionGap] = []
    overprivileged_ids: set[str] = set()
    integrations: list[str] = []

    for p in target.principals:
        if p.principal_type == "external_integration":
            integrations.append(p.name)

        has_wildcard_perm = any("*" in perm for perm in p.permissions)
        is_admin = any("admin" in perm.lower() or "impersonate" in perm.lower() for perm in p.permissions)

        if has_wildcard_perm or "*" in p.resources:
            overprivileged_ids.add(p.principal_id)
            permission_gaps.append(
                DiscoveredPermissionGap(
                    principal_id=p.principal_id,
                    principal_name=p.name,
                    principal_type=p.principal_type,
                    issue="Permissões excessivas com wildcard (*) violando Least Privilege",
                    severity=Severity.CRITICAL if p.cross_account else Severity.HIGH,
                    permissions=p.permissions,
                    resources=p.resources,
                    recommendation="Restringir permissões para ações granulares e recursos específicos.",
                )
            )

        if p.principal_type == "user" and not p.mfa_enabled:
            overprivileged_ids.add(p.principal_id)
            permission_gaps.append(
                DiscoveredPermissionGap(
                    principal_id=p.principal_id,
                    principal_name=p.name,
                    principal_type=p.principal_type,
                    issue="Usuário humano com privilégios sem MFA habilitado",
                    severity=Severity.CRITICAL if is_admin else Severity.HIGH,
                    permissions=p.permissions,
                    resources=p.resources,
                    recommendation="Exigir MFA (FIDO2/TOTP) imediatamente para todas as contas humanas.",
                )
            )

        # Stale service credentials are as exploitable as stale human accounts, and less watched.
        if p.last_active_days > DORMANT_AFTER_DAYS and p.permissions:
            overprivileged_ids.add(p.principal_id)
            permission_gaps.append(
                DiscoveredPermissionGap(
                    principal_id=p.principal_id,
                    principal_name=p.name,
                    principal_type=p.principal_type,
                    issue=f"Identidade dormente/inativa há {p.last_active_days} dias com permissões ativas",
                    severity=Severity.HIGH,
                    permissions=p.permissions,
                    resources=p.resources,
                    recommendation="Revogar acessos de contas inativas > 90 dias (IAM Hygiene).",
                )
            )

        if p.cross_account and p.principal_type in {"service_account", "external_integration"}:
            permission_gaps.append(
                DiscoveredPermissionGap(
                    principal_id=p.principal_id,
                    principal_name=p.name,
                    principal_type=p.principal_type,
                    issue="Acesso cross-account de identidade não-humana requer validação de escopo e rotação",
                    severity=Severity.MEDIUM,
                    permissions=p.permissions,
                    resources=p.resources,
                    recommendation="Aplicar ExternalId/OIDC federado com tokens de curta duração.",
                )
            )

    unauth_count = sum(1 for ep in endpoints if not ep.authenticated and ep.path not in PUBLIC_HEALTH_PATHS)
    sens_unauth = sum(1 for ep in endpoints if not ep.authenticated and ep.sensitive_data)

    return AccessDiscoveryResult(
        total_endpoints=len(endpoints),
        unauthenticated_endpoints=unauth_count,
        sensitive_unauthenticated=sens_unauth,
        total_principals=len(target.principals),
        overprivileged_principals=len(overprivileged_ids),
        endpoints=endpoints,
        permission_gaps=permission_gaps,
        integrations=integrations,
        live_probe_status=live_probe_status,
    )
