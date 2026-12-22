from __future__ import annotations

from app.core.models import (
    AccessDiscoveryResult,
    AttackSurfaceResult,
    Severity,
    SurfaceNode,
    TargetApplication,
)

HIGH_RISK_PORTS = {22, 23, 3389, 5432, 3306, 1521, 6379, 27017}


def analyze_attack_surface(
    target: TargetApplication,
    access_result: AccessDiscoveryResult | None = None,
) -> AttackSurfaceResult:
    nodes: list[SurfaceNode] = []
    public_entries = 0
    internal_assets = 0
    shadow_or_admin = 0

    if target.base_url:
        public_entries += 1
        nodes.append(
            SurfaceNode(
                id="ingress-main",
                label=target.base_url,
                node_type="internet_ingress",
                exposure="public",
                risk_level=Severity.HIGH if not target.infrastructure.waf_enabled else Severity.LOW,
                details=f"TLS: {target.infrastructure.tls_version} | WAF: {'On' if target.infrastructure.waf_enabled else 'Off'}",
            )
        )

    endpoints = access_result.endpoints if access_result else []
    for idx, ep in enumerate(endpoints):
        is_admin_or_shadow = any(k in ep.path.lower() for k in ("admin", "actuator", "debug", "pprof", "impersonate"))
        if is_admin_or_shadow:
            shadow_or_admin += 1
        if ep.exposed_internet:
            public_entries += 1
        else:
            internal_assets += 1

        risk = Severity.LOW
        if not ep.authenticated and ep.sensitive_data:
            risk = Severity.CRITICAL
        elif is_admin_or_shadow or (ep.exposed_internet and not ep.authenticated):
            risk = Severity.HIGH
        elif ep.exposed_internet and not ep.rate_limited:
            risk = Severity.MEDIUM

        nodes.append(
            SurfaceNode(
                id=f"ep-{idx}",
                label=f"{ep.method} {ep.path}",
                node_type="api_endpoint",
                exposure="public" if ep.exposed_internet else "internal",
                risk_level=risk,
                details=f"Auth: {ep.auth_type} | RateLimit: {'Yes' if ep.rate_limited else 'No'}",
            )
        )

    for port in target.infrastructure.open_ports:
        is_risky = port in HIGH_RISK_PORTS or port in {80, 8080}
        if is_risky:
            public_entries += 1
        nodes.append(
            SurfaceNode(
                id=f"port-{port}",
                label=f"Port {port}",
                node_type="port",
                exposure="public" if port in {80, 443, 8080} else "restricted",
                risk_level=Severity.HIGH if port in HIGH_RISK_PORTS else (Severity.MEDIUM if port in {80, 8080} else Severity.LOW),
                details="Porta administrativa/banco de dados exposta" if port in HIGH_RISK_PORTS else "Porta de serviço web",
            )
        )

    for bucket in target.infrastructure.public_storage_buckets:
        public_entries += 1
        nodes.append(
            SurfaceNode(
                id=f"bucket-{bucket}",
                label=bucket,
                node_type="storage",
                exposure="public",
                risk_level=Severity.HIGH,
                details="Bucket de armazenamento com exposição pública",
            )
        )

    for p in target.principals:
        if p.principal_type == "external_integration":
            nodes.append(
                SurfaceNode(
                    id=f"ext-{p.principal_id}",
                    label=p.name,
                    node_type="integration",
                    exposure="public",
                    risk_level=Severity.MEDIUM,
                    details=f"Integração externa | Cross-account: {p.cross_account}",
                )
            )

    raw_score = (
        public_entries * 8
        + shadow_or_admin * 15
        + len(target.infrastructure.public_storage_buckets) * 18
        + sum(12 for p in target.infrastructure.open_ports if p in HIGH_RISK_PORTS)
        + (0 if target.infrastructure.waf_enabled else 12)
    )
    exposure_score = min(100, raw_score)

    return AttackSurfaceResult(
        exposure_score=exposure_score,
        public_entry_points=public_entries,
        internal_assets=internal_assets,
        shadow_or_admin_endpoints=shadow_or_admin,
        open_ports=target.infrastructure.open_ports,
        nodes=nodes,
    )
