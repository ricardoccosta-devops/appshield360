from __future__ import annotations

from app.core.models import (
    DependencyEdge,
    DependencyMappingResult,
    DependencyNode,
    Severity,
    TargetApplication,
)
from app.modules.advisories import find_advisories


def analyze_dependencies(target: TargetApplication) -> DependencyMappingResult:
    nodes: list[DependencyNode] = [
        DependencyNode(
            id=target.id,
            name=target.name,
            version="app",
            ecosystem="application",
            vulnerable=False,
            severity=Severity.INFO,
        )
    ]
    edges: list[DependencyEdge] = []
    spof_list: list[str] = []
    vulnerable_count = 0

    matches, advisory_source = find_advisories(target.dependencies)

    for idx, (dep, match) in enumerate(zip(target.dependencies, matches)):
        node_id = f"dep-{idx}-{dep.name}"
        sev = match.severity if match else Severity.INFO
        if match:
            vulnerable_count += 1

        nodes.append(
            DependencyNode(
                id=node_id,
                name=dep.target_service or dep.name,
                version=dep.version,
                ecosystem=dep.ecosystem,
                vulnerable=match is not None,
                advisory=match.text if match else None,
                advisory_ids=match.ids if match else [],
                advisory_source=match.source if match else None,
                fixed_version=match.fixed_version if match else None,
                severity=sev,
            )
        )

        relation = "connects_to" if dep.ecosystem in {"service", "database"} else "depends_on_package"
        blast = "high" if (dep.criticality == "mission_critical" or sev == Severity.CRITICAL) else (
            "medium" if (dep.ecosystem in {"database", "service"} or sev == Severity.HIGH) else "low"
        )

        edges.append(
            DependencyEdge(
                source=target.id,
                target=node_id,
                relation=relation,
                blast_radius=blast,
            )
        )

        if dep.ecosystem in {"database", "service"} and dep.criticality in {"mission_critical", "high"}:
            spof_list.append(f"{dep.target_service or dep.name} ({dep.ecosystem})")

    return DependencyMappingResult(
        total_dependencies=len(target.dependencies),
        vulnerable_dependencies=vulnerable_count,
        advisory_source=advisory_source,
        single_points_of_failure=spof_list,
        nodes=nodes,
        edges=edges,
    )
