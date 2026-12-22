from __future__ import annotations

import json
import logging
import math
import re
import time
from typing import Literal

import httpx
from pydantic import BaseModel, Field

from app.core.config import settings
from app.core.db import database
from app.core.http_utils import request_json_capped
from app.core.models import DependencyItem, Severity

logger = logging.getLogger("appshield.advisories")

OSV_ECOSYSTEMS = {
    "pip": "PyPI",
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "nuget": "NuGet",
    "go": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "composer": "Packagist",
}
MAX_OSV_RESPONSE_BYTES = 2_000_000
MAX_VULNS_PER_PACKAGE = 50
SCAN_TIME_BUDGET_SECONDS = 20.0

# Package names and versions end up inside copy-paste upgrade commands and LLM prompts.
SAFE_PACKAGE_RE = re.compile(r"^[@A-Za-z0-9][A-Za-z0-9._\-/]{0,199}$")
SAFE_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-+_!]{0,63}$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

SEVERITY_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
OSV_SEVERITY_LABELS = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}

# Offline fallback: (first fixed version, advisory, severity).
KNOWN_ADVISORIES: dict[str, tuple[tuple[int, ...], str, Severity]] = {
    "pyjwt": ((2, 4, 0), "CVE-2022-29217: Key confusion / algorithm bypass em versões < 2.4.0", Severity.HIGH),
    "cryptography": ((42, 0, 0), "Múltiplas vulnerabilidades em OpenSSL/ASN.1 em versões < 42.0.0", Severity.HIGH),
    "requests": ((2, 31, 0), "CVE-2023-32681: Vazamento de Proxy-Authorization em redirecionamentos", Severity.MEDIUM),
    "fastapi": ((0, 109, 1), "CVE-2024-24762: ReDoS em python-multipart/Form parsing", Severity.MEDIUM),
    "jsonwebtoken": ((9, 0, 0), "CVE-2022-23540: bypass de validação de assinatura (algoritmo 'none' por padrão) em versões < 9.0.0", Severity.HIGH),
    "axios": ((1, 6, 0), "CVE-2023-45857: Exposição de CSRF token em requisições cross-site", Severity.MEDIUM),
    "lodash": ((4, 17, 21), "CVE-2021-23337: Command Injection via template em versões < 4.17.21", Severity.HIGH),
}

_CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


class AdvisoryMatch(BaseModel):
    text: str
    severity: Severity
    fixed_version: str | None = None
    ids: list[str] = Field(default_factory=list)
    source: Literal["osv", "embedded"]


def parse_version(version_str: str) -> tuple[int, ...]:
    cleaned = version_str.lstrip("^~>=<v ")
    parts: list[int] = []
    for token in cleaned.split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _normalize_name(name: str, osv_ecosystem: str) -> str:
    name = name.strip()
    # PEP 503: PyPI treats runs of '-', '_' and '.' as equivalent and names as case-insensitive.
    return re.sub(r"[-_.]+", "-", name).lower() if osv_ecosystem == "PyPI" else name


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.x base score from its vector string (FIRST specification, section 7.1)."""
    metrics = dict(item.split(":", 1) for item in vector.split("/") if ":" in item)
    if not metrics.get("CVSS", "").startswith("3"):
        return None
    try:
        scope = metrics["S"]
        privileges = _CVSS_PRIVILEGES[scope][metrics["PR"]]
        attack_vector = _CVSS_WEIGHTS["AV"][metrics["AV"]]
        complexity = _CVSS_WEIGHTS["AC"][metrics["AC"]]
        interaction = _CVSS_WEIGHTS["UI"][metrics["UI"]]
        conf, integ, avail = (_CVSS_WEIGHTS["CIA"][metrics[m]] for m in ("C", "I", "A"))
    except KeyError:
        return None

    iss = 1 - (1 - conf) * (1 - integ) * (1 - avail)
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * attack_vector * complexity * privileges * interaction
    raw = min(impact + exploitability, 10) if scope == "U" else min(1.08 * (impact + exploitability), 10)
    scaled = round(raw * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (math.floor(scaled / 10_000) + 1) / 10


def _severity_of(vuln: dict) -> Severity | None:
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if label in OSV_SEVERITY_LABELS:
        return OSV_SEVERITY_LABELS[label]
    scores = [
        cvss3_base_score(str(entry.get("score", "")))
        for entry in vuln.get("severity") or []
        if isinstance(entry, dict) and entry.get("type") == "CVSS_V3"
    ]
    known = [score for score in scores if score is not None]
    if not known:
        return None
    best = max(known)
    if best >= 9.0:
        return Severity.CRITICAL
    if best >= 7.0:
        return Severity.HIGH
    if best >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _fixed_versions(vuln: dict, package: str, current: tuple[int, ...]) -> list[str]:
    fixes: list[str] = []
    for affected in vuln.get("affected") or []:
        affected_package = (affected.get("package") or {}) if isinstance(affected, dict) else {}
        ecosystem = str(affected_package.get("ecosystem", ""))
        if _normalize_name(str(affected_package.get("name", "")), ecosystem) != package:
            continue
        for version_range in affected.get("ranges") or []:
            if version_range.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                continue
            for event in version_range.get("events") or []:
                fixed = str(event.get("fixed", ""))
                if SAFE_VERSION_RE.match(fixed) and parse_version(fixed) > current:
                    fixes.append(fixed)
    return fixes


def condense_osv_vulns(vulns: list, package: str, version: str) -> AdvisoryMatch | None:
    active = [v for v in vulns if isinstance(v, dict) and not v.get("withdrawn")][:MAX_VULNS_PER_PACKAGE]
    if not active:
        return None

    current = parse_version(version)
    ids: list[str] = []
    required_fixes: list[str] = []
    best_severity: Severity | None = None
    headline = active[0]

    for vuln in active:
        severity = _severity_of(vuln)
        if severity and (best_severity is None or SEVERITY_RANK[severity] > SEVERITY_RANK[best_severity]):
            best_severity, headline = severity, vuln
        candidates = [str(vuln.get("id", "")), *(str(alias) for alias in vuln.get("aliases") or [])]
        identifier = next((c for c in candidates if CVE_RE.fullmatch(c)), candidates[0])
        if identifier and identifier not in ids:
            ids.append(identifier)
        fixes = _fixed_versions(vuln, package, current)
        if fixes:
            required_fixes.append(min(fixes, key=parse_version))

    summary = str(headline.get("summary") or headline.get("details") or "Vulnerabilidade conhecida")[:200]
    more = f" (+{len(ids) - 3})" if len(ids) > 3 else ""
    text = f"{', '.join(ids[:3])}{more}: {summary}"
    if best_severity is None:
        text += " (severidade não informada pela OSV; tratada como média)"
    return AdvisoryMatch(
        text=text,
        severity=best_severity or Severity.MEDIUM,
        # Clearing every advisory requires the highest of the per-advisory minimum fixes.
        fixed_version=max(required_fixes, key=parse_version) if required_fixes else None,
        ids=ids[:20],
        source="osv",
    )


def embedded_match(dep: DependencyItem) -> AdvisoryMatch | None:
    entry = KNOWN_ADVISORIES.get(dep.name.strip().lower())
    if not entry:
        return None
    min_safe, text, severity = entry
    if parse_version(dep.version) >= min_safe:
        return None
    return AdvisoryMatch(
        text=text,
        severity=severity,
        fixed_version=".".join(str(part) for part in min_safe),
        ids=CVE_RE.findall(text),
        source="embedded",
    )


def _cache_get(ecosystem: str, name: str, version: str) -> tuple[AdvisoryMatch | None, bool] | None:
    """Return (match, is_fresh) for a cached lookup, or None when the package was never looked up."""
    rows = database.query(
        "SELECT payload, fetched_at FROM advisory_cache WHERE ecosystem = ? AND name = ? AND version = ?",
        (ecosystem, name, version),
    )
    if not rows:
        return None
    payload = json.loads(rows[0]["payload"])
    match = AdvisoryMatch.model_validate(payload) if payload else None
    return match, time.time() - rows[0]["fetched_at"] < settings.osv_cache_ttl_hours * 3600


def _cache_put(ecosystem: str, name: str, version: str, match: AdvisoryMatch | None) -> None:
    database.execute(
        "INSERT OR REPLACE INTO advisory_cache (ecosystem, name, version, payload, fetched_at) VALUES (?, ?, ?, ?, ?)",
        (ecosystem, name, version, match.model_dump_json() if match else "null", time.time()),
    )


def _build_client() -> httpx.Client:
    return httpx.Client(timeout=settings.osv_timeout_seconds, follow_redirects=False)


def find_advisories(dependencies: list[DependencyItem]) -> tuple[list[AdvisoryMatch | None], str]:
    """Match each dependency against known advisories; returns the matches and the data source used."""
    if not settings.osv_enabled:
        return [embedded_match(dep) for dep in dependencies], "embedded"

    matches: list[AdvisoryMatch | None] = []
    degraded = False
    osv_reachable = True
    lookups = 0
    deadline = time.monotonic() + SCAN_TIME_BUDGET_SECONDS

    with _build_client() as client:
        for dep in dependencies:
            ecosystem = OSV_ECOSYSTEMS.get(dep.ecosystem.lower())
            version = dep.version.lstrip("^~>=<v ")
            name = _normalize_name(dep.name, ecosystem or "")
            if ecosystem is None or not SAFE_PACKAGE_RE.match(name) or not SAFE_VERSION_RE.match(version):
                matches.append(embedded_match(dep))
                continue

            cached = _cache_get(ecosystem, name, version)
            if cached is not None and cached[1]:
                matches.append(cached[0])
                continue

            within_budget = lookups < settings.osv_max_lookups_per_scan and time.monotonic() < deadline
            if osv_reachable and within_budget:
                lookups += 1
                try:
                    data = request_json_capped(
                        client,
                        "POST",
                        f"{settings.osv_api_url}/v1/query",
                        limit=MAX_OSV_RESPONSE_BYTES,
                        json={"package": {"name": name, "ecosystem": ecosystem}, "version": version},
                    )
                    if not isinstance(data, dict):
                        raise ValueError("unexpected OSV response shape")
                    match = condense_osv_vulns(data.get("vulns") or [], name, version)
                    _cache_put(ecosystem, name, version, match)
                    matches.append(match)
                    continue
                except (httpx.HTTPError, ValueError) as exc:
                    # One failure is enough: do not make every remaining package wait for a timeout.
                    osv_reachable = False
                    logger.warning("OSV lookup failed (%s); using cached/embedded advisories", type(exc).__name__)

            degraded = True
            matches.append(cached[0] if cached is not None else embedded_match(dep))

    return matches, "osv_degraded" if degraded else "osv"
