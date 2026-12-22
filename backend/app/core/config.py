from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

BACKEND_DIR = Path(__file__).resolve().parents[2]
DEFAULT_CORS_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name)
    if raw is None:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _env_text(name: str) -> str | None:
    return os.environ.get(name, "").strip() or None


def is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _require_secure_url(name: str, url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme == "https" and parsed.hostname:
        return url.rstrip("/")
    # Plain HTTP would expose the credential and the payload; allowed only for a local gateway.
    if parsed.scheme == "http" and parsed.hostname and is_loopback_host(parsed.hostname):
        return url.rstrip("/")
    raise RuntimeError(f"{name} must be an https URL (http is accepted only for loopback hosts)")


class PlatformSettings(BaseModel):
    app_name: str = "AppShield360"
    tagline: str = "Discover. Analyze. Protect."
    description: str = "Intelligent Application Security Discovery Platform"
    version: str = "1.2.0"

    db_path: str
    seed_demo_data: bool = True

    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str | None = Field(default=None, repr=False)
    session_idle_minutes: int = 30
    session_absolute_hours: int = 8

    host: str = "127.0.0.1"
    port: int = 8000
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    tls_key_password: str | None = Field(default=None, repr=False)
    behind_tls_proxy: bool = False
    forwarded_allow_ips: str = "127.0.0.1"
    frontend_dist: str | None = None

    cors_origins: list[str] = Field(default_factory=lambda: list(DEFAULT_CORS_ORIGINS))
    enable_docs: bool = False

    live_probe_enabled: bool = False
    probe_allowed_hosts: list[str] = Field(default_factory=list)
    probe_max_response_bytes: int = 2_000_000

    llm_enabled: bool = False
    llm_base_url: str | None = None
    llm_api_key: str | None = Field(default=None, repr=False)
    llm_model: str | None = None
    llm_timeout_seconds: float = 20.0

    osv_enabled: bool = False
    osv_api_url: str = "https://api.osv.dev"
    osv_timeout_seconds: float = 5.0
    osv_cache_ttl_hours: int = 24
    osv_max_lookups_per_scan: int = 200

    max_request_bytes: int = 1_048_576
    rate_limit_per_minute: int = 120
    auth_failure_limit: int = 10
    auth_failure_window_seconds: int = 300
    user_failure_limit: int = 10
    user_failure_window_seconds: int = 900

    max_targets: int = 200
    max_scans_per_target: int = 20
    max_users: int = 500

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert_file and self.tls_key_file)

    @property
    def transport_is_secure(self) -> bool:
        return self.tls_enabled or self.behind_tls_proxy


def load_settings() -> PlatformSettings:
    cors_origins = _env_list("APPSHIELD_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    if "*" in cors_origins:
        raise RuntimeError("APPSHIELD_CORS_ORIGINS must be an explicit allowlist; '*' is not accepted")

    cert_file = _env_text("APPSHIELD_TLS_CERT_FILE")
    key_file = _env_text("APPSHIELD_TLS_KEY_FILE")
    if bool(cert_file) != bool(key_file):
        raise RuntimeError("APPSHIELD_TLS_CERT_FILE and APPSHIELD_TLS_KEY_FILE must be set together")
    for tls_file in (cert_file, key_file):
        if tls_file and not Path(tls_file).is_file():
            raise RuntimeError(f"TLS file not found: {tls_file}")

    bootstrap_password = os.environ.get("APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD") or None
    if bootstrap_password and not MIN_PASSWORD_LENGTH <= len(bootstrap_password) <= MAX_PASSWORD_LENGTH:
        raise RuntimeError(
            f"APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD must have {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters"
        )

    llm_enabled = _env_flag("APPSHIELD_LLM_ENABLED")
    llm_base_url = _env_text("APPSHIELD_LLM_BASE_URL")
    llm_api_key = _env_text("APPSHIELD_LLM_API_KEY")
    llm_model = _env_text("APPSHIELD_LLM_MODEL")
    if llm_enabled:
        if not (llm_base_url and llm_api_key and llm_model):
            raise RuntimeError(
                "APPSHIELD_LLM_ENABLED requires APPSHIELD_LLM_BASE_URL, APPSHIELD_LLM_API_KEY and APPSHIELD_LLM_MODEL"
            )
        llm_base_url = _require_secure_url("APPSHIELD_LLM_BASE_URL", llm_base_url)

    frontend_dist = os.environ.get("APPSHIELD_FRONTEND_DIST")
    if frontend_dist is None:
        frontend_dist = str(BACKEND_DIR.parent / "frontend" / "dist")

    return PlatformSettings(
        db_path=_env_text("APPSHIELD_DB_PATH") or str(BACKEND_DIR / "data" / "appshield360.db"),
        seed_demo_data=_env_flag("APPSHIELD_SEED_DEMO_DATA", default=True),
        bootstrap_admin_username=(_env_text("APPSHIELD_BOOTSTRAP_ADMIN_USERNAME") or "admin").lower(),
        bootstrap_admin_password=bootstrap_password,
        host=_env_text("APPSHIELD_HOST") or "127.0.0.1",
        port=int(_env_text("APPSHIELD_PORT") or 8000),
        tls_cert_file=cert_file,
        tls_key_file=key_file,
        tls_key_password=os.environ.get("APPSHIELD_TLS_KEY_PASSWORD") or None,
        behind_tls_proxy=_env_flag("APPSHIELD_BEHIND_TLS_PROXY"),
        forwarded_allow_ips=_env_text("APPSHIELD_FORWARDED_ALLOW_IPS") or "127.0.0.1",
        frontend_dist=frontend_dist.strip() or None,
        cors_origins=cors_origins,
        enable_docs=_env_flag("APPSHIELD_ENABLE_DOCS"),
        live_probe_enabled=_env_flag("APPSHIELD_ALLOW_LIVE_PROBE"),
        probe_allowed_hosts=[h.lower() for h in _env_list("APPSHIELD_PROBE_ALLOWED_HOSTS", [])],
        llm_enabled=llm_enabled,
        llm_base_url=llm_base_url,
        llm_api_key=llm_api_key,
        llm_model=llm_model,
        osv_enabled=_env_flag("APPSHIELD_OSV_ENABLED"),
        osv_api_url=_require_secure_url(
            "APPSHIELD_OSV_API_URL", _env_text("APPSHIELD_OSV_API_URL") or "https://api.osv.dev"
        ),
    )


settings = load_settings()
