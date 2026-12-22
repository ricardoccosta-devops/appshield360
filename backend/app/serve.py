"""Production entry point: `python -m app.serve`. Applies the transport rules from the settings."""
from __future__ import annotations

import uvicorn

from app.core.config import PlatformSettings, is_loopback_host, settings

# TLS 1.2 keeps only forward-secret AEAD suites; TLS 1.3 suites are always enabled by OpenSSL.
TLS_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


def build_server_options(config: PlatformSettings) -> dict:
    if not is_loopback_host(config.host) and not config.transport_is_secure:
        raise RuntimeError(
            f"Refusing to listen on {config.host} without TLS: sessions and reports would cross the network in "
            "clear text. Set APPSHIELD_TLS_CERT_FILE and APPSHIELD_TLS_KEY_FILE, or set "
            "APPSHIELD_BEHIND_TLS_PROXY=true when a trusted reverse proxy terminates HTTPS."
        )

    options: dict = {
        "host": config.host,
        "port": config.port,
        "server_header": False,
        # Forwarded headers are honoured only from the declared proxy; otherwise clients could spoof their IP.
        "proxy_headers": config.behind_tls_proxy,
        "forwarded_allow_ips": config.forwarded_allow_ips if config.behind_tls_proxy else None,
    }
    if config.tls_enabled:
        options.update(
            ssl_certfile=config.tls_cert_file,
            ssl_keyfile=config.tls_key_file,
            ssl_keyfile_password=config.tls_key_password,
            ssl_ciphers=TLS_CIPHERS,
        )
    return options


def main() -> None:
    try:
        options = build_server_options(settings)
    except RuntimeError as exc:
        raise SystemExit(f"[AppShield360] {exc}") from None
    uvicorn.run("app.main:app", **options)


if __name__ == "__main__":
    main()
