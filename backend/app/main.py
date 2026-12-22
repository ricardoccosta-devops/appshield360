from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.api.auth_routes import auth_router, users_router
from app.api.routes import public_router, router
from app.core.accounts import accounts
from app.core.config import settings
from app.core.engine import run_scan
from app.core.store import store

DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")
BODY_METHODS = {"POST", "PUT", "PATCH"}
API_CSP = "default-src 'none'; frame-ancestors 'none'"
# The dashboard uses React inline style attributes, hence style-src-attr; scripts stay same-origin only.
SPA_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


def _configure_logging() -> None:
    logger = logging.getLogger("appshield")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _configure_logging()
    generated_password = accounts.ensure_bootstrap_admin()
    if generated_password:
        # Shown once, on the run that creates the database; it must be replaced at first login.
        print(
            f"[AppShield360] Initial administrator created. Username: {settings.bootstrap_admin_username} | "
            f"Temporary password: {generated_password}",
            file=sys.stderr,
            flush=True,
        )
    store.seed_demo_data()
    for target in store.targets_without_scans():
        store.save_scan(run_scan(target))
    yield


app = FastAPI(
    title=settings.app_name,
    description=f"{settings.tagline} — {settings.description}",
    version=settings.version,
    lifespan=lifespan,
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url="/redoc" if settings.enable_docs else None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
)


def _apply_security_headers(response: Response, path: str) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-site"
    if settings.transport_is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = API_CSP
    # Swagger UI loads its assets from a CDN, so it cannot run under either policy.
    elif not (settings.enable_docs and path.startswith(DOCS_PATHS)):
        response.headers["Content-Security-Policy"] = SPA_CSP
    return response


def _reject(status_code: int, detail: str, path: str) -> Response:
    return _apply_security_headers(JSONResponse({"detail": detail}, status_code=status_code), path)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    path = request.url.path
    if request.method in BODY_METHODS:
        declared = request.headers.get("content-length")
        if declared is None:
            return _reject(411, "Content-Length required", path)
        if not declared.isdigit():
            return _reject(400, "Invalid Content-Length", path)
        if int(declared) > settings.max_request_bytes:
            return _reject(413, "Request body too large", path)
    return _apply_security_headers(await call_next(request), path)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    # The default handler echoes the rejected input, which may carry passwords or submitted secrets.
    errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)

app.include_router(public_router)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(router)

# Serving the built dashboard from the API gives one origin, and therefore one TLS endpoint, for everything.
if settings.frontend_dist and (Path(settings.frontend_dist) / "index.html").is_file():
    app.mount("/", StaticFiles(directory=settings.frontend_dist, html=True), name="dashboard")
