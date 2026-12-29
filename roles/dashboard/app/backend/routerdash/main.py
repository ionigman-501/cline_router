"""FastAPI application: security middleware, auth routes, health endpoint
and the built Mantine SPA (served from ROUTERDASH_WWW with history fallback)."""

from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .config import settings
from .db import init_db
from .metrics import sample_leases_once, sample_once, start_lease_sampler, start_sampler
from .routes_account import router as account_router
from .routes_auth import router as auth_router
from .routes_read import router as read_router
from .routes_write import router as write_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    sample_once()
    sample_leases_once()
    start_sampler()
    start_lease_sampler()
    yield


app = FastAPI(
    title="RouterDash",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # CSRF defense-in-depth on top of the SameSite=strict cookie: reject
    # cross-site mutating requests by comparing Origin to Host.
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host", ""):
            return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline';"
        " script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    if settings.hsts_max_age > 0:
        response.headers["Strict-Transport-Security"] = (
            f"max-age={settings.hsts_max_age}; includeSubDomains"
        )
    return response


app.include_router(auth_router)
app.include_router(read_router)
app.include_router(write_router)
app.include_router(account_router)


@app.get("/api/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": __version__}


# --- SPA serving -------------------------------------------------------------
# Assets are immutable-hashed by Vite; everything else that isn't /api falls
# back to index.html so react-router owns client-side paths.

if settings.www_dir.is_dir():
    assets = settings.www_dir / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa(full_path: str):
        if full_path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        candidate = (settings.www_dir / full_path).resolve() if full_path else None
        if (
            candidate is not None
            and candidate.is_file()
            and candidate.is_relative_to(settings.www_dir.resolve())
        ):
            return FileResponse(candidate)
        return FileResponse(settings.www_dir / "index.html")

else:

    @app.get("/", include_in_schema=False)
    async def no_spa() -> JSONResponse:
        return JSONResponse(
            {
                "detail": "Frontend build not deployed. Run roles/dashboard/app/build.sh"
                " and re-apply the playbook."
            },
            status_code=503,
        )
