import hashlib
import hmac
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from secops_soar.api.routes import router
from secops_soar.config import get_settings
from secops_soar.infrastructure.database import create_schema, dispose_database, session_factory
from secops_soar.infrastructure.redis import close_redis


@asynccontextmanager
async def lifespan(_: FastAPI):
    await create_schema()
    yield
    await close_redis()
    await dispose_database()


settings = get_settings()
app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

cors_env = os.environ.get("CORS_ORIGINS", "").strip()
allowed_origins = (
    [o.strip() for o in cors_env.split(",") if o.strip()]
    if cors_env
    else ["http://localhost:8080", "http://127.0.0.1:8080", "http://localhost:5173", "http://localhost:8000"]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ADMIN_ONLY_PREFIXES = ("/api/v1/playbooks", "/api/v1/responders")


@app.middleware("http")
async def unified_soar_auth_middleware(request: Request, call_next):
    """Unified Bearer / PostgreSQL session RBAC guard for all SOAR mutating endpoints."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.url.path.startswith("/api/v1/"):
        require_auth = (
            os.environ.get("SOAR_REQUIRE_AUTH", "").lower() == "true"
            or os.environ.get("REQUIRE_AUTH", "").lower() == "true"
        )
        admin_token = os.environ.get("ADMIN_API_TOKEN", "").strip()
        if require_auth or admin_token:
            auth_header = request.headers.get("authorization", "")
            provided = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
            if not provided:
                return JSONResponse(
                    status_code=401,
                    content={"error": "Unauthorized: please sign in or provide a Bearer token"},
                )
            if admin_token and hmac.compare_digest(provided, admin_token):
                return await call_next(request)

            token_hash = hashlib.sha256(provided.encode("utf-8")).hexdigest()
            async with session_factory() as session:
                row = (
                    await session.execute(
                        text(
                            "SELECT u.id, u.username, u.role "
                            "FROM user_sessions s "
                            "JOIN users u ON u.id = s.user_id "
                            "WHERE s.token_hash = :th AND s.expires_at > NOW() AND UPPER(u.status) = 'ACTIVE' "
                            "LIMIT 1"
                        ),
                        {"th": token_hash},
                    )
                ).mappings().first()
            if not row:
                return JSONResponse(
                    status_code=401,
                    content={"error": "Unauthorized: invalid or expired session token"},
                )
            if any(request.url.path.startswith(p) for p in ADMIN_ONLY_PREFIXES) and row["role"] != "admin":
                return JSONResponse(
                    status_code=403,
                    content={"error": "Forbidden: admin role required to modify playbooks or responders"},
                )
    return await call_next(request)


app.include_router(router)
