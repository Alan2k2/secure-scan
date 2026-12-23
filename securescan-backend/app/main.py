from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.core.database import AsyncSessionLocal, Base, engine
import app.core.models_registry  # noqa: F401
from app.core.seed import seed_demo_workspace
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.modules.authentication.router import router as auth_router
from app.modules.organizations.router import router as org_router
from app.modules.reports.ciso_router import router as ciso_router
from app.modules.reports.pentest_router import router as pentest_router
from app.modules.reports.router import router as reports_router
from app.modules.scans.advanced_router import router as advanced_scans_router
from app.modules.scans.cloud_sec_router import router as cloud_sec_router
from app.modules.scans.enterprise_router import router as enterprise_router
from app.modules.scans.router import router as scans_router
from app.modules.scans.secops_router import router as secops_router
from app.modules.servers.router import router as servers_router
from app.modules.vulnerabilities.router import router as vulnerabilities_router
from app.modules.websites.router import router as websites_router

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as session:
        await seed_demo_workspace(session)
    yield


app = FastAPI(
    title=f"{settings.app_name} API",
    version="0.2.0",
    description="Unified defensive security platform control plane (Nubicus SecureScan).",
    openapi_url=f"{settings.api_v1_prefix}/openapi.json",
    docs_url="/docs",
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_origin_regex=r"https://.*\.(vercel\.app|onrender\.com)",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/health", tags=["system"])
async def health_check():
    return {"status": "ok", "service": settings.app_name, "env": settings.app_env}


app.include_router(auth_router, prefix=settings.api_v1_prefix)
app.include_router(org_router, prefix=settings.api_v1_prefix)
app.include_router(websites_router, prefix=settings.api_v1_prefix)
app.include_router(servers_router, prefix=settings.api_v1_prefix)
app.include_router(scans_router, prefix=settings.api_v1_prefix)
app.include_router(advanced_scans_router, prefix=settings.api_v1_prefix)
app.include_router(enterprise_router, prefix=settings.api_v1_prefix)
app.include_router(secops_router, prefix=settings.api_v1_prefix)
app.include_router(cloud_sec_router, prefix=settings.api_v1_prefix)
app.include_router(vulnerabilities_router, prefix=settings.api_v1_prefix)
app.include_router(reports_router, prefix=settings.api_v1_prefix)
app.include_router(ciso_router, prefix=settings.api_v1_prefix)
app.include_router(pentest_router, prefix=settings.api_v1_prefix)
