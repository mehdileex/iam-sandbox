"""IAM sandbox — FastAPI + SQLAlchemy + SQLite. Fully local."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import __version__
from .config import get_settings
from .db import SessionLocal, init_db
from .logging_redact import configure_logging
from .routers import auth, health, iam_admin
from .seed import seed

settings = get_settings()
configure_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed(db)
    finally:
        db.close()
    # ensure keys exist
    from .security import jwks

    jwks()
    yield


app = FastAPI(
    title="iam-sandbox",
    version=__version__,
    description=(
        "Local, fully working IAM sandbox inspired by TTT-430 (Gestion des rôles Backoffice). "
        "RS256 JWTs, refresh rotation, profiles→roles, aptitudes, service accounts, Mailpit emails. "
        "All data is synthetic. NOT the production IAM maintained by Christophe; see docs/assumptions.md."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8001", "http://127.0.0.1:8001", "http://localhost:8000", "http://127.0.0.1:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(auth.router)
app.include_router(iam_admin.router)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):  # noqa: ANN201
    # no secrets in error bodies
    return JSONResponse(status_code=500, content={"detail": "internal error", "type": exc.__class__.__name__})
