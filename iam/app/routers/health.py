"""Health + meta endpoints."""
from __future__ import annotations

from fastapi import APIRouter

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "iam-sandbox"}


@router.get("/")
def root() -> dict:
    return {
        "service": "iam-sandbox",
        "docs": "/docs",
        "openapi": "/openapi.json",
        "jwks": "/.well-known/jwks.json",
        "note": "Local educational sandbox. All data is synthetic.",
    }
