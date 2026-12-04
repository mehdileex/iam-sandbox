"""Runtime (in-memory) configuration knobs for the sandbox."""
from __future__ import annotations

from .config import get_settings

_s = get_settings()

_runtime = {
    "access_token_ttl_seconds": _s.access_token_ttl_seconds,
    "refresh_token_ttl_seconds": _s.refresh_token_ttl_seconds,
}


def get_runtime_config() -> dict:
    return dict(_runtime)


def update_runtime_config(patch: dict) -> dict:
    for k, v in patch.items():
        if v is not None and k in _runtime:
            _runtime[k] = v
    return get_runtime_config()


def access_ttl() -> int:
    return int(_runtime["access_token_ttl_seconds"])


def refresh_ttl() -> int:
    return int(_runtime["refresh_token_ttl_seconds"])
