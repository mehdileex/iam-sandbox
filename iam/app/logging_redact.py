"""Logging setup with credential/token redaction."""
from __future__ import annotations

import json
import logging
import re
import sys

REDACT_KEYS = {
    "password",
    "new_password",
    "client_secret",
    "secret",
    "secret_hash",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "api_key",
    "x-api-key",
    "private_key",
}

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def sanitize(obj):  # noqa: ANN001, ANN201
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in REDACT_KEYS:
                out[k] = "***REDACTED***"
            else:
                out[k] = sanitize(v)
        return out
    if isinstance(obj, list):
        return [sanitize(v) for v in obj]
    if isinstance(obj, str):
        return _JWT_RE.sub("***JWT-REDACTED***", obj)
    return obj


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = sanitize(str(record.msg)) if record.msg else record.msg
        if record.args:
            record.args = sanitize(record.args)
        return True


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    handler.addFilter(RedactFilter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    logging.getLogger("uvicorn.access").addFilter(RedactFilter())


def json_dumps_safe(obj) -> str:  # noqa: ANN001
    return json.dumps(sanitize(obj), default=str)
