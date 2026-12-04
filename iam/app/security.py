"""Password hashing + real RSA-signed JWTs (RS256) + JWKS export."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from pathlib import Path

import bcrypt
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import get_settings

# ---------------- passwords ----------------

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, hashed: str | None) -> bool:
    if not hashed:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def validate_password_strength(password: str) -> None:
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")


# ---------------- opaque tokens ----------------

def generate_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------- RSA keys ----------------

def _b64url_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _pem_private() -> bytes:
    s = get_settings()
    if s.private_key_pem:
        return s.private_key_pem.encode("utf-8")
    key_dir = Path(s.keys_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "iam_private.pem"
    pub_path = key_dir / "iam_public.pem"
    if priv_path.exists():
        return priv_path.read_bytes()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    try:
        priv_path.chmod(0o600)
    except OSError:
        pass
    return priv_pem


def private_key() -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(_pem_private(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("IAM signing key must be RSA")
    return key


def public_key_pem() -> str:
    pub = private_key().public_key()
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def kid() -> str:
    return get_settings().key_id


def jwks() -> dict:
    pub = private_key().public_key()
    numbers = pub.public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid(),
                "n": _b64url_uint(numbers.n),
                "e": _b64url_uint(numbers.e),
            }
        ]
    }


# ---------------- JWT ----------------

def issue_access_token(
    *,
    subject: str,
    tenant_id: str,
    kind: str,
    roles: list[str],
    scope: list[str] | None = None,
    email: str | None = None,
    name: str | None = None,
    profile: str | None = None,
    ttl_seconds: int,
    extra_claims: dict | None = None,
) -> tuple[str, int, str]:
    """Return (token, expires_in, jti). Real RS256 JWT."""
    s = get_settings()
    now = int(time.time())
    jti = uuid.uuid4().hex
    claims = {
        "iss": s.issuer,
        "aud": s.audience,
        "sub": subject,
        "tid": tenant_id,
        "kind": kind,
        "roles": sorted(roles),
        "iat": now,
        "nbf": now - 5,
        "exp": now + int(ttl_seconds),
        "jti": jti,
    }
    if email is not None:
        claims["email"] = email
    if name is not None:
        claims["name"] = name
    if profile is not None:
        claims["profile"] = profile
    if scope is not None:
        claims["scope"] = " ".join(scope)
    if extra_claims:
        claims.update(extra_claims)
    token = jwt.encode(claims, private_key(), algorithm="RS256", headers={"kid": kid()})
    return token, int(ttl_seconds), jti


def decode_access_token(token: str, *, verify: bool = True, audience: str | None = None) -> dict:
    s = get_settings()
    options = {"verify_signature": verify, "verify_exp": verify}
    kwargs: dict = {"algorithms": ["RS256"], "options": options}
    if verify:
        kwargs["issuer"] = s.issuer
        kwargs["audience"] = audience or s.audience
    else:
        kwargs["options"]["verify_aud"] = False
        kwargs["options"]["verify_iss"] = False
    if verify:
        kwargs["key"] = private_key().public_key()
    else:
        kwargs["key"] = ""
    return jwt.decode(token, **kwargs)


def public_key_jwks_json() -> str:
    return json.dumps(jwks())
