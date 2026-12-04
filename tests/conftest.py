import os

import httpx
import pytest

IAM = os.environ.get("IAM_BASE_URL", "http://localhost:8000")
TTT = os.environ.get("TTT_API_BASE_URL", "http://localhost:8001")
MAILPIT = os.environ.get("MAILPIT_API_URL", "http://localhost:8025")

SEED_ADMIN = (os.environ.get("SEED_ADMIN_EMAIL", "admin@ir.example"), os.environ.get("SEED_ADMIN_PASSWORD", "Sandbox-Admin-123!"))
SEED_USER = (os.environ.get("SEED_USER_EMAIL", "expert@ir.example"), os.environ.get("SEED_USER_PASSWORD", "Sandbox-User-123!"))
SERVICE = (os.environ.get("TTT_API_CLIENT_ID", "ttt-api"), os.environ.get("TTT_API_CLIENT_SECRET", "synthetic-ttt-api-secret"))


@pytest.fixture(scope="session")
def iam():  # noqa: ANN201
    with httpx.Client(base_url=IAM, timeout=15.0) as c:
        yield c


@pytest.fixture(scope="session")
def ttt():  # noqa: ANN201
    with httpx.Client(base_url=TTT, timeout=30.0) as c:
        yield c


@pytest.fixture(scope="session")
def mailpit():  # noqa: ANN201
    with httpx.Client(base_url=MAILPIT, timeout=10.0) as c:
        yield c


def login(iam, email, password, tenant="ir"):  # noqa: ANN001, ANN201
    r = iam.post("/auth/login", json={"email": email, "password": password, "tenant": tenant})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture()
def admin(iam):  # noqa: ANN001, ANN201
    return login(iam, *SEED_ADMIN)


@pytest.fixture()
def admin_headers(admin):  # noqa: ANN001, ANN201
    return {"authorization": f"Bearer {admin['access_token']}"}


@pytest.fixture()
def service_token(iam):  # noqa: ANN001, ANN201
    r = iam.post("/auth/service-accounts/token", json={"client_id": SERVICE[0], "client_secret": SERVICE[1]})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture()
def service_headers(service_token):  # noqa: ANN001, ANN201
    return {"authorization": f"Bearer {service_token}"}
