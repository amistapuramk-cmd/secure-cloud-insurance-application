import io
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from models import User, db  # noqa: E402


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    WTF_CSRF_ENABLED = False
    UPLOAD_DIR = "/tmp/sci_test_uploads"


@pytest.fixture
def client():
    app = create_app(TestConfig)
    with app.app_context():
        admin = User(name="Admin", email="admin@x.com", role="admin")
        admin.set_password("AdminPass123!")
        db.session.add(admin)
        db.session.commit()
    return app.test_client()


def register_login(c, email="a@x.com", pw="Password123!"):
    c.post("/register", data={"name": "A", "email": email, "password": pw})
    return c.post("/login", data={"email": email, "password": pw}, follow_redirects=True)


def test_weak_password_rejected(client):
    r = client.post("/register", data={"name": "A", "email": "a@x.com", "password": "short"})
    assert b"Password must be" in r.data


def test_full_flow_and_access_control(client):
    assert b"My Policies" in register_login(client).data
    client.post("/policies/new", data={"plan": "health", "coverage": "100000"})
    r = client.post("/claims/new", data={
        "policy_id": 1, "amount": "500", "description": "Hospital visit",
        "document": (io.BytesIO(b"%PDF-secret"), "bill.pdf")},
        content_type="multipart/form-data", follow_redirects=True)
    assert b"Claim #1" in r.data
    # stored file must be encrypted
    stored = os.listdir(TestConfig.UPLOAD_DIR)[0]
    assert b"%PDF-secret" not in open(os.path.join(TestConfig.UPLOAD_DIR, stored), "rb").read()
    assert client.get("/claims/1/document").data == b"%PDF-secret"
    # customer cannot reach admin
    assert client.get("/admin").status_code == 403
    client.post("/logout")
    # another customer cannot read the claim
    register_login(client, "b@x.com")
    assert client.get("/claims/1").status_code == 403
    client.post("/logout")
    # admin can approve
    client.post("/login", data={"email": "admin@x.com", "password": "AdminPass123!"})
    client.post("/admin/claims/1/decide", data={"decision": "approved", "note": "ok"})
    assert b"approved" in client.get("/claims/1").data


def test_lockout(client):
    for _ in range(5):
        client.post("/login", data={"email": "z@x.com", "password": "bad"})
    assert client.post("/login", data={"email": "z@x.com", "password": "bad"}).status_code == 429
