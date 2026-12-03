import os
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from database import Base, get_db
from main import app
from models import User, Workspace
from auth import hash_password

TEST_DB_PATH = "./test_netguard.db"
TEST_DATABASE_URL = f"sqlite:///{TEST_DB_PATH}"

engine = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="module", autouse=True)
def setup_test_database():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()

    admin = User(
        full_name="Test Admin",
        email="admin@test.io",
        password_hash=hash_password("Admin@123"),
        role="super_admin",
    )
    analyst = User(
        full_name="Test Analyst",
        email="analyst@test.io",
        password_hash=hash_password("Analyst@123"),
        role="analyst",
    )
    viewer = User(
        full_name="Test Viewer",
        email="user@test.io",
        password_hash=hash_password("User@123"),
        role="user",
    )
    db.add_all([admin, analyst, viewer])
    db.commit()
    db.refresh(admin)

    ws = Workspace(name="Test Workspace", owner_id=admin.id)
    db.add(ws)
    db.commit()
    db.close()

    yield

    engine.dispose()
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)


client = TestClient(app)


def get_token(email: str, password: str) -> str:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    return res.json()["access_token"]


# 1. Health Check
def test_01_health_check():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"


# 2. User Registration
def test_02_register_new_user():
    res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "New Student",
            "email": "student@test.io",
            "password": "Password123",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert "access_token" in data
    assert data["user"]["role"] == "user"


# 3. Duplicate Registration Prevention
def test_03_duplicate_email_rejected():
    res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Duplicate User",
            "email": "student@test.io",
            "password": "Password123",
        },
    )
    assert res.status_code == 400


# 4. Valid Login
def test_04_login_success():
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@test.io", "password": "Admin@123"},
    )
    assert res.status_code == 200
    assert res.json()["user"]["email"] == "admin@test.io"


# 5. Invalid Login
def test_05_login_wrong_password():
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@test.io", "password": "WrongPassword"},
    )
    assert res.status_code == 401


# 6. Authenticated Current User Profile
def test_06_get_current_user_profile():
    token = get_token("analyst@test.io", "Analyst@123")
    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["role"] == "analyst"


# 7. Unauthenticated Access Blocked
def test_07_unauthenticated_blocked():
    res = client.get("/api/v1/dashboard/stats")
    assert res.status_code in (401, 403)


# 8. RBAC: Standard User Cannot Access Admin Users List
def test_08_rbac_user_forbidden_from_admin_panel():
    token = get_token("user@test.io", "User@123")
    res = client.get("/api/v1/users", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 403


# 9. RBAC: Super Admin Can List All Users
def test_09_rbac_super_admin_list_users():
    token = get_token("admin@test.io", "Admin@123")
    res = client.get("/api/v1/users", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert len(res.json()) >= 4


# 10. RBAC: Super Admin Can Update User Role
def test_10_rbac_super_admin_update_role():
    token = get_token("admin@test.io", "Admin@123")
    users = client.get("/api/v1/users", headers={"Authorization": f"Bearer {token}"}).json()
    student = next(u for u in users if u["email"] == "student@test.io")

    res = client.patch(
        f"/api/v1/users/{student['id']}/role",
        json={"role": "analyst"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    assert res.json()["role"] == "analyst"


# 11. RBAC: Standard User Cannot Add Monitored Target
def test_11_rbac_user_cannot_create_target():
    token = get_token("user@test.io", "User@123")
    res = client.post(
        "/api/v1/targets",
        json={"domain_or_ip": "example.com", "is_monitored": True},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 403


# 12. RBAC: Analyst Can Add Monitored Target
def test_12_rbac_analyst_can_create_target():
    token = get_token("analyst@test.io", "Analyst@123")
    res = client.post(
        "/api/v1/targets",
        json={"domain_or_ip": "cloudflare.com", "is_monitored": True},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 201
    assert res.json()["domain_or_ip"] == "cloudflare.com"


# 13. RBAC: Analyst Cannot Delete Target (Super Admin Only)
def test_13_rbac_analyst_cannot_delete_target():
    analyst_token = get_token("analyst@test.io", "Analyst@123")
    targets = client.get(
        "/api/v1/targets", headers={"Authorization": f"Bearer {analyst_token}"}
    ).json()
    target_id = targets[0]["id"]

    res = client.delete(
        f"/api/v1/targets/{target_id}",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res.status_code == 403


# 14. Trigger Full Scan & Persist Results + Alerts
def test_14_trigger_scan_and_generate_report():
    token = get_token("analyst@test.io", "Analyst@123")
    mocked_result = {
        "target": "example.com",
        "ip": "93.184.216.34",
        "open_ports": [{"port": 443, "service": "HTTPS", "status": "Open"}],
        "http": {
            "status_code": "200",
            "server": "ECS",
            "headers": {
                "Strict-Transport-Security": "Missing",
                "Content-Security-Policy": "Missing",
                "X-Frame-Options": "SAMEORIGIN",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "Missing",
            },
        },
        "dns": {"A": ["93.184.216.34"], "MX": [], "NS": ["a.iana-servers.net."]},
        "security_score": 76.0,
        "alerts": [{"severity": "medium", "message": "Missing 3 HTTP security headers."}],
    }

    with patch("main.run_full_scan", return_value=mocked_result):
        res = client.post(
            "/api/v1/scans",
            json={"target": "example.com", "workspace_id": 1},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert res.status_code == 201
    scan_data = res.json()
    assert scan_data["security_score"] == 76.0

    # Verify Report Download Endpoint
    report_res = client.get(f"/api/v1/scans/{scan_data['id']}/report")
    assert report_res.status_code == 200
    assert "NETGUARD SECURITY" in report_res.text


# 15. Paginated & Filtered Scan History
def test_15_paginated_scan_history():
    token = get_token("user@test.io", "User@123")
    res = client.get(
        "/api/v1/scans?page=1&limit=5&search=example",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["total"] >= 1
    assert len(data["items"]) >= 1


# 16. Dashboard Aggregated Metrics & Alert Resolution
def test_16_dashboard_stats_and_resolve_alert():
    token = get_token("analyst@test.io", "Analyst@123")
    stats_res = client.get(
        "/api/v1/dashboard/stats", headers={"Authorization": f"Bearer {token}"}
    )
    assert stats_res.status_code == 200
    assert stats_res.json()["total_scans"] >= 1

    alerts = client.get(
        "/api/v1/alerts", headers={"Authorization": f"Bearer {token}"}
    ).json()
    assert len(alerts) >= 1

    resolve_res = client.patch(
        f"/api/v1/alerts/{alerts[0]['id']}/resolve",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resolve_res.status_code == 200
    assert resolve_res.json()["is_resolved"] is True