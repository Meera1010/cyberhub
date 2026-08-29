import json

def test_user_registration(client):
    response = client.post("/api/auth/register", json={
        "username": "new_student",
        "email": "new_student@cyberhub.local",
        "password": "Password123!",
        "role": "Student"
    })
    assert response.status_code == 201
    data = response.get_json()
    assert data["status"] == "success"
    assert data["user"]["username"] == "new_student"

def test_user_login_success(client):
    response = client.post("/api/auth/login", json={
        "username": "admin",
        "password": "AdminPass2026!"
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert "access_token" in data

def test_user_login_failure(client):
    response = client.post("/api/auth/login", json={
        "username": "admin",
        "password": "WrongPassword!"
    })
    assert response.status_code == 401
    data = response.get_json()
    assert data["status"] == "error"
