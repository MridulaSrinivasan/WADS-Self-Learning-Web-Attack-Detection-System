"""Tests for the local demo-shop upstream app."""

from fastapi.testclient import TestClient

from app import app


client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["service"] == "demo-shop"


def test_product_search_handles_suspicious_text_safely() -> None:
    response = client.get("/api/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert response.status_code == 200
    body = response.json()
    assert body["query"] == "<script>alert(1)</script>"
    assert "never executed" in body["message"]


def test_login_success_and_failure() -> None:
    failed = client.post(
        "/api/login",
        json={"email": "alex@example.test", "password": "wrong-password"},
    )
    assert failed.status_code == 401

    success = client.post(
        "/api/login",
        json={"email": "alex@example.test", "password": "demo-password"},
    )
    assert success.status_code == 200
    assert success.json()["token"].startswith("demo-")
    assert "password" not in success.json()["user"]


def test_cart_and_orders() -> None:
    token = client.post(
        "/api/login",
        json={"email": "alex@example.test", "password": "demo-password"},
    ).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    cart = client.post(
        "/api/cart",
        json={"product_id": "kindle-slate", "quantity": 2},
        headers=headers,
    )
    assert cart.status_code == 200
    assert cart.json()["items"][0]["quantity"] >= 2

    checkout = client.post(
        "/api/checkout",
        json={"card_last4": "4242", "address": "123 Demo Street"},
        headers=headers,
    )
    assert checkout.status_code == 200
    assert checkout.json()["order"]["payment"]["last4"] == "4242"

    orders = client.get("/api/orders", headers=headers)
    assert orders.status_code == 200
    assert orders.json()["items"]


def test_spa_fallback_for_proxy_browser_routes() -> None:
    response = client.get("/admin")
    assert response.status_code == 200
    assert "demo-shop" in response.text
