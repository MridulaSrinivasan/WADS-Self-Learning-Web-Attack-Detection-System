"""Tests for the local demo-shop upstream app."""

from fastapi.testclient import TestClient

from app import CARTS, app


client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["service"] == "demo-shop"


def test_product_catalog_has_rich_records_and_required_categories() -> None:
    response = client.get("/api/products")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] >= 24
    assert len(body["items"]) >= 24
    assert {product["category"] for product in body["items"]} == {
        "Electronics",
        "Fashion",
        "Books",
        "Home",
        "Security Gadgets",
        "Accessories",
    }
    required = {
        "id",
        "name",
        "category",
        "price",
        "old_price",
        "discount",
        "rating",
        "stock_status",
        "short_description",
        "image_url",
        "tags",
    }
    assert all(required <= product.keys() for product in body["items"])


def test_product_search_returns_matching_products() -> None:
    response = client.get("/api/products/search", params={"q": "security"})
    assert response.status_code == 200
    assert response.json()["items"]
    assert all(
        "security"
        in " ".join(
            [
                product["name"],
                product["category"],
                product["description"],
                *product["tags"],
            ]
        ).lower()
        for product in response.json()["items"]
    )


def test_unknown_product_search_returns_safe_empty_result() -> None:
    query = '<img src=x onerror="alert(1)">no-such-product'
    response = client.get("/api/products/search", params={"q": query})
    assert response.status_code == 200
    assert response.json()["query"] == query
    assert response.json()["items"] == []
    assert response.json()["total"] == 0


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
    CARTS.pop("alex@example.test", None)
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


def test_cart_add_update_and_remove() -> None:
    CARTS.pop("alex@example.test", None)
    token = client.post(
        "/api/login",
        json={"email": "alex@example.test", "password": "demo-password"},
    ).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    added = client.post(
        "/api/cart",
        json={"product_id": "orbit-headphones", "quantity": 1},
        headers=headers,
    )
    assert added.status_code == 200
    assert added.json()["items"][0]["quantity"] == 1

    updated = client.put(
        "/api/cart/orbit-headphones", json={"quantity": 3}, headers=headers
    )
    assert updated.status_code == 200
    assert updated.json()["items"][0]["quantity"] == 3

    removed = client.delete("/api/cart/orbit-headphones", headers=headers)
    assert removed.status_code == 200
    assert removed.json()["items"] == []


def test_spa_fallback_for_proxy_browser_routes() -> None:
    response = client.get("/admin")
    assert response.status_code == 200
    assert "demo-shop" in response.text
