"""Local demo shopping site used as the WADS protected upstream."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
if not STATIC_DIR.exists():
    STATIC_DIR = APP_DIR.parent / "static"
INDEX_FILE = STATIC_DIR / "index.html"

app = FastAPI(title="demo-shop", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


PRODUCTS: list[dict[str, Any]] = [
    {
        "id": "kindle-slate",
        "title": "Kindle Slate Reader",
        "brand": "DemoBasics",
        "category": "Electronics",
        "price": 119.99,
        "rating": 4.6,
        "image": "assets/product-reader.svg",
        "description": "A crisp, lightweight e-reader with weeks of simulated battery life.",
    },
    {
        "id": "echo-mini",
        "title": "Echo Mini Speaker",
        "brand": "Aster",
        "category": "Smart Home",
        "price": 39.99,
        "rating": 4.4,
        "image": "assets/product-speaker.svg",
        "description": "Compact room-filling audio for a fully fictional smart home.",
    },
    {
        "id": "trail-pack",
        "title": "TrailPack Commuter Bag",
        "brand": "Northline",
        "category": "Outdoors",
        "price": 74.5,
        "rating": 4.7,
        "image": "assets/product-bag.svg",
        "description": "A durable everyday backpack with padded laptop storage.",
    },
    {
        "id": "coffee-lab",
        "title": "Coffee Lab Starter Set",
        "brand": "BeanForge",
        "category": "Kitchen",
        "price": 58.0,
        "rating": 4.5,
        "image": "assets/product-coffee.svg",
        "description": "Pour-over tools for fake checkout flows and real-looking demos.",
    },
]

USERS: dict[str, dict[str, Any]] = {
    "alex@example.test": {
        "id": "user-alex",
        "name": "Alex Demo",
        "email": "alex@example.test",
        "password": "demo-password",
        "role": "customer",
    },
    "admin@example.test": {
        "id": "user-admin",
        "name": "Admin Demo",
        "email": "admin@example.test",
        "password": "admin-demo-password",
        "role": "admin",
    },
}
CARTS: dict[str, list[dict[str, Any]]] = {}
ORDERS: dict[str, list[dict[str, Any]]] = {}
TOKENS: dict[str, str] = {}


class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2)
    email: str
    password: str = Field(min_length=8)


class CartItemRequest(BaseModel):
    product_id: str
    quantity: int = Field(default=1, ge=1, le=10)


class CheckoutRequest(BaseModel):
    card_last4: str = Field(default="4242", min_length=4, max_length=4)
    address: str = Field(default="123 Demo Street")


def _public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in user.items() if key != "password"}


def _token_for(email: str) -> str:
    token = f"demo-{uuid4()}"
    TOKENS[token] = email
    return token


def _current_user(request: Request) -> dict[str, Any]:
    auth = request.headers.get("authorization", "")
    token = auth.removeprefix("Bearer ").strip()
    email = TOKENS.get(token)
    if not email or email not in USERS:
        raise HTTPException(status_code=401, detail={"error": "authentication_required"})
    return USERS[email]


def _product(product_id: str) -> dict[str, Any]:
    product = next((item for item in PRODUCTS if item["id"] == product_id), None)
    if product is None:
        raise HTTPException(status_code=404, detail={"error": "product_not_found"})
    return product


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "demo-shop"}


@app.get("/api/products")
async def list_products() -> dict[str, Any]:
    return {"items": PRODUCTS, "total": len(PRODUCTS)}


@app.get("/api/products/search")
async def search_products(q: str = "", category: str | None = None) -> dict[str, Any]:
    normalized = q.lower()
    items = [
        product
        for product in PRODUCTS
        if (
            not normalized
            or normalized in product["title"].lower()
            or normalized in product["brand"].lower()
            or normalized in product["category"].lower()
        )
        and (not category or product["category"].lower() == category.lower())
    ]
    return {
        "query": q,
        "items": items,
        "total": len(items),
        "message": "Search completed safely. Demo inputs are never executed.",
    }


@app.get("/api/products/{product_id}")
async def product_detail(product_id: str) -> dict[str, Any]:
    return _product(product_id)


@app.post("/api/login")
async def login(payload: LoginRequest) -> dict[str, Any]:
    user = USERS.get(payload.email.lower())
    if not user or user["password"] != payload.password:
        raise HTTPException(status_code=401, detail={"error": "invalid_credentials"})
    return {"token": _token_for(user["email"]), "user": _public_user(user)}


@app.post("/api/register")
async def register(payload: RegisterRequest) -> dict[str, Any]:
    email = payload.email.lower()
    if email in USERS:
        raise HTTPException(status_code=409, detail={"error": "user_exists"})
    USERS[email] = {
        "id": f"user-{uuid4()}",
        "name": payload.name,
        "email": email,
        "password": payload.password,
        "role": "customer",
    }
    return {"token": _token_for(email), "user": _public_user(USERS[email])}


@app.get("/api/profile")
async def profile(request: Request) -> dict[str, Any]:
    return {"user": _public_user(_current_user(request))}


@app.get("/api/cart")
async def get_cart(request: Request) -> dict[str, Any]:
    user = _current_user(request)
    items = CARTS.setdefault(user["email"], [])
    return {"items": items, "total": sum(item["price"] * item["quantity"] for item in items)}


@app.post("/api/cart")
async def add_to_cart(payload: CartItemRequest, request: Request) -> dict[str, Any]:
    user = _current_user(request)
    product = _product(payload.product_id)
    cart = CARTS.setdefault(user["email"], [])
    existing = next((item for item in cart if item["product_id"] == payload.product_id), None)
    if existing:
        existing["quantity"] += payload.quantity
    else:
        cart.append(
            {
                "product_id": product["id"],
                "title": product["title"],
                "price": product["price"],
                "quantity": payload.quantity,
            }
        )
    return {"items": cart}


@app.post("/api/checkout")
async def checkout(payload: CheckoutRequest, request: Request) -> dict[str, Any]:
    user = _current_user(request)
    cart = CARTS.setdefault(user["email"], [])
    if not cart:
        raise HTTPException(status_code=400, detail={"error": "cart_empty"})
    order = {
        "id": f"order-{uuid4()}",
        "created_at": datetime.utcnow().isoformat() + "Z",
        "items": list(cart),
        "total": round(sum(item["price"] * item["quantity"] for item in cart), 2),
        "payment": {"brand": "DemoCard", "last4": payload.card_last4},
        "address": payload.address,
        "status": "simulated",
    }
    ORDERS.setdefault(user["email"], []).append(order)
    CARTS[user["email"]] = []
    return {"order": order}


@app.get("/api/orders")
async def orders(request: Request) -> dict[str, Any]:
    user = _current_user(request)
    return {"items": ORDERS.setdefault(user["email"], [])}


@app.get("/api/admin")
async def admin_api(request: Request) -> dict[str, Any]:
    user = _current_user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail={"error": "admin_required"})
    return {
        "users": [_public_user(user) for user in USERS.values()],
        "orders": [order for rows in ORDERS.values() for order in rows],
        "revenue": round(
            sum(order["total"] for rows in ORDERS.values() for order in rows),
            2,
        ),
    }


if STATIC_DIR.exists():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")


@app.get("/{path:path}")
async def spa_fallback(path: str) -> FileResponse:
    if path.startswith("api/"):
        raise HTTPException(status_code=404, detail={"error": "not_found"})
    return FileResponse(INDEX_FILE)
