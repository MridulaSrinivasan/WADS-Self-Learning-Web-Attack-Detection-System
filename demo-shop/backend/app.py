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


def _catalog_product(
    product_id: str,
    name: str,
    category: str,
    price: float,
    old_price: float,
    rating: float,
    stock_status: str,
    description: str,
    image: str,
    tags: list[str],
    *,
    featured: bool = False,
) -> dict[str, Any]:
    """Build a consistent, serializable product record for the demo catalog."""
    return {
        "id": product_id,
        "name": name,
        "title": name,  # Backward compatibility with the original demo-shop UI/API.
        "brand": "Northstar Demo",
        "category": category,
        "price": price,
        "old_price": old_price,
        "discount": round((1 - price / old_price) * 100),
        "rating": rating,
        "stock_status": stock_status,
        "description": description,
        "short_description": description,
        "image": image,
        "image_url": image,
        "tags": tags,
        "featured": featured,
    }


PRODUCTS: list[dict[str, Any]] = [
    _catalog_product(
        "kindle-slate",
        "Slate E-Reader",
        "Electronics",
        119.99,
        149.99,
        4.6,
        "In stock",
        "A crisp, glare-free reader with weeks of simulated battery life.",
        "assets/category-electronics.svg",
        ["reader", "portable", "display"],
        featured=True,
    ),
    _catalog_product(
        "orbit-headphones",
        "Orbit Wireless Headphones",
        "Electronics",
        79.99,
        109.99,
        4.7,
        "In stock",
        "Comfortable over-ear audio with active noise control for focused work.",
        "assets/category-electronics.svg",
        ["audio", "wireless", "travel"],
        featured=True,
    ),
    _catalog_product(
        "nova-keyboard",
        "Nova Mechanical Keyboard",
        "Electronics",
        68.50,
        89.00,
        4.5,
        "Only 7 left",
        "A compact tactile keyboard with a calm white backlight.",
        "assets/category-electronics.svg",
        ["keyboard", "desk", "developer"],
    ),
    _catalog_product(
        "beam-desk-lamp",
        "Beam Smart Desk Lamp",
        "Electronics",
        42.00,
        55.00,
        4.3,
        "In stock",
        "Adjustable task lighting with touch controls and a charging pad.",
        "assets/category-electronics.svg",
        ["lighting", "smart", "office"],
    ),
    _catalog_product(
        "metro-jacket",
        "Metro Everyday Jacket",
        "Fashion",
        64.99,
        89.99,
        4.6,
        "In stock",
        "A lightweight water-resistant layer with clean commuter styling.",
        "assets/category-fashion.svg",
        ["jacket", "commute", "unisex"],
        featured=True,
    ),
    _catalog_product(
        "cloud-knit",
        "Cloud Knit Sneakers",
        "Fashion",
        58.00,
        75.00,
        4.4,
        "Only 5 left",
        "Breathable all-day sneakers made for comfortable city walks.",
        "assets/category-fashion.svg",
        ["shoes", "comfort", "casual"],
    ),
    _catalog_product(
        "studio-hoodie",
        "Studio Zip Hoodie",
        "Fashion",
        44.50,
        59.00,
        4.8,
        "In stock",
        "Soft midweight fleece with secure pockets and minimal detailing.",
        "assets/category-fashion.svg",
        ["hoodie", "fleece", "casual"],
    ),
    _catalog_product(
        "canvas-overshirt",
        "Canvas Utility Overshirt",
        "Fashion",
        49.00,
        65.00,
        4.2,
        "In stock",
        "A structured overshirt with four useful pockets for daily carry.",
        "assets/category-fashion.svg",
        ["shirt", "utility", "layer"],
    ),
    _catalog_product(
        "threat-modeling",
        "Practical Threat Modeling",
        "Books",
        31.99,
        39.99,
        4.9,
        "In stock",
        "A friendly field guide to identifying risk before software ships.",
        "assets/category-books.svg",
        ["security", "engineering", "reference"],
        featured=True,
    ),
    _catalog_product(
        "web-defense",
        "Modern Web Defense Handbook",
        "Books",
        28.50,
        36.00,
        4.7,
        "In stock",
        "Hands-on patterns for safer APIs, sessions, browsers, and services.",
        "assets/category-books.svg",
        ["web", "api", "security"],
    ),
    _catalog_product(
        "python-patterns",
        "Clear Python Patterns",
        "Books",
        24.00,
        30.00,
        4.5,
        "Only 9 left",
        "Readable techniques for building maintainable Python applications.",
        "assets/category-books.svg",
        ["python", "coding", "software"],
    ),
    _catalog_product(
        "incident-notes",
        "Incident Response Notebook",
        "Books",
        16.99,
        21.99,
        4.4,
        "In stock",
        "A structured workbook for timelines, evidence, and lessons learned.",
        "assets/category-books.svg",
        ["incident", "notebook", "soc"],
    ),
    _catalog_product(
        "coffee-lab",
        "Pour-Over Coffee Set",
        "Home",
        58.00,
        72.00,
        4.5,
        "In stock",
        "A complete brewing set for fake checkout flows and real coffee breaks.",
        "assets/category-home.svg",
        ["coffee", "kitchen", "gift"],
        featured=True,
    ),
    _catalog_product(
        "haven-throw",
        "Haven Woven Throw",
        "Home",
        36.00,
        48.00,
        4.6,
        "In stock",
        "A soft geometric throw that warms up a workspace or living room.",
        "assets/category-home.svg",
        ["blanket", "decor", "cozy"],
    ),
    _catalog_product(
        "arc-planter",
        "Arc Ceramic Planter",
        "Home",
        22.50,
        29.00,
        4.3,
        "Only 6 left",
        "A matte ceramic planter with a simple drainage tray.",
        "assets/category-home.svg",
        ["plant", "decor", "ceramic"],
    ),
    _catalog_product(
        "tidy-desk-set",
        "Tidy Desk Organizer Set",
        "Home",
        27.99,
        34.99,
        4.7,
        "In stock",
        "Modular trays that keep cables, notes, and small tools in order.",
        "assets/category-home.svg",
        ["desk", "organizer", "office"],
    ),
    _catalog_product(
        "key-shield",
        "KeyShield Hardware Key",
        "Security Gadgets",
        39.99,
        49.99,
        4.8,
        "In stock",
        "A fictional two-factor security key for realistic account demos.",
        "assets/category-security.svg",
        ["2fa", "authentication", "usb"],
        featured=True,
    ),
    _catalog_product(
        "privacy-cam-cover",
        "Privacy Camera Cover Kit",
        "Security Gadgets",
        8.99,
        12.99,
        4.5,
        "In stock",
        "Low-profile sliding camera covers for laptops and tablets.",
        "assets/category-security.svg",
        ["privacy", "camera", "laptop"],
    ),
    _catalog_product(
        "signal-pouch",
        "Signal-Blocking Travel Pouch",
        "Security Gadgets",
        19.50,
        27.00,
        4.4,
        "In stock",
        "A demonstration pouch for discussing wireless privacy concepts.",
        "assets/category-security.svg",
        ["rfid", "travel", "privacy"],
    ),
    _catalog_product(
        "sensor-mini",
        "Door Sensor Mini",
        "Security Gadgets",
        26.00,
        33.00,
        4.3,
        "Only 8 left",
        "A compact fictional entry sensor for smart-home security demos.",
        "assets/category-security.svg",
        ["sensor", "home", "alert"],
    ),
    _catalog_product(
        "trail-pack",
        "TrailPack Commuter Bag",
        "Accessories",
        74.50,
        94.00,
        4.7,
        "In stock",
        "A durable everyday backpack with padded laptop storage.",
        "assets/category-accessories.svg",
        ["bag", "laptop", "commute"],
        featured=True,
    ),
    _catalog_product(
        "cable-vault",
        "Cable Vault Travel Case",
        "Accessories",
        21.99,
        29.99,
        4.6,
        "In stock",
        "A structured case for chargers, adapters, drives, and small gear.",
        "assets/category-accessories.svg",
        ["cable", "travel", "organizer"],
    ),
    _catalog_product(
        "orbit-bottle",
        "Orbit Insulated Bottle",
        "Accessories",
        25.00,
        32.00,
        4.8,
        "In stock",
        "A leak-resistant insulated bottle sized for backpacks and desks.",
        "assets/category-accessories.svg",
        ["bottle", "travel", "steel"],
    ),
    _catalog_product(
        "focus-stand",
        "Focus Aluminum Laptop Stand",
        "Accessories",
        34.99,
        44.99,
        4.5,
        "Only 4 left",
        "A ventilated folding stand that raises screens to a comfortable height.",
        "assets/category-accessories.svg",
        ["laptop", "stand", "ergonomic"],
    ),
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


class CartQuantityRequest(BaseModel):
    quantity: int = Field(ge=1, le=10)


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
        raise HTTPException(
            status_code=401, detail={"error": "authentication_required"}
        )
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
    normalized = q.casefold()
    items = [
        product
        for product in PRODUCTS
        if (
            not normalized
            or normalized in product["name"].casefold()
            or normalized in product["brand"].casefold()
            or normalized in product["category"].casefold()
            or normalized in product["description"].casefold()
            or any(normalized in tag.casefold() for tag in product["tags"])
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
    return {
        "items": items,
        "total": sum(item["price"] * item["quantity"] for item in items),
    }


@app.post("/api/cart")
async def add_to_cart(payload: CartItemRequest, request: Request) -> dict[str, Any]:
    user = _current_user(request)
    product = _product(payload.product_id)
    cart = CARTS.setdefault(user["email"], [])
    existing = next(
        (item for item in cart if item["product_id"] == payload.product_id), None
    )
    if existing:
        existing["quantity"] = min(10, existing["quantity"] + payload.quantity)
    else:
        cart.append(
            {
                "product_id": product["id"],
                "title": product["title"],
                "image": product["image"],
                "price": product["price"],
                "quantity": payload.quantity,
            }
        )
    return {"items": cart}


@app.put("/api/cart/{product_id}")
async def update_cart_item(
    product_id: str, payload: CartQuantityRequest, request: Request
) -> dict[str, Any]:
    user = _current_user(request)
    cart = CARTS.setdefault(user["email"], [])
    item = next((row for row in cart if row["product_id"] == product_id), None)
    if item is None:
        raise HTTPException(status_code=404, detail={"error": "cart_item_not_found"})
    item["quantity"] = payload.quantity
    return {"items": cart}


@app.delete("/api/cart/{product_id}")
async def remove_cart_item(product_id: str, request: Request) -> dict[str, Any]:
    user = _current_user(request)
    cart = CARTS.setdefault(user["email"], [])
    if not any(row["product_id"] == product_id for row in cart):
        raise HTTPException(status_code=404, detail={"error": "cart_item_not_found"})
    CARTS[user["email"]] = [row for row in cart if row["product_id"] != product_id]
    return {"items": CARTS[user["email"]]}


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
