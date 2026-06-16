.PHONY: help setup dev up down logs migrate seed test lint clean train

help:
	@echo "Web Attack Detection System - Commands"
	@echo ""
	@echo "Setup & Installation:"
	@echo "  make setup              - Install backend dependencies"
	@echo ""
	@echo "Development:"
	@echo "  make dev                - Run backend in development mode"
	@echo "  make dev-frontend       - Run frontend in development mode"
	@echo ""
	@echo "Docker:"
	@echo "  make up                 - Start all services with Docker Compose"
	@echo "  make down               - Stop all services"
	@echo "  make logs               - View logs from all services"
	@echo "  make logs-backend       - View backend logs only"
	@echo "  make logs-frontend      - View frontend logs only"
	@echo ""
	@echo "Database:"
	@echo "  make migrate            - Run database migrations"
	@echo "  make migrate-create     - Create new migration"
	@echo "  make seed               - Seed demo data"
	@echo ""
	@echo "Testing & Quality:"
	@echo "  make test               - Run all tests"
	@echo "  make test-unit          - Run unit tests only"
	@echo "  make test-cov           - Run tests with coverage"
	@echo "  make lint               - Run linting (ruff, black, mypy)"
	@echo "  make format             - Format code with black"
	@echo ""
	@echo "Utilities:"
	@echo "  make clean              - Clean build artifacts"
	@echo "  make train              - Train ML models"
	@echo "  make shell              - Open database shell"

setup:
	@echo "📦 Installing backend dependencies..."
	cd backend && python -m pip install -r requirements.txt
	@echo "✅ Setup complete"

setup-frontend:
	@echo "📦 Installing frontend dependencies..."
	cd frontend && npm install
	@echo "✅ Frontend setup complete"

dev:
	@echo "🚀 Starting backend in development mode..."
	cd backend && python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

dev-frontend:
	@echo "🚀 Starting frontend in development mode..."
	cd frontend && npm run dev

up:
	@echo "🐳 Starting Docker services..."
	docker-compose up -d
	@echo "✅ Services started"
	@echo ""
	@echo "Available URLs:"
	@echo "  Dashboard:    http://localhost:5173"
	@echo "  API:          http://localhost:8000"
	@echo "  API Docs:     http://localhost:8000/docs"
	@echo "  Juice Shop:   http://localhost:3000"

down:
	@echo "🛑 Stopping Docker services..."
	docker-compose down
	@echo "✅ Services stopped"

logs:
	docker-compose logs -f

logs-backend:
	docker-compose logs -f backend

logs-frontend:
	docker-compose logs -f frontend

migrate:
	@echo "📊 Running database migrations..."
	cd backend && alembic upgrade head
	@echo "✅ Migrations complete"

migrate-create:
	@echo "📝 Creating new migration..."
	@read -p "Enter migration name: " name; \
	cd backend && alembic revision --autogenerate -m "$$name"

seed:
	@echo "🌱 Seeding demo data..."
	cd backend && python -m app.scripts.seed_demo_data
	@echo "✅ Demo data seeded"

test:
	@echo "🧪 Running all tests..."
	cd backend && python -m pytest -v

test-unit:
	@echo "🧪 Running unit tests..."
	cd backend && python -m pytest tests/ -v -m "not integration"

test-cov:
	@echo "🧪 Running tests with coverage..."
	cd backend && python -m pytest --cov=app --cov-report=html tests/
	@echo "✅ Coverage report: htmlcov/index.html"

lint:
	@echo "🔍 Running linter..."
	cd backend && ruff check app/
	@echo "🔍 Checking formatting..."
	cd backend && black --check app/
	@echo "🔍 Type checking..."
	cd backend && mypy app/
	@echo "✅ All checks passed"

format:
	@echo "🎨 Formatting code..."
	cd backend && black app/
	cd backend && ruff check --fix app/
	@echo "✅ Formatting complete"

clean:
	@echo "🧹 Cleaning up..."
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".ruff_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".mypy_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "htmlcov" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.log" -delete
	find . -type d -name "dist" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "build" -exec rm -rf {} + 2>/dev/null || true
	@echo "✅ Cleanup complete"

train:
	@echo "🤖 Training ML models..."
	cd backend && python -m app.ml.training.train
	@echo "✅ Training complete"

shell:
	@echo "🐘 Opening PostgreSQL shell..."
	psql -h localhost -U wads_user -d wads_db

.DEFAULT_GOAL := help
