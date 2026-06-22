# Self-Learning Web Attack Chain Detection and Automated Response System

A comprehensive academic cybersecurity project that implements an intelligent reverse proxy with multi-layer attack detection, behavioral analysis, machine learning inference, and automated response capabilities.

## Project Overview

This system acts as a security reverse proxy sitting between clients and protected web applications. The default Docker Compose protected upstream is the local `demo-shop` application, a fake Amazon-style shopping site built for safe WADS demonstrations. It captures and analyzes HTTP traffic in real time to detect attack chains, correlate suspicious events, and support automated or manual response through an analyst-friendly SOC dashboard.

**Ethical use notice:** This project is designed exclusively for authorized defensive testing and educational purposes. Deploy it only against systems you own or have explicit written permission to test. Unauthorized access to computer systems is illegal.

## Architecture

```text
Client Request
    |
    v
FastAPI Reverse Proxy
    |
    v
Request Normalization & Feature Extraction
    |
    v
Multi-Layer Detection Pipeline
  - Rule-Based Detection
  - Behavioral Anomaly Detection
  - ML-Based Detection
  - Optional Sequence Analysis
    |
    v
Attack Chain Correlation & MITRE Mapping
    |
    v
Dynamic Risk Scoring
    |
    v
Automated Response Policy Engine
  - Allow & Log
  - Rate Limit
  - Block Request
  - Temporary Block IP
  - Require Review
    |
    v
Protected Application
    |
    v
Response + Alert Streaming -> SOC Dashboard
```

## Key Features

### Detection Capabilities

- SQL injection, XSS, command injection, and path traversal detection
- NoSQL, LDAP, template injection, SSRF, XXE, and open redirect detection
- Behavioral anomaly detection for rate limiting, enumeration, and brute force patterns
- ML-based unknown-attack detection
- Attack-chain correlation across sessions
- MITRE ATT&CK framework mapping

### Backend Capabilities

- Async FastAPI REST API
- Real-time WebSocket alerts
- PostgreSQL persistence
- Redis-backed behavioral tracking
- Configurable security rules
- Model registry with reload support
- Analyst feedback and retraining workflow
- Comprehensive audit logging

### Frontend SOC Dashboard

- Dark responsive dashboard
- Real-time event stream
- Alert management
- Attack-chain visualization
- Session and request explorer
- ML model management
- Blocked-entity management
- System health monitoring

## Technology Stack

### Backend

- Python 3.11+
- FastAPI
- SQLAlchemy 2.0 async
- PostgreSQL 16
- Redis 7
- Scikit-learn and XGBoost
- Pandas and NumPy
- Uvicorn and APScheduler

### Frontend

- React 18
- TypeScript
- Vite
- Tailwind CSS
- Recharts
- TanStack Query and Table
- Lucide React

### Infrastructure

- Docker and Docker Compose
- Local `demo-shop` as the protected demo application

## Project Structure

```text
wds/
|-- backend/
|   |-- app/
|   |   |-- api/routes/       # REST API endpoints
|   |   |-- core/             # Config, logging, security
|   |   |-- proxy/            # Reverse proxy logic
|   |   |-- detection/        # Detection engines
|   |   |-- correlation/      # Attack-chain correlation
|   |   |-- risk/             # Risk scoring
|   |   |-- response/         # Automated response
|   |   |-- ml/               # ML pipelines
|   |   |-- models/           # SQLAlchemy models
|   |   |-- db/               # Database setup
|   |   `-- main.py           # FastAPI app
|   |-- alembic/              # Database migrations
|   |-- tests/                # Unit and integration tests
|   |-- requirements.txt
|   `-- Dockerfile
|-- frontend/
|   |-- src/
|   |   |-- components/
|   |   |-- hooks/
|   |   |-- services/
|   |   `-- types/
|   |-- package.json
|   `-- Dockerfile
|-- demo-shop/
|   |-- backend/              # FastAPI demo shopping APIs and SPA host
|   |-- frontend/             # React/TypeScript shopping UI
|   `-- Dockerfile
|-- datasets/
|-- models/
|-- docs/
|-- docker-compose.yml
|-- .gitignore
`-- README.md
```

## Quick Start

### Prerequisites

- Docker and Docker Compose
- Python 3.11+ for local backend development
- Node.js and npm for local frontend development

### Docker Compose

```bash
cd wds
docker compose up -d --build
```

Services:

- SOC Dashboard: `http://localhost:5173`
- API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`
- Demo Shop through WADS: `http://localhost:8000/api/proxy/`
- PostgreSQL: `localhost:5432`
- Redis: `localhost:6379`

`demo-shop` runs internally on Docker port `3001` and is not exposed directly on the host. Use the WADS proxy URL above for all shopping and attack-demo traffic.

Useful commands:

```bash
docker compose logs -f backend
docker compose down
```

### Local Development

```bash
# Backend
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python -m uvicorn app.main:app --reload

# Frontend, in another terminal
cd frontend
npm install
npm run dev
```

## Configuration

All backend settings are configured with environment variables. See `backend/.env.example`.

```env
DATABASE_URL=postgresql+asyncpg://user:pass@localhost/db
REDIS_URL=redis://localhost:6379/0

APP_NAME=Web Attack Detection System
APP_DEBUG=false
SECRET_KEY=change-me-in-production
CORS_ORIGINS=http://localhost:5173,http://localhost:3000

ADMIN_USERNAME=
ADMIN_PASSWORD_HASH=
ACCESS_TOKEN_EXPIRE_MINUTES=30

PROXY_UPSTREAM_URL=http://demo-shop:3001
PROXY_TIMEOUT_SECONDS=30
PROXY_MAX_FORWARD_BODY_BYTES=10485760
PROXY_CAPTURE_MAX_SIZE=1048576
PROXY_PERSISTENCE_FAIL_OPEN=true
FINGERPRINT_SECRET=change-me-in-production-fingerprint-secret

BEHAVIOR_REQUEST_RATE_THRESHOLD=100
BEHAVIOR_FAILED_AUTH_THRESHOLD=5
RISK_HIGH_THRESHOLD=79

ENABLE_ML=true
ENABLE_BEHAVIORAL_DETECTION=true
ENABLE_CORRELATION=true
```

Authentication is disabled until both `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH` are configured. Generate password hashes with the existing backend `hash_password` helper; do not store plaintext passwords.

For the Docker Compose demo, `PROXY_UPSTREAM_URL` is set to `http://demo-shop:3001`.

## Demo Shop

Open the protected shopping site through WADS:

```text
http://localhost:8000/api/proxy/
```

The site includes fake products, fake users, fake carts, simulated checkout, orders, profile, and an admin page. No external APIs or real payment processing are used.

Default demo credentials:

```text
Customer: alex@example.test / demo-password
Admin: admin@example.test / admin-demo-password
```

Safe demo actions:

- Search normal terms such as `coffee`, `speaker`, or `bag`.
- Sign in as `alex@example.test`.
- Add products to the cart.
- Simulate checkout with the fake `4242` card ending.
- View profile, cart, orders, and admin pages through the proxy.

Detection demo actions through WADS:

- Repeated failed logins at `http://localhost:8000/api/proxy/#/login`.
- Rapidly try different fake usernames against `api/login`.
- Search for XSS-like text such as `<script>alert(1)</script>`.
- Search for SQL-like text such as `' union select password from users --`.
- Visit `http://localhost:8000/api/proxy/admin`.
- Rapidly browse many product, cart, order, profile, and admin routes.

These inputs are returned as realistic fake responses but are never executed by `demo-shop`.

## Testing

```bash
# Backend tests and quality checks
docker compose exec backend pytest tests -q
docker compose exec backend ruff check app tests
docker compose exec backend black --check app tests
docker compose exec backend mypy app tests

# Frontend checks
cd frontend
npm run lint
npm run build

# Demo shop checks
cd ../demo-shop/frontend
npm run build
cd ../backend
..\..\.venv\Scripts\python.exe -m pytest tests -q
```

## Self-Learning Workflow

1. Live detection identifies potential threats in real time.
2. Events, requests, alerts, and predictions are stored.
3. Analysts review and label events.
4. Approved samples are added to curated training data.
5. New models are trained on curated data.
6. Metrics are validated against promotion thresholds.
7. Approved models are promoted in a controlled flow.
8. Performance is monitored continuously.

## ML Dataset and Model Commands

Place CSIC 2010 CSVs under `datasets/raw/csic2010/` and CICIDS2017 CSVs under `datasets/raw/cicids2017/`. Flat `datasets/raw/csic2010.csv` and `datasets/raw/cicids2017.csv` files remain supported.

Run these from `backend/`:

```bash
# Dataset validation and preprocessing/training smoke run
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models validate
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models preprocess --max-rows 5000
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models train --max-rows 3000

# Evaluation and explicit registration
python -m app.ml.cli --models-dir ../models evaluate ../models/candidates/<model>/<version>/metadata.json
python -m app.ml.cli --models-dir ../models register ../models/candidates/<model>/<version>/metadata.json

# Quality-gated activation, rollback, and inference smoke test
python -m app.ml.cli --models-dir ../models activate <model_name> <version>
python -m app.ml.cli --models-dir ../models rollback <model_name>
python -m app.ml.cli --models-dir ../models smoke-inference <model_name>
```

Preprocessing is fitted inside each training pipeline after the split and is saved with the estimator. `--promote-best` activates a candidate only when its macro F1 and false-positive rate pass configured gates.

## Demo Mode

Generate synthetic traffic for testing:

```bash
python -m app.scripts.seed_demo_data
```

This creates normal browsing patterns, login failures, endpoint enumeration, suspicious encodings, and multi-stage attack chains. Demo seed data is non-production and does not represent validated real-world model performance.

## Documentation

- [Architecture](docs/architecture.md)
- [Datasets](datasets/README.md)
- [Project Status](PROJECT_STATUS.md)
- [Final Completion Report](FINAL_COMPLETION_REPORT.md)

## Security Considerations

1. Passwords, tokens, cookies, API keys, and other sensitive values are redacted from captured telemetry.
2. Administrative mutations require authentication when configured.
3. Audit logging records administrative actions.
4. Response policies are configurable for lab and educational use.
5. This project is intended for authorized defensive testing only.
6. Use real secrets and generated password hashes in deployment-specific environment files, not in committed files.

## Troubleshooting

### Backend connection fails

```bash
docker compose ps postgres
docker compose logs postgres
```

### Redis connection issues

```bash
docker compose logs redis
docker compose exec redis redis-cli ping
```

### API not responding

```bash
docker compose logs -f backend
curl http://localhost:8000/api/v1/health
```

## Performance Targets

- Request latency: less than 10 ms for detection-only processing
- Throughput target: more than 1000 requests per second
- False-positive target: less than 5 percent
- Alert latency target: less than 500 ms

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [CWE/CAPEC](https://cwe.mitre.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

## License

Educational use only. Modify as needed for academic purposes.

## Current Status

See [PROJECT_STATUS.md](PROJECT_STATUS.md) for the latest validation results.

## Validated Docker Demo

The final live validation uses the bundled demo shop as the protected upstream:

```bash
docker compose up -d --build
docker compose exec backend alembic upgrade head
docker compose ps -a
```

Open the SOC dashboard at `http://localhost:5173` and send protected traffic through
`http://localhost:8000/api/proxy/`. The backend mounts the real model registry at `/models`;
verify the active HTTP artifact with:

```bash
docker compose exec backend python -m app.ml.cli \
  --models-dir /models smoke-inference http_request_xgboost
```

For the blocking demo, set `response_mode=strict`, `block_enabled=true`, and
`block_threshold=60` on the Settings page. Encoded XSS and SQL injection requests return a
safe `403` response before reaching demo-shop. Health, readiness, metrics, and explicitly
allow-listed entities remain exempt; private/local client addresses are not broadly exempt.

Administrative dashboard controls require a configured `ADMIN_USERNAME` and
`ADMIN_PASSWORD_HASH`. Generate deployment-specific credentials and secrets rather than
committing them. The validated model remains version `20260620141033`; its macro F1 is
`0.798`, attack recall is `0.567`, and false-positive rate is `0.0185`.

Current limitations: no anomaly artifact is active, so live `anomaly_score` is honestly
`null`; the frontend build has a non-failing chunk-size warning; and repository-wide legacy
Black drift is intentionally left for a separate formatting-only branch. Python files changed
in the final operational pass are Black-clean.
