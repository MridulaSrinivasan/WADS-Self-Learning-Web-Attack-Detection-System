# Self-Learning Web Attack Chain Detection and Automated Response System

A comprehensive academic cybersecurity project that implements an intelligent reverse proxy with multi-layer attack detection, behavioral analysis, machine learning inference, and automated response capabilities.

## Project Overview

This system acts as a security reverse proxy sitting between clients and protected web applications, such as OWASP Juice Shop. It captures and analyzes HTTP traffic in real time to detect attack chains, correlate suspicious events, and support automated or manual response through an analyst-friendly SOC dashboard.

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
- OWASP Juice Shop as the protected demo application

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
- Juice Shop: `http://localhost:3000`
- PostgreSQL: `localhost:5432`
- Redis: `localhost:6379`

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

PROXY_UPSTREAM_URL=http://juice-shop:3000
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
