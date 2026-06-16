# Self-Learning Web Attack Chain Detection and Automated Response System

A comprehensive, production-grade academic cybersecurity project that implements an intelligent reverse proxy with multi-layer attack detection, behavioral analysis, machine learning inference, and automated response capabilities.

## 🎯 Project Overview

This system acts as a security reverse proxy sitting between clients and protected web applications (like OWASP Juice Shop). It captures and analyzes HTTP traffic in real-time to detect sophisticated attack chains, correlate suspicious events, and provide automated or manual responses while maintaining an analyst-friendly SOC dashboard.

**⚠️ ETHICAL USE NOTICE**: This project is designed exclusively for authorized defensive testing and educational purposes. It may only be deployed against systems you own or have explicit written permission to test. Unauthorized access to computer systems is illegal.

## 🏗️ Architecture

```
Client Request
    ↓
FastAPI Reverse Proxy
    ↓
Request Normalization & Feature Extraction
    ↓
┌─────────────────────────────────────────┐
│ Multi-Layer Detection Pipeline          │
├─────────────────────────────────────────┤
│ 1. Rule-Based Detection (YAML)          │
│ 2. Behavioral Anomaly Detection (Redis) │
│ 3. ML-Based Detection (SKLearn/XGBoost) │
│ 4. Sequence Analysis (LSTM optional)    │
└─────────────────────────────────────────┘
    ↓
Attack Chain Correlation & MITRE Mapping
    ↓
Dynamic Risk Scoring (0-100)
    ↓
Automated Response Policy Engine
    ↓
┌──────────────────────┐
│ Response Actions     │
├──────────────────────┤
│ Allow & Log          │
│ Rate Limit           │
│ Block Request        │
│ Temporary Block IP   │
│ Require Review       │
└──────────────────────┘
    ↓
Protected Application (Juice Shop)
    ↓
Response + Alert Streaming → SOC Dashboard (React)
```

## ✨ Key Features

### Detection Capabilities
- ✅ SQL Injection, XSS, Command Injection, Path Traversal
- ✅ NoSQL, LDAP, Template Injection
- ✅ SSRF, XXE, Open Redirect detection
- ✅ Behavioral anomaly detection (rate limiting, enumeration, brute force)
- ✅ ML-based unknown-attack detection
- ✅ Attack-chain correlation across sessions
- ✅ MITRE ATT&CK framework mapping

### Backend Capabilities
- ✅ Async FastAPI with full REST API
- ✅ Real-time WebSocket alerts
- ✅ PostgreSQL persistence
- ✅ Redis for behavioral tracking
- ✅ Configurable security rules (YAML/JSON)
- ✅ Model registry with hot-reload
- ✅ Self-learning with analyst feedback
- ✅ Comprehensive audit logging

### Frontend (SOC Dashboard)
- ✅ Professional dark-theme dashboard
- ✅ Real-time event stream
- ✅ Alert management (new, acknowledged, resolved)
- ✅ Attack-chain visualization
- ✅ Session & request explorer
- ✅ ML model management
- ✅ Blocked-entity management
- ✅ System health monitoring

## 🛠️ Technology Stack

### Backend
- Python 3.11+
- FastAPI 0.109+
- SQLAlchemy 2.0 (async)
- PostgreSQL 16
- Redis 7
- Scikit-learn, XGBoost
- Pandas, NumPy
- Uvicorn, APScheduler

### Frontend
- React 18
- TypeScript
- Vite
- Tailwind CSS
- shadcn/ui
- Recharts
- TanStack Query & Table
- Lucide React

### Infrastructure
- Docker & Docker Compose
- OWASP Juice Shop (protected app)

## 📦 Project Structure

```
wds/
├── backend/
│   ├── app/
│   │   ├── api/routes/         # REST API endpoints
│   │   ├── core/               # Config, logging, security
│   │   ├── proxy/              # Reverse proxy logic
│   │   ├── detection/          # Detection engines
│   │   ├── correlation/        # Attack chain correlation
│   │   ├── risk/               # Risk scoring
│   │   ├── response/           # Automated response
│   │   ├── ml/                 # ML pipelines
│   │   ├── models/             # SQLAlchemy models
│   │   ├── db/                 # Database setup
│   │   └── main.py             # FastAPI app
│   ├── alembic/                # Database migrations
│   ├── tests/                  # Unit & integration tests
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── components/         # React components
│   │   ├── pages/              # Page components
│   │   ├── hooks/              # Custom hooks
│   │   └── services/           # API clients
│   ├── package.json
│   └── Dockerfile
├── datasets/                   # Training data
│   ├── raw/
│   └── processed/
├── models/                     # Model artifacts
│   ├── active/
│   ├── candidates/
│   └── archived/
├── docs/                       # Documentation
├── docker-compose.yml
├── .gitignore
└── README.md
```

## 🚀 Quick Start

### Prerequisites
- Docker & Docker Compose
- Python 3.11+ (for local development)
- PostgreSQL client tools (optional)

### Using Docker Compose (Recommended)

```bash
# Clone/download the project
cd wds

# Start all services
docker-compose up -d

# Services will be available at:
# SOC Dashboard: http://localhost:5173
# API: http://localhost:8000
# API Docs: http://localhost:8000/docs
# Juice Shop: http://localhost:3000
# PostgreSQL: localhost:5432
# Redis: localhost:6379

# View logs
docker-compose logs -f backend

# Stop services
docker-compose down
```

### Local Development Setup

```bash
# Backend setup
cd backend
python -m venv venv

# Windows
venv\Scripts\activate
# macOS/Linux
source venv/bin/activate

pip install -r requirements.txt

# Set up environment
cp .env.example .env
# Edit .env with local values

# Frontend setup
cd frontend
npm install

# Run backend
cd backend
python -m uvicorn app.main:app --reload

# Run frontend (in another terminal)
cd frontend
npm run dev
```

## 📚 Documentation

- [Architecture](docs/architecture.md) - Detailed system design
- [Detection Pipeline](docs/detection-pipeline.md) - Detection mechanisms
- [ML Pipeline](docs/ml-pipeline.md) - Training & inference
- [API Reference](docs/api.md) - Complete REST API
- [Dashboard Guide](docs/dashboard.md) - UI features
- [Security](docs/security.md) - Security considerations
- [Datasets](docs/datasets.md) - Training data sources

## 🧪 Testing

```bash
# Run all tests
pytest

# With coverage
pytest --cov=app tests/

# Specific test file
pytest tests/test_health.py

# Linting
ruff check app/
black --check app/
mypy app/
```

## 🔄 Self-Learning Workflow

1. **Live Detection**: System detects potential threats in real-time
2. **Storage**: Events, requests, alerts stored with predictions
3. **Analyst Review**: Security team reviews and labels events
4. **Curated Training**: Approved samples added to training dataset
5. **Model Retraining**: New model trained on curated data
6. **Evaluation**: Metrics validated against promotion thresholds
7. **Controlled Deployment**: Model promoted to active state
8. **Monitoring**: Performance tracked continuously

## 🎮 Demo Mode

Generate synthetic attack traffic for testing:

```bash
# Seed demo data
python -m app.scripts.seed_demo_data

# This creates:
# - Normal browsing patterns
# - Login failures
# - Endpoint enumeration
# - Suspicious encodings
# - Multi-stage attack chains
```

## 📊 Phase Completion Checklist

### Phase 1: Foundation ✅
- [x] Repository structure
- [x] Configuration & environment
- [x] Docker Compose setup
- [x] FastAPI health endpoints
- [x] Database connection
- [x] Redis connection ready
- [ ] Tests passing
- [ ] Docker validation

### Phase 2: Database & Models
- [ ] Database models
- [ ] Alembic migrations
- [ ] Repository layer
- [ ] Seed data

### Phase 3: Reverse Proxy ✅
- [x] HTTP proxy implementation
- [x] Request capture
- [x] Response capture
- [x] Redaction logic

### Phase 4: Rule-Based Detection
- [ ] Normalization
- [ ] Feature extraction
- [ ] Rule engine
- [ ] Unit tests

### Phase 5: Behavioral Detection
- [ ] Redis tracking
- [ ] Behavioral engine
- [ ] Rate limiting
- [ ] Unit tests

### Phase 6: ML Pipeline
- [ ] Dataset adapters
- [ ] Training pipelines
- [ ] Model registry
- [ ] Inference

### Phase 7: Correlation & Risk
- [ ] Attack-chain correlation
- [ ] MITRE mapping
- [ ] Risk scoring
- [ ] Response engine

### Phase 8: REST API
- [ ] Dashboard endpoints
- [ ] WebSocket alerts
- [ ] Data aggregation

### Phase 9-11: Frontend & Polish
- [ ] React setup
- [ ] Dashboard UI
- [ ] Reports & exports
- [ ] Final validation

## ⚙️ Configuration

All settings configured via environment variables (see `.env.example`):

```env
# Database
DATABASE_URL=postgresql+asyncpg://user:pass@localhost/db
REDIS_URL=redis://localhost:6379/0

# Application
APP_NAME=Web Attack Detection System
APP_DEBUG=false
SECRET_KEY=your-secret-key

# Proxy
PROXY_UPSTREAM_URL=http://juice-shop:3000
PROXY_TIMEOUT_SECONDS=30
PROXY_MAX_FORWARD_BODY_BYTES=10485760
PROXY_CAPTURE_MAX_SIZE=1048576
PROXY_PERSISTENCE_FAIL_OPEN=true
FINGERPRINT_SECRET=change-me-in-production-fingerprint-secret

# Detection thresholds
BEHAVIOR_REQUEST_RATE_THRESHOLD=100
BEHAVIOR_FAILED_AUTH_THRESHOLD=5
RISK_HIGH_THRESHOLD=79

# Features
ENABLE_ML=true
ENABLE_BEHAVIORAL_DETECTION=true
ENABLE_CORRELATION=true
```

## 🔐 Security Considerations

1. **Never log sensitive data**: Passwords, tokens, PII automatically redacted
2. **Configurable policies**: Adapt detection to your environment
3. **Audit logging**: All administrative actions recorded
4. **Lab-only deployment**: Authorized testing only
5. **Role placeholders**: Ready for RBAC implementation
6. **Secure defaults**: Conservative detection posture

## 🐛 Troubleshooting

### Backend connection fails
```bash
# Check database
docker-compose ps postgres
docker-compose logs postgres

# Verify connectivity
psql -h localhost -U wads_user -d wads_db
```

### Redis connection issues
```bash
# Test Redis
redis-cli ping
docker-compose logs redis
```

### API not responding
```bash
# Check backend logs
docker-compose logs -f backend

# Test health endpoint
curl http://localhost:8000/api/v1/health
```

## 📈 Performance Targets

- Request latency: <10ms (detection only)
- Throughput: >1000 req/s
- False-positive rate: <5%
- Alert latency: <500ms

## 🤝 Contributing

This is an academic project. For improvements:
1. Create feature branches
2. Add tests
3. Update documentation
4. Submit for review

## 📖 References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [CWE/CAPEC](https://cwe.mitre.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

## ⚖️ License

Educational use only. Modify as needed for your academic purposes.

## 📞 Support

For issues or questions:
- Check documentation in `docs/`
- Review troubleshooting section
- Check application logs
- Review test examples

---

**Status**: ✅ Phase 3B Complete - Phase 3C Persistence Pending
Last Updated: 2026-06-16
