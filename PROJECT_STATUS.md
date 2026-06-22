# Project Status

Last updated: 2026-06-19

## 2026-06-19 ML Integration and Risk Calibration

Training and live inference now share the versioned `wads-http-v1` feature contract. Dataset validation passed for the local CSIC 2010 and CICIDS2017 CSVs. A bounded 3,000-row smoke run registered real artifacts and activated calibrated CSIC XGBoost version `20260619180927` after its quality gate passed: macro F1 `0.7978`, attack recall `0.5667`, and benign false-positive rate `0.0185`. The fitted imputation/scaling/encoding pipeline, schema hash, label mapping, metrics, fingerprint, timestamp, threshold, calibration flag, and library versions are stored with the artifact.

Live proxy inference uses the active compatible HTTP model, caches it by version, rejects incompatible schemas, persists only safe feature snapshots and prediction metadata, and fails open to rule/behavior detection. Request, session, and entity risk remain distinct. Normal/static requests are capped while deterministic SQLi and XSS floors remain 80 and 60 respectively.

Local validation completed so far:

- Dataset validation: passed.
- Bounded training, registration, quality-gated activation, and benign inference smoke test: passed.
- Backend Ruff: passed.
- Backend Pytest: 128 passed.

Docker rebuild and live container traffic validation must be rerun after the final frontend and formatting checks; no completion claim is made until those checks pass.

## 2026-06-19 SSRF and Request-Rate False Positive Fix

Fixed false-positive SSRF and excessive request-rate detections on normal demo-shop searches. SSRF detection now inspects only user-controlled query values and body content, including explicitly supported URL-like parameters, and no longer scans `PROXY_UPSTREAM_URL`, constructed forwarding URLs, Docker service names, trusted internal target hostnames, or request headers as attack input. Static assets are marked explicitly and excluded from dynamic request-rate, endpoint diversity, auth failure, 4xx, and recent sequence counters.

Detection behavior now distinguishes general page-load traffic from meaningful dynamic/API traffic. Static assets such as `.js`, `.css`, `.svg`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.ico`, `.woff`, `.woff2`, and `.map` do not trigger excessive-rate or repeated-attack findings. Dynamic API bursts above threshold still trigger rate detection, and Redis-backed counters still expire entries outside the configured window.

Validation results:

- Local backend Ruff: passed.
- Local backend Black: passed, 78 files unchanged.
- Local backend MyPy: passed, no issues in 78 source files.
- Local backend Pytest: passed, 128 tests.
- `docker compose up -d --build backend`: passed.
- Docker backend Ruff: passed.
- Docker backend Black: passed, 78 files unchanged.
- Docker backend MyPy: passed, no issues in 78 source files.
- Docker backend Pytest: passed, 128 tests.

Live verification:

- Generated unique browser-style search `coffee-final-20260619014614`.
- Persisted Live Traffic row: `request_risk_score=0.31`, `decision=allowed`, `response_status=200`.
- Detection categories were empty; no `ssrf` or `excessive_request_rate` finding was created.

## 2026-06-19 Request Risk Separation and Enforcement Fix

Fixed request/session/entity risk separation for live proxy traffic. `HttpRequest.risk_score` now represents the current request risk used by Live Traffic, while `request_risk_score`, `session_risk_score`, and `entity_risk_score` are also persisted separately in request metadata and exposed by the traffic API. Session and entity risk still accumulate historical activity, but they no longer overwrite harmless current-request rows such as static assets and normal searches.

Response policy evaluation now uses the current request risk plus qualified session risk only for suspicious or sensitive current requests. Static assets do not inherit malicious decisions from earlier session activity. `monitor_only` allows while preserving alerts/actions, `temporary_block` blocks at threshold, `strict` blocks configured critical/sensitive categories, critical override works, and allow-list checks are still honored.

Validation results:

- Local backend Ruff: passed.
- Local backend Black: passed, 78 files unchanged.
- Local backend MyPy: passed, no issues in 78 source files.
- Local backend Pytest: passed, 122 tests.
- Frontend build: passed; Vite reported the existing non-failing chunk-size warning.
- `docker compose up -d --build`: passed.
- Docker backend Ruff: passed.
- Docker backend Black: passed, 78 files unchanged.
- Docker backend MyPy: passed, no issues in 78 source files.
- Docker backend Pytest: passed, 122 tests.

Live browser/proxy verification:

- After failed logins elevated the session, normal product search request risk was `2.33` while its session risk was `38.6`.
- Proxied JavaScript request risk was `2.95`.
- Proxied SVG request risk was `3.26`.
- XSS search request risk was `64.25`.
- SQL injection search request risk was `84.5`.
- Session page risk remained separate at `84.5`.
- Strict mode returned safe `403` JSON for XSS and SQLi with `error`, `request_id`, `decision`, and `mode`.
- Runtime response settings were restored afterward to `response_mode=monitor_only`, `block_enabled=false`, `block_threshold=80`, `critical_override=true`, and `temporary_block_minutes=30`.

## 2026-06-19 Local Demo Shop Upstream

Added `demo-shop`, a local Dockerized FastAPI plus React/TypeScript shopping application for WADS demonstrations. The app runs internally on port `3001`, is connected to the existing Compose network, and is not exposed directly on the host. Docker Compose now configures the WADS backend with `PROXY_UPSTREAM_URL=http://demo-shop:3001` and waits for the `demo-shop` healthcheck before starting the backend.

`demo-shop` includes fake products, product search, product details, login, registration, profile, cart, simulated checkout, orders, and admin views/APIs. All products, users, orders, and payment details are fake. The app uses relative API and asset paths and hash routing so it works through `http://localhost:8000/api/proxy/`.

Detection demo coverage:

- Normal product searches and browsing.
- Repeated failed logins and rapid username attempts.
- XSS-like search input.
- SQL-like search input.
- `/admin` access attempts.
- Rapid multi-endpoint browsing for correlation.

Validation results:

- Demo-shop frontend build: passed.
- Demo-shop backend tests: passed, 5 tests.
- Backend Ruff: passed.
- Backend Black: passed, 78 files unchanged.
- Backend MyPy: passed, no issues in 78 source files.
- Backend Pytest: passed, 120 tests.
- WADS frontend build: passed; Vite reported the existing non-failing chunk-size warning.
- Docker Compose config validation: passed.
- Demo-shop Docker image build: passed.
- WADS backend/frontend were not rebuilt; backend was recreated with `PROXY_UPSTREAM_URL=http://demo-shop:3001`.
- `docker compose exec backend alembic upgrade head`: passed.
- Docker backend Ruff: passed.
- Docker backend Black: passed, 78 files unchanged.
- Docker backend MyPy: passed, no issues in 78 source files.
- Docker backend Pytest: passed, 120 tests.
- Docker demo-shop tests with `python -m pytest tests -q`: passed, 5 tests.

Live verification:

- `http://localhost:8000/api/proxy/` returned the `demo-shop` HTML with HTTP `200`.
- Proxied React asset `/api/proxy/assets/index-qdkN2Ake.js` returned HTTP `200`.
- Normal shopping through WADS worked: product search returned results, login succeeded, cart add succeeded, and simulated checkout created order `order-74667655-4d25-4259-b226-21157da3c6c1`.
- Live Traffic recorded the demo-shop requests.
- Suspicious demo inputs produced alerts and risk changes; latest alert during the smoke was `sql_injection`, top session risk reached `100.0`, and attack-chain count increased to `12`.
- Temporary block mode returned safe `403` JSON with `error`, `request_id`, `decision`, and `mode`; Live Traffic recorded `decision=blocked`, `forwarded=false`, and risk `84.5`.
- Runtime response settings were restored to `response_mode=monitor_only`, `block_enabled=false`, `block_threshold=80`, `critical_override=true`, and `temporary_block_minutes=30`.
- Backend and demo-shop logs did not contain the tested raw password/token/cookie markers.
- Database telemetry scan did not find raw `demo-password`, failed-login password markers, bearer demo tokens, or raw cookie values.

## 2026-06-18 Proxy Compressed Response Fix

The reverse proxy response path now normalizes upstream response bytes and headers before returning them to FastAPI. Gzip and deflate bodies are decoded binary-safely when needed, stale `Content-Encoding` is removed when bytes are decoded, Brotli responses are either decoded when support is available or returned with `Content-Encoding: br` preserved for browser decoding, and hop-by-hop headers plus stale `Content-Length` are removed before FastAPI recalculates the downstream length.

The fix preserves content type, charset, status code, cookies represented in the existing header contract, redirects, safe response headers, binary bodies, telemetry persistence, detection, blocking, and redaction behavior.

Validation results:

- Local backend Ruff: passed
- Local backend Black: passed, 77 files unchanged
- Local backend MyPy: passed, no issues in 77 source files
- Local backend Pytest: passed, 117 tests
- Frontend build: passed; Vite reported the existing non-failing chunk-size warning
- `docker compose up -d --build`: passed
- Docker backend Ruff: passed
- Docker backend Black: passed, 77 files unchanged
- Docker backend MyPy: passed, no issues in 77 source files
- Docker backend Pytest: passed, 117 tests

Live verification:

- `http://localhost:8000/api/proxy/` with `Accept-Encoding: identity` returned readable Juice Shop HTML and no `Content-Encoding`.
- `http://localhost:8000/api/proxy/` with browser-style `Accept-Encoding: gzip, deflate, br` returned Brotli bytes with `Content-Encoding: br`, so browsers can decode instead of rendering compressed data as text.
- Chrome DevTools Protocol verification rendered the proxied page normally: DOM length `232535`, contained `OWASP Juice Shop`, and had no Unicode replacement-character corruption.
- Live proxied HTML, JSON, JavaScript, CSS, and favicon routes returned `200` with correct content types.

## 2026-06-18 Response Policy Enforcement Fix

The proxy now evaluates live detections, final risk, runtime settings, allow-list rules, and response policy before forwarding request-only attacks upstream. In blocking modes, blocked requests return a safe `403` JSON response with `request_id` and `decision`, persist `decision=blocked`, persist the linked `HttpResponse` status as `403`, create the response action/audit records, publish the final traffic event, and do not call the upstream Juice Shop route.

Live verification after rebuilding Docker:

- Runtime settings were changed through the API to `response_mode=temporary_block`, `block_enabled=true`, `auto_block_threshold=80`, `block_threshold=80`, `critical_override=true`, and `temporary_block_minutes=5`.
- SQL injection marker `enforce20260618234150` returned HTTP `403`.
- A follow-up `curl.exe` check confirmed the `403` body is safe JSON with `error`, `request_id`, `decision`, and `mode`.
- Live Traffic showed `response_status=403`, `decision=blocked`, `is_blocked=true`, `forwarded=false`, and risk `84.5`.
- Tests also cover temporary-block mode for risk 85+, strict-mode critical SQL injection blocking, and strict-mode high-risk XSS blocking without forwarding upstream.

Validation results:

- Local backend Ruff: passed
- Local backend Black: passed, 77 files unchanged
- Local backend MyPy: passed, no issues in 77 source files
- Local backend Pytest: passed, 112 tests
- Frontend build: passed; Vite reported the existing non-failing chunk-size warning
- `docker compose up -d --build`: passed
- Docker backend Ruff: passed
- Docker backend Black: passed, 77 files unchanged
- Docker backend MyPy: passed, no issues in 77 source files
- Docker backend Pytest: passed, 112 tests

## 2026-06-18 Authentication Configuration and Documentation Fix

The remaining authentication configuration gap has been fixed. The Pydantic Settings model now includes safe default values for `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, and `ACCESS_TOKEN_EXPIRE_MINUTES`, preserving zero-argument `Settings()` construction. The login route continues to use the existing password hash verification flow and does not hardcode plaintext passwords or real hashes.

Documentation was refreshed to remove visible README encoding corruption and document the authentication environment placeholders.

Validation results from Docker:

- `docker compose exec backend pytest tests -q -k test_login_uses_configured_hash`: passed, 1 passed and 105 deselected
- `docker compose exec backend ruff check app tests`: passed
- `docker compose exec backend black --check app tests`: passed, 77 files unchanged
- `docker compose exec backend mypy app tests`: passed, no issues in 77 source files
- `docker compose exec backend pytest tests -q`: passed, 106 tests

## 2026-06-18 Live Proxy Detection Integration Fix

Live proxy traffic now flows through request/response persistence, normalized feature extraction, rule detection, risk scoring, security event and alert persistence, attack-chain correlation, monitor-mode response action logging, and WebSocket event publication. The SOC dashboard now reads the real persisted response status on traffic rows and invalidates affected API queries when live WebSocket events arrive.

Fresh correlation-demo traffic was sent through `/api/proxy` after rebuilding the Docker stack, without rerunning the seed script. The live APIs showed new records in Live Traffic, Alerts, Attack Chains, Sessions & Risk, and Response & Audit:

- Marker: `codexlive20260618204231`
- Live Traffic: latest XSS request showed `response_status=200` and `risk_score=36.49`
- Live Traffic: SQL injection request showed real upstream `response_status=500` and `risk_score=43.08`
- Alerts: latest live alert type `xss`, risk `36.49`
- Attack Chains: latest live chain risk `43.08`, categories included `sensitive_endpoint_probing`, `sql_injection`, and `xss`
- Sessions & Risk: latest live session risk `43.08`; top entity risk `43.08`
- Response & Audit: latest response action `MONITOR`

Validation results:

- `docker compose exec backend ruff check app tests`: passed
- `docker compose exec backend black --check app tests`: passed, 77 files unchanged
- `docker compose exec backend mypy app tests`: passed, no issues in 77 source files
- `docker compose exec backend pytest tests -q`: passed, 107 tests
- `npm run build` in `frontend`: passed; Vite reported the existing non-failing chunk-size warning
- `docker compose up -d --build`: passed; backend, PostgreSQL, and Redis healthy

## 2026-06-18 SOC Hardening Pass

The remaining SOC issues were addressed without rebuilding working modules. Risk scoring is now severity-aware with minimum floors for medium, high, and critical detections. The response policy supports `monitor_only`, `alert_only`, `rate_limit`, `temporary_block`, and `strict`, with configurable blocking, block threshold, critical-severity override, and temporary block duration. The default persisted runtime setting was restored to `monitor_only` with blocking disabled after verification.

Traffic rows now expose `response_status`, `status_label`, and `record_origin`. Older records recover status from linked `HttpResponse` rows when metadata lacks `response_status`; records without any HTTP response return `connection error` instead of a numeric zero. Live records are marked `live`; seed-script records with demo metadata are marked `demo_seed`, and the dashboard banner appears only when demo seed records exist.

Dashboard controls were connected to real APIs for settings save/reset, alert mutations, chain status updates, entity block/unblock/allow-list actions, rule enable/disable, model activate/rollback attempts, notification read state, and WebSocket-driven query invalidation. Model activation is rejected unless a real trained model has metrics/training rows and is not demo seed data.

Validation results:

- Backend Ruff: passed
- Backend Black: passed, 77 files unchanged
- Backend MyPy: passed, no issues in 77 source files
- Backend Pytest: passed, 109 tests
- Frontend typecheck (`npx tsc --noEmit`): passed
- Frontend lint: passed
- Frontend build: passed; Vite reported the existing non-failing chunk-size warning
- `docker compose up -d --build`: passed; backend, PostgreSQL, and Redis healthy

Live verification:

- Settings save succeeded for `response_mode=strict`, `block_enabled=true`, `block_threshold=80`, `critical_override=true`, and `temporary_block_minutes=5`.
- XSS produced risk `64.25`, satisfying the high-severity floor.
- SQL injection produced risk `84.5`, satisfying the critical-severity floor.
- Strict response mode created `TEMP_BLOCK_SOURCE`; the next request from the same external forwarded source returned `403`.
- Latest live SQLi traffic showed real upstream status `500`, not status `0`.
- Live records appeared with `record_origin=live`.
- Settings were restored afterward to `response_mode=monitor_only`, `block_enabled=false`, `block_threshold=80`, `critical_override=true`, and `temporary_block_minutes=30`.
- API/log/database scans did not find the fake secret marker, bearer tokens, authorization headers, cookies, or raw password values.

Remaining limitations:

- The frontend still has a non-failing large bundle warning; code splitting remains a later optimization.
- Full browser automation was not added; dashboard controls are API-backed and covered by backend/API tests plus TypeScript/lint/build checks.
- Rule threshold editing is represented through managed settings for thresholds; individual regex rule body editing remains intentionally out of scope.

## Current Phase Result

Phase completed: final end-to-end integration and validation.

The project is stabilized as a Docker Compose stack with PostgreSQL, Redis, OWASP Juice Shop, FastAPI backend, and React/TypeScript SOC dashboard. The final pass preserved existing proxy, persistence, detection, risk, correlation, response, ML, API, WebSocket, and dashboard behavior while fixing two safety issues found during live smoke testing.

## Completed In This Phase

- Re-ran the full Docker Compose build/start path and backend migration path.
- Re-ran backend Ruff, Black, MyPy, and Pytest on the rebuilt service image.
- Re-ran frontend lint and production build scripts from `frontend/package.json`.
- Smoke tested backend health, readiness, proxy root, Juice Shop proxy route, dashboard summary, traffic, alerts, chains, sessions, models, WebSocket, and frontend load.
- Verified PostgreSQL contains persisted safe request/response telemetry, sessions, security events, alerts, attack chains, response actions, audit logs, and model rows.
- Fixed proxied response headers so decoded upstream bodies no longer retain stale `Content-Encoding` or `Content-Length` headers.
- Fixed telemetry persistence so `HttpRequest.path` and `HttpRequest.url` store redacted query values instead of raw sensitive query strings.
- Disabled Uvicorn raw access logs in Dockerfile, Compose, and the local runner to avoid logging proxy URLs with secrets.
- Corrected demo seed model behavior so the demo model is inactive and no fabricated demo metric rows are generated.
- Verified fake sensitive marker values for passwords, tokens, authorization, cookies, API keys, query secrets, and card data do not appear in DB telemetry, API payloads, or current backend logs after the fixes.

## Validation Results

Backend and Docker:

- `docker compose up -d --build`: passed
- `docker compose exec backend alembic upgrade head`: passed
- `docker compose exec backend alembic current`: `003_response_action_modes (head)`
- `docker compose exec backend ruff check app tests`: passed
- `docker compose exec backend black --check app tests`: passed
- `docker compose exec backend mypy app tests`: passed
- `docker compose exec backend pytest tests -q`: passed, 106 tests
- `docker compose ps -a`: all services up; backend, PostgreSQL, and Redis healthy

Frontend:

- `npm run lint`: passed
- `npm run build`: passed; this runs `tsc` before Vite build
- `npm run typecheck`: unavailable, no script exists
- `npm test`: unavailable, no script exists
- Vite emitted a non-failing chunk-size warning for the dashboard bundle.

Smoke checks:

- Backend health and readiness: passed
- Proxy root and harmless Juice Shop product search through `/api/proxy`: passed
- Dashboard summary, traffic, alerts, attack chains, sessions, and models APIs: passed
- WebSocket connection: passed; server emitted `system_health`
- Frontend load at `http://localhost:5173`: passed

Focused resilience checks:

- Proxy persistence fail-open and fail-closed behavior: passed by targeted tests
- Redis fallback behavior: passed by targeted tests
- Monitor-only mode: passed by targeted tests
- Temporary block expiration: passed by targeted tests
- Allow-list block prevention: passed by targeted tests

## Current Model State

- Real CSIC/CICIDS training pipeline artifacts are registered as filesystem candidates only unless explicitly promoted.
- The live database demo model row is `CANDIDATE` and `is_active=false`.
- Demo seed data no longer creates fabricated model metric rows.
- The dashboard/API therefore do not claim an active real model unless a real training run is promoted and persisted.

## Completed Features Present

- Docker Compose topology for PostgreSQL, Redis, OWASP Juice Shop, FastAPI backend, and Vite frontend.
- Secure async reverse proxy at `/api/proxy/{path:path}` with safe forwarding, redaction, HMAC fingerprints, telemetry persistence, and session profile updates.
- Safe request/response persistence linked in PostgreSQL.
- Redaction for sensitive headers, query values, JSON, form-like data, malformed JSON, and binary body handling.
- Rule-based detection, normalized feature extraction, Redis behavioral windows, explainable risk scoring, security event/alert persistence, and fallback behavior.
- Attack-chain correlation, stage progression, response policy handling, block/unblock/expiration, allow-list protection, and audit logging.
- ML dataset discovery, parsing, preprocessing, evaluation, artifact registry, candidate model storage, inference fallback, analyst feedback, and retraining command.
- Versioned backend APIs, WebSocket endpoint, safe schemas, filtering/pagination patterns, auth primitives, and mutation/audit paths.
- Professional responsive dark React/TypeScript SOC dashboard using real backend APIs and WebSocket events.

## Missing Or Placeholder Work

- Separate frontend `typecheck` and `test` npm scripts are not present.
- Frontend production build has a non-failing large chunk warning; code splitting is a later optimization.
- Some WebSocket event types are implemented in the client/server contract but are not emitted from every live backend mutation path yet.
- Full-dataset ML benchmarking was not rerun in this final pass; current real-data artifacts are candidate registry entries from prior bounded validation unless retraining is run again.
- The active model promotion flow is intentionally conservative; no real model is active until a real artifact is promoted and persisted.

## Exact Next Phase

Stop after this stabilization phase. The next development phase, if requested later, should be a hardening pass: add frontend `typecheck`/test scripts, code-split the dashboard bundle, emit WebSocket events from every live mutation path, and run full-dataset ML training with explicit model promotion.

## Authoritative Validation Snapshot — 2026-06-21

This section supersedes older status notes above where they conflict.

- Docker build/start and Alembic upgrade passed. Backend, demo-shop, PostgreSQL, and Redis
  are healthy; frontend and Juice Shop are running.
- The backend container loads `/models/candidates/http_request_xgboost/20260620141033`.
  Its embedded preprocessing pipeline, feature schema, label mapping, threshold, metrics,
  and model file are present and compatible.
- Container checks passed: backend Ruff, MyPy, and Pytest; frontend lint, focused tests, and
  production build; demo-shop Pytest.
- Live request results: normal product and normal hyphenated searches `0.28`, SVG `3.0`,
  first failed login `15.0`, encoded XSS `65.68`, and encoded SQL injection `80.0`.
  Failed-login risk increases across repeated failures and triggers brute-force rules at the
  configured fifth failure.
- Live ML telemetry includes model version, predicted class, attack probability, inference
  duration, safe feature snapshot, detections, separate request/session/entity scores, and
  explainable risk components. `anomaly_score` is `null` because no anomaly model is active.
- Strict blocking with threshold `60` returned safe JSON `403` responses with
  `decision=blocked` and `forwarded=false`; uniquely marked blocked traffic did not appear in
  demo-shop logs. Response actions and audit records were persisted.
- Broad private/local-IP blocking exemptions were removed. Health/readiness/metrics and
  explicit allow-lists remain protected.
- Dashboard APIs returned real, non-empty live data for traffic, alerts, sessions, attack
  chains, models, response actions, audits, and settings. Alert actions, session block/unblock,
  settings save/reset, and same-family model rollback/reactivation were exercised live.
  Notification read state is implemented locally in the dashboard notification center.
- Controlled-marker scans of PostgreSQL data, container logs, API responses, and model
  metadata found no raw passwords, cookies, bearer tokens, or sensitive body markers.
- Model `20260620141033` remains active. The RandomForest candidate improves macro F1/FPR
  but reduces attack recall, so it was not promoted.

Exact remaining limitations:

- The active HTTP classifier has attack recall `0.567`; promotion remains conservative.
- No IsolationForest artifact passes the active quality gate, so live anomaly scores remain
  unavailable rather than fabricated.
- Vite reports a non-failing large-chunk warning.
- Repository-wide historical Black drift is not reformatted here. Only Python files modified
  in this final pass were formatted and checked.
