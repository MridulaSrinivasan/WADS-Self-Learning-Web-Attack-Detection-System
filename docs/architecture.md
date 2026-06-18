# Architecture

Last updated: 2026-06-17

## Runtime Topology

The project runs as a Docker Compose stack:

- `frontend`: React/TypeScript SOC dashboard served by Vite on port 5173.
- `backend`: FastAPI application on port 8000.
- `postgres`: PostgreSQL 16 for telemetry, sessions, events, alerts, chains, response actions, audit logs, and model registry rows.
- `redis`: Redis 7 for short-lived behavioral windows and WebSocket/broadcast support.
- `juice-shop`: OWASP Juice Shop as the protected upstream application.

The backend proxy upstream is configured to `http://juice-shop:3000` in Compose.

## Request Flow

1. Clients call the FastAPI reverse proxy at `/api/proxy/{path:path}`.
2. The proxy forwards the original method, path, repeated query parameters, required headers, and body to Juice Shop.
3. Hop-by-hop request headers are removed before forwarding.
4. Response status, body, and content type are preserved for the caller.
5. Decoded response bodies do not retain stale `Content-Encoding` or `Content-Length` headers.
6. Safe request/response telemetry is persisted asynchronously to PostgreSQL.

## Data Safety

The persistence layer stores fingerprints and redacted previews, not raw secrets or full bodies.

Sensitive values are redacted from:

- headers such as authorization and cookies
- query parameters
- JSON objects and nested lists/dicts
- form-like data
- malformed JSON previews
- binary body handling

HMAC-SHA256 fingerprints are used for source IP, user agent, cookie/auth signals, session, request body, and response body. Uvicorn raw access logging is disabled so proxy URLs with sensitive query parameters are not written to backend logs.

## Detection And Response Layers

The implemented backend layers include:

- normalized feature extraction
- configurable rule detection
- Redis-backed behavior windows with fallback when Redis is unavailable
- explainable 0-100 risk scoring
- security event and alert persistence
- attack-chain correlation and stage progression
- monitor-only default response handling
- temporary blocks, unblock, expiration, allow-list protection, and audit logging

The current stabilized state keeps response behavior conservative. Health/readiness endpoints, internal Docker traffic, and allow-listed entities are protected from blocking.

## ML Layer

The ML layer keeps CSIC 2010 HTTP request features separate from CICIDS2017 network/flow features. It supports discovery, parsing, cleaning, splitting, preprocessing, model training, evaluation, artifact storage, registry entries, inference fallback, feedback, retraining, active selection, and rollback.

Real training artifacts are candidates unless explicitly promoted. Demo seed data does not activate fake models or create fabricated model metrics.

## API And WebSocket Layer

The versioned API exposes dashboard, traffic, alerts, alert actions, sessions, entity risks, attack chains, blocked entities, detection rules, model registry, training runs, analyst feedback, response actions, audit logs, settings, health, and readiness endpoints. Responses use safe schemas and do not expose raw secrets or complete sensitive bodies.

The WebSocket endpoint supports connection health events, heartbeat-style client messages, malformed-message handling, disconnects, and multiple clients.

## Dashboard

The frontend is a responsive dark SOC dashboard that uses real backend APIs and WebSocket events. It includes overview metrics, live traffic, alerts, attack chains, sessions/entity risk, detection rules, models, response actions, audit logs, system health, settings, global search, filters, notification center, loading/empty/error states, tables, drawers, and safe secret masking.
