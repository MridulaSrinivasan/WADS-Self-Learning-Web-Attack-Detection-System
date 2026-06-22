"""Tests for detection, behavior tracking, and risk scoring."""

from __future__ import annotations

from typing import Any, cast
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.detection.behavior import BehaviorSnapshot, BehaviorTracker
from app.detection.features import (
    NormalizedRequestFeatures,
    build_normalized_features,
    normalize_detection_value,
)
from app.detection.rules import RuleEngine
from app.detection.service import DetectionService
from app.models import Alert, EntityRisk, HttpRequest, SecurityEvent, SessionProfile
from app.risk.scoring import RiskScorer


class FakeRedis:
    """Tiny async Redis fake for behavior tests."""

    def __init__(self) -> None:
        self.zsets: dict[str, dict[str, float]] = {}
        self.sets: dict[str, set[str]] = {}
        self.values: dict[str, str] = {}
        self.lists: dict[str, list[str]] = {}

    async def zadd(self, name: str, mapping: dict[str, float]) -> None:
        self.zsets.setdefault(name, {}).update(mapping)

    async def zremrangebyscore(self, name: str, min: float, max: float) -> None:
        current = self.zsets.setdefault(name, {})
        for key, score in list(current.items()):
            if min <= score <= max:
                del current[key]

    async def zcard(self, name: str) -> int:
        return len(self.zsets.get(name, {}))

    async def sadd(self, name: str, *values: str) -> None:
        self.sets.setdefault(name, set()).update(values)

    async def scard(self, name: str) -> int:
        return len(self.sets.get(name, set()))

    async def incr(self, name: str) -> int:
        value = int(self.values.get(name, "0")) + 1
        self.values[name] = str(value)
        return value

    async def expire(self, name: str, time: int) -> None:
        return None

    async def get(self, name: str) -> Any:
        return self.values.get(name)

    async def set(self, name: str, value: Any, ex: int | None = None) -> None:
        self.values[name] = str(value)

    async def lpush(self, name: str, *values: str) -> None:
        current = self.lists.setdefault(name, [])
        for value in values:
            current.insert(0, value)

    async def ltrim(self, name: str, start: int, end: int) -> None:
        self.lists[name] = self.lists.get(name, [])[start : end + 1]

    async def lrange(self, name: str, start: int, end: int) -> list[str]:
        return self.lists.get(name, [])[start : end + 1]


class FailingRedis(FakeRedis):
    """Redis fake that fails every operation."""

    async def zadd(self, name: str, mapping: dict[str, float]) -> None:
        raise RuntimeError("redis unavailable")


def make_features(**overrides: Any) -> NormalizedRequestFeatures:
    """Build default safe features for tests."""
    data = {
        "request_id": uuid4(),
        "session_fingerprint": "session-fp",
        "source_fingerprint": "source-fp",
        "user_agent_fingerprint": "ua-fp",
        "method": "GET",
        "path": "/products",
        "query_params": {},
        "headers": {"user-agent": "test"},
        "body_size": 0,
        "content_type": None,
        "response_status": 200,
        "duration_ms": 12.0,
        "safe_body": None,
        "request_rate": 0.0,
        "endpoint_diversity": 0,
        "session_age_seconds": 0.0,
        "previous_risk": 0.0,
        "auth_failure_count": 0,
        "status_4xx_count": 0,
    }
    data.update(overrides)
    return build_normalized_features(**cast(Any, data))


def test_rule_accuracy_for_common_attacks() -> None:
    """Detect representative attack families."""
    engine = RuleEngine()
    features = make_features(
        path="/search?q=%27%20union%20select%20password%20from%20users",
        query_params={"q": "' union select password from users"},
    )

    findings = engine.evaluate(features)

    assert any(finding.category == "sql_injection" for finding in findings)


def test_rule_false_positive_controls() -> None:
    """Benign search text should not trigger injection rules."""
    engine = RuleEngine()
    features = make_features(
        path="/search?q=union%20square%20select%20coffee",
        query_params={"q": "union square select coffee"},
        safe_body="normal customer search",
    )

    findings = engine.evaluate(features)

    assert [finding.category for finding in findings] == []


def test_normal_product_search_has_no_ssrf_and_low_risk() -> None:
    """Normal product search text and proxy internals are not SSRF input."""
    engine = RuleEngine()
    features = make_features(
        path="/api/products/search?q=coffee-final-20260619",
        query_params={"q": "coffee-final-20260619"},
        headers={
            "host": "localhost:8000",
            "x-upstream-url": "http://demo-shop:3001/api/products/search",
        },
    )

    findings = engine.evaluate(features)
    risk = RiskScorer().score(
        features,
        findings,
        behavior=type("Snapshot", (), {"anomaly_score": 0.0})(),
    )

    assert "ssrf" not in {finding.category for finding in findings}
    assert findings == []
    assert risk.score <= 5.0


def test_normal_text_normalizes_without_raising_risk() -> None:
    """Plus signs and repeated whitespace normalize without creating findings."""
    features = make_features(
        path="/api/products/search?q=laptop+stand",
        query_params={"q": "laptop+stand   for%20home"},
    )
    findings = RuleEngine().evaluate(features)
    risk = RiskScorer().score(features, findings, BehaviorSnapshot())

    assert "laptop stand for home" in features.searchable_text
    assert features.safe_query_values["q"] == "laptop+stand   for%20home"
    assert findings == []
    assert 0.0 <= risk.score <= 5.0


@pytest.mark.parametrize(
    "payload",
    [
        "%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E",
        "%253Cimg%2520src%253Dx%2520onerror%253Dalert%25281%2529%253E",
    ],
)
def test_single_and_double_encoded_xss_are_detected(payload: str) -> None:
    """XSS hidden behind one or two encoding layers retains the high-risk floor."""
    features = make_features(
        path=f"/api/products/search?q={payload}",
        query_params={"q": payload},
    )
    findings = RuleEngine().evaluate(features)
    risk = RiskScorer().score(features, findings, BehaviorSnapshot())

    assert "xss" in {finding.category for finding in findings}
    assert risk.score >= 60.0


@pytest.mark.parametrize(
    "payload",
    [
        "%27%20OR%20%271%27%3D%271",
        "%2527%2520OR%2520%25271%2527%253D%25271",
    ],
)
def test_single_and_double_encoded_sqli_are_detected(payload: str) -> None:
    """SQLi hidden behind one or two encoding layers retains its critical floor."""
    features = make_features(
        path=f"/api/products/search?q={payload}",
        query_params={"q": payload},
    )
    findings = RuleEngine().evaluate(features)
    risk = RiskScorer().score(features, findings, BehaviorSnapshot())

    assert "sql_injection" in {finding.category for finding in findings}
    assert risk.score >= 80.0


@pytest.mark.parametrize(
    ("payload", "expected_category"),
    [
        ("%252E%252E%252Fetc%252Fpasswd", "path_traversal"),
        ("%253B%2520whoami", "command_injection"),
        ("http%253A%252F%252F127.0.0.1%252Fadmin", "ssrf"),
    ],
)
def test_other_payload_rules_use_twice_normalized_values(
    payload: str, expected_category: str
) -> None:
    """Traversal, command, and SSRF rules share the bounded normalized view."""
    parameter = "url" if expected_category == "ssrf" else "q"
    features = make_features(
        path=f"/api/products/search?{parameter}={payload}",
        query_params={parameter: payload},
    )

    findings = RuleEngine().evaluate(features)

    assert expected_category in {finding.category for finding in findings}
    for finding in findings:
        assert payload not in str(finding.evidence)


@pytest.mark.parametrize(
    "payload",
    ["%", "%2", "%2G", "%ZZ", "%E0%A4%A", "%25%252%2G+ordinary"],
)
def test_malformed_encodings_fail_safely(payload: str) -> None:
    """Incomplete/invalid escapes remain inert and never raise during detection."""
    normalized = normalize_detection_value(payload)
    features = make_features(
        path=f"/api/products/search?q={payload}",
        query_params={"q": payload},
    )

    findings = RuleEngine().evaluate(features)
    risk = RiskScorer().score(features, findings, BehaviorSnapshot())

    assert isinstance(normalized, str)
    assert not ({"xss", "sql_injection", "path_traversal", "command_injection", "ssrf"} & {
        finding.category for finding in findings
    })
    assert 0.0 <= risk.score <= 10.0


def test_static_asset_request_risk_is_capped_at_three() -> None:
    """Ordinary static assets stay near zero even during a benign burst."""
    features = make_features(path="/assets/catalog-card.svg", request_rate=120.0)

    risk = RiskScorer().score(
        features,
        RuleEngine().evaluate(features),
        behavior=type("Snapshot", (), {"anomaly_score": 40.0})(),
    )

    assert risk.score <= 3.0


def test_user_controlled_ssrf_targets_are_detected() -> None:
    """SSRF matching inspects user-controlled values, not proxy infrastructure."""
    engine = RuleEngine()
    loopback = make_features(
        path="/api/products/search?url=http%3A%2F%2F127.0.0.1%2Fadmin",
        query_params={"url": "http://127.0.0.1/admin"},
    )
    metadata = make_features(
        path="/api/products/search?q=http%3A%2F%2F169.254.169.254%2F",
        query_params={"q": "http://169.254.169.254/"},
    )

    assert "ssrf" in {finding.category for finding in engine.evaluate(loopback)}
    assert "ssrf" in {finding.category for finding in engine.evaluate(metadata)}


def test_static_assets_do_not_trigger_rate_detection() -> None:
    """Static asset bursts are excluded from excessive request-rate rules."""
    engine = RuleEngine()
    for path in (
        "/assets/app.js",
        "/assets/app.css",
        "/assets/product.svg",
        "/favicon.ico",
    ):
        features = make_features(path=path, request_rate=120.0, endpoint_diversity=30)
        categories = {finding.category for finding in engine.evaluate(features)}
        assert "excessive_request_rate" not in categories


def test_repeated_dynamic_api_requests_trigger_rate_detection() -> None:
    """High-rate non-commerce API bursts still trigger rate detection."""
    engine = RuleEngine()
    features = make_features(
        path="/api/reports/export",
        request_rate=120.0,
        endpoint_diversity=5,
    )

    categories = {finding.category for finding in engine.evaluate(features)}

    assert "excessive_request_rate" in categories


def test_frontend_commerce_api_bursts_do_not_trigger_rate_detection() -> None:
    """Product, cart, and checkout traffic is normal even during page activity."""
    engine = RuleEngine()
    for path in ("/api/products", "/api/products/search", "/api/cart", "/api/checkout"):
        features = make_features(path=path, request_rate=140.0, endpoint_diversity=8)
        categories = {finding.category for finding in engine.evaluate(features)}
        assert "excessive_request_rate" not in categories


def test_rule_behavioral_categories() -> None:
    """Behavior-derived rules detect brute force and recon patterns."""
    engine = RuleEngine()
    features = make_features(
        path="/login",
        response_status=401,
        request_rate=25,
        endpoint_diversity=15,
        auth_failure_count=9,
        status_4xx_count=7,
    )

    categories = {finding.category for finding in engine.evaluate(features)}

    assert "brute_force" in categories
    assert "credential_stuffing" in categories
    assert "scanner_recon" in categories


@pytest.mark.asyncio
async def test_behavior_counters() -> None:
    """Behavior tracker records bursts, failures, and endpoint diversity."""
    redis = FakeRedis()
    tracker = BehaviorTracker(redis, window_seconds=60)
    features = make_features(path="/login", response_status=401)

    first = await tracker.update(features, now=100.0)
    second = await tracker.update(make_features(path="/admin", response_status=404), now=101.0)

    assert first.request_rate == 1.0
    assert second.request_rate == 2.0
    assert second.endpoint_diversity == 2
    assert second.status_4xx_count == 2


@pytest.mark.asyncio
async def test_behavior_rate_excludes_static_assets_and_expires_window() -> None:
    """Dynamic request-rate counters ignore static assets and expire stale entries."""
    redis = FakeRedis()
    tracker = BehaviorTracker(redis, window_seconds=60)
    dynamic = make_features(path="/api/products/search?q=coffee")
    static = make_features(path="/assets/app.js")

    first = await tracker.update(dynamic, now=100.0)
    asset = await tracker.update(static, now=101.0)
    expired = await tracker.update(dynamic, now=170.0)

    assert first.request_rate == 1.0
    assert asset.request_rate == 1.0
    assert asset.endpoint_diversity == 1
    assert expired.request_rate == 1.0


@pytest.mark.asyncio
async def test_redis_fallback_does_not_raise() -> None:
    """Redis failure returns a fallback snapshot instead of raising."""
    tracker = BehaviorTracker(FailingRedis(), window_seconds=60)

    snapshot = await tracker.update(make_features(), now=100.0)

    assert snapshot.redis_available is False
    assert snapshot.anomaly_score == 0.0


def test_risk_scoring_components() -> None:
    """Risk scoring combines rule, behavior, history, endpoint, failures, and ML."""
    features = make_features(
        path="/admin/login",
        previous_risk=40.0,
        auth_failure_count=5,
        ml_score=80.0,
    )
    findings = RuleEngine().evaluate(
        make_features(path="/admin/login?q=' or 1=1", query_params={"q": "' or 1=1"})
    )

    risk = RiskScorer().score(
        features,
        findings,
        behavior=type("Snapshot", (), {"anomaly_score": 50.0})(),
        entity_history=30.0,
        analyst_feedback_adjustment=-5.0,
    )

    assert 0.0 <= risk.score <= 100.0
    assert risk.components["rule_score"] > 0
    assert risk.components["endpoint_sensitivity"] == 12.0
    assert risk.components["ml_score"] > 0.0
    assert risk.components["session_context_used"] == 0.0
    assert risk.components["final_request_risk_score"] == risk.score


def test_severity_minimums_for_injection_findings() -> None:
    """High and critical web attack findings receive severity-aware minimum risk."""
    engine = RuleEngine()
    scorer = RiskScorer()

    xss_features = make_features(
        path="/comment?q=<script>alert(1)</script>",
        query_params={"q": "<script>alert(1)</script>"},
    )
    sqli_features = make_features(
        path="/search?q=' union select password from users",
        query_params={"q": "' union select password from users"},
        previous_risk=20.0,
        sensitive_sequence_count=2,
    )

    xss = scorer.score(
        xss_features,
        engine.evaluate(xss_features),
        behavior=type("Snapshot", (), {"anomaly_score": 0.0})(),
    )
    sqli = scorer.score(
        sqli_features,
        engine.evaluate(sqli_features),
        behavior=type("Snapshot", (), {"anomaly_score": 0.0})(),
    )

    assert xss.score >= 60.0
    assert sqli.score >= 80.0


def test_ml_confidence_gating_requires_current_request_corroboration() -> None:
    """Even a high ML probability cannot make benign commerce high risk by itself."""
    scorer = RiskScorer()
    behavior = type("Snapshot", (), {"anomaly_score": 0.0})()
    benign = scorer.score(
        make_features(path="/api/products/search?q=coffee", ml_score=20.0),
        [],
        behavior,
        entity_history=99.0,
    )
    uncorroborated = scorer.score(
        make_features(path="/api/products/search?q=probe", ml_score=95.0),
        [],
        behavior,
    )

    assert benign.score <= 5.0
    assert uncorroborated.score <= 5.0
    assert uncorroborated.components["ml_score"] == 0.0
    assert benign.components["entity_history"] == 0.0


@pytest.mark.parametrize(
    ("path", "query_params", "maximum"),
    [
        ("/api/products/search?q=laptop", {"q": "laptop"}, 5.0),
        (
            "/api/products/search?q=laptop&category=Home",
            {"q": "laptop", "category": "Home"},
            5.0,
        ),
        (
            "/api/products/search?q=laptop&category=Electronics",
            {"q": "laptop", "category": "Electronics"},
            5.0,
        ),
        ("/api/cart", {}, 8.0),
        ("/api/checkout", {}, 10.0),
        ("/api/login", {}, 8.0),
    ],
)
def test_normal_shopping_request_ranges(
    path: str, query_params: dict[str, str], maximum: float
) -> None:
    """Ordinary commerce actions remain low risk despite weak ML suspicion."""
    features = make_features(path=path, query_params=query_params, ml_score=74.0)
    findings = RuleEngine().evaluate(features)

    risk = RiskScorer().score(features, findings, BehaviorSnapshot())

    assert findings == []
    assert 0.0 <= risk.score <= maximum


def test_failed_login_risk_increases_gradually_and_brute_force_starts_at_five() -> None:
    """Each failed login moves through a bounded curve; brute force starts at five."""
    scorer = RiskScorer()
    engine = RuleEngine()
    expected_ranges = [(10, 20), (20, 35), (35, 50), (50, 65), (65, 85)]
    scores: list[float] = []

    for count, (lower, upper) in enumerate(expected_ranges, start=1):
        features = make_features(
            path="/api/login",
            method="POST",
            response_status=401,
            auth_failure_count=count,
            status_4xx_count=count,
            ml_score=90.0,
        )
        findings = engine.evaluate(features)
        categories = {finding.category for finding in findings}
        risk = scorer.score(
            features,
            findings,
            BehaviorSnapshot(auth_failure_count=count, status_4xx_count=count),
        )
        scores.append(risk.score)
        assert lower <= risk.score <= upper
        assert ("brute_force" in categories) is (count >= 5)

    assert scores == sorted(scores)


def test_strong_rules_override_uncertain_or_benign_ml() -> None:
    """ML never suppresses deterministic XSS and SQL injection floors."""
    engine = RuleEngine()
    scorer = RiskScorer()
    xss = make_features(
        path="/api/products/search?q=<img src=x onerror=alert(1)>",
        query_params={"q": "<img src=x onerror=alert(1)>"},
        ml_score=5.0,
    )
    sqli = make_features(
        path="/api/products/search?q=' OR '1'='1",
        query_params={"q": "' OR '1'='1"},
        ml_score=5.0,
    )

    xss_risk = scorer.score(xss, engine.evaluate(xss), BehaviorSnapshot())
    sqli_risk = scorer.score(sqli, engine.evaluate(sqli), BehaviorSnapshot())

    assert xss_risk.score >= 60.0
    assert sqli_risk.score >= 80.0
    for risk in (xss_risk, sqli_risk):
        assert risk.components["final_request_risk_score"] == risk.score
        assert set(
            (
                "rule_score",
                "behavior_score",
                "ml_score",
                "anomaly_score",
                "endpoint_sensitivity",
                "repeated_failures",
                "repeated_attacks",
                "session_context_used",
            )
        ) <= risk.components.keys()


@pytest.mark.parametrize("path", ["/admin", "/api/admin", "/api/users"])
def test_admin_probing_is_moderate_by_itself(path: str) -> None:
    """A single admin/user-directory probe is notable but not a critical attack."""
    features = make_features(path=path, response_status=401, ml_score=50.0)
    findings = RuleEngine().evaluate(features)

    risk = RiskScorer().score(features, findings, BehaviorSnapshot())

    assert "sensitive_endpoint_probing" in {finding.category for finding in findings}
    assert 20.0 <= risk.score <= 40.0


@pytest.mark.asyncio
async def test_detection_persistence(db_session) -> None:
    """Detection service persists events, alerts, and risk profile updates."""
    request_id = uuid4()
    db_session.add(
        HttpRequest(
            id=request_id,
            session_id="session-fp",
            method="GET",
            path="/search",
            url="http://target/search",
            source_ip_fingerprint="source-fp",
            user_agent_fingerprint="ua-fp",
        )
    )
    await db_session.commit()
    features = make_features(
        request_id=request_id,
        path="/search?q=<script>alert(1)</script>",
        query_params={"q": "<script>alert(1)</script>"},
        source_fingerprint="source-fp",
    )
    snapshot = type("Snapshot", (), {"anomaly_score": 10.0})()

    findings, risk = await DetectionService(db_session).analyze_and_persist(
        features,
        snapshot,
    )

    events = (await db_session.execute(select(SecurityEvent))).scalars().all()
    alerts = (await db_session.execute(select(Alert))).scalars().all()
    session_profile = (await db_session.execute(select(SessionProfile))).scalars().one()
    entity_risk = (await db_session.execute(select(EntityRisk))).scalars().one()

    assert findings
    assert risk.score > 0
    assert len(events) == len(findings)
    assert alerts
    assert session_profile.risk_score == risk.score
    assert entity_risk.risk_score == risk.score
    assert "script" in str(events[0].details["evidence"]).lower()
