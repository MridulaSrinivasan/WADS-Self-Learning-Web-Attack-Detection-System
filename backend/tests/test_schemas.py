"""Tests for Pydantic schemas - Phase 2."""

import pytest
from datetime import datetime
from uuid import uuid4

from pydantic import ValidationError

from app.schemas.http_request import (
    HttpRequestCreate,
    HttpRequestUpdate,
    HttpRequestListResponse,
)
from app.schemas.alert import AlertCreate, AlertListResponse, AlertSeverityEnum
from app.schemas.session import SessionProfileCreate, EntityRiskCreate


def test_http_request_create_schema():
    """Test HTTP request create schema validation."""
    data = {
        "method": "GET",
        "path": "/api/users",
        "source_ip_fingerprint": "ip_fp_123",
        "timestamp": datetime.utcnow(),
    }
    schema = HttpRequestCreate(**data)
    assert schema.method == "GET"
    assert schema.path == "/api/users"


def test_http_request_create_with_optional_fields():
    """Test create schema with optional fields."""
    data = {
        "method": "POST",
        "path": "/api/login",
        "source_ip_fingerprint": "ip_fp",
        "timestamp": datetime.utcnow(),
        "session_id": "session_123",
        "user_agent_fingerprint": "ua_fp",
        "risk_score": 50.0,
        "body": "test body",
        "headers": {"Content-Type": "application/json"},
    }
    schema = HttpRequestCreate(**data)
    assert schema.body == "test body"
    assert schema.headers["Content-Type"] == "application/json"


def test_http_request_update_schema():
    """Test HTTP request update schema."""
    data = {
        "risk_score": 75.0,
        "is_blocked": True,
    }
    schema = HttpRequestUpdate(**data)
    assert schema.risk_score == 75.0
    assert schema.is_blocked is True


def test_alert_create_schema():
    """Test alert create schema."""
    data = {
        "request_id": uuid4(),
        "alert_type": "INJECTION_ATTEMPT",
        "severity": AlertSeverityEnum.HIGH,
        "risk_score": 85.0,
        "message": "SQL injection detected",
    }
    schema = AlertCreate(**data)
    assert schema.alert_type == "INJECTION_ATTEMPT"
    assert schema.message == "SQL injection detected"


def test_alert_create_with_details():
    """Test alert create with details."""
    request_id = uuid4()
    data = {
        "request_id": request_id,
        "alert_type": "ANOMALY",
        "severity": AlertSeverityEnum.MEDIUM,
        "risk_score": 60.0,
        "message": "Unusual pattern detected",
        "details": {"confidence": 0.85, "pattern": "behavioral"},
    }
    schema = AlertCreate(**data)
    assert schema.details["confidence"] == 0.85
    assert schema.message == "Unusual pattern detected"


def test_session_profile_create_schema():
    """Test session profile create schema."""
    data = {
        "session_id_fingerprint": "session_fp_123",
        "source_ip_fingerprint": "ip_fp_123",
        "user_agent_fingerprint": "ua_fp_123",
    }
    schema = SessionProfileCreate(**data)
    assert schema.session_id_fingerprint == "session_fp_123"
    assert schema.source_ip_fingerprint == "ip_fp_123"


def test_entity_risk_create_schema():
    """Test entity risk create schema."""
    data = {
        "entity_fingerprint": "entity_fp_123",
        "entity_type": "IP",
        "risk_score": 60.0,
    }
    schema = EntityRiskCreate(**data)
    assert schema.entity_type == "IP"
    assert schema.risk_score == 60.0


def test_http_request_list_response_schema():
    """Test HTTP request list response schema."""
    data = {
        "id": uuid4(),
        "timestamp": datetime.utcnow(),
        "method": "GET",
        "path": "/api",
        "source_ip_fingerprint": "ip_fp",
        "risk_score": 25.0,
        "is_blocked": False,
    }
    schema = HttpRequestListResponse(**data)
    assert schema.method == "GET"
    assert schema.path == "/api"


def test_alert_list_response_schema():
    """Test alert list response schema."""
    data = {
        "id": uuid4(),
        "timestamp": datetime.utcnow(),
        "alert_type": "INJECTION",
        "severity": AlertSeverityEnum.HIGH,
        "status": "new",
        "risk_score": 85.0,
    }
    schema = AlertListResponse(**data)
    assert schema.severity == AlertSeverityEnum.HIGH


def test_schema_with_invalid_data():
    """Test schema validation with invalid data."""
    data = {
        "method": "GET",
        # Missing required fields like path, source_ip_fingerprint, timestamp
    }
    with pytest.raises(ValidationError):
        HttpRequestCreate(**data)


def test_schema_type_coercion():
    """Test schema type validation."""
    data = {
        "method": "GET",
        "path": "/api",
        "source_ip_fingerprint": "ip_fp",
        "timestamp": datetime.utcnow(),
        "risk_score": "25.5",  # String that should be coerced to float
        "is_blocked": False,
    }
    schema = HttpRequestCreate(**data)
    assert isinstance(schema.risk_score, float)
    assert schema.risk_score == 25.5


def test_schema_optional_fields_defaults():
    """Test optional field defaults."""
    data = {
        "method": "GET",
        "path": "/api",
        "source_ip_fingerprint": "ip_fp",
        "timestamp": datetime.utcnow(),
    }
    schema = HttpRequestCreate(**data)
    assert schema.is_blocked is False
    assert schema.risk_score == 0.0
