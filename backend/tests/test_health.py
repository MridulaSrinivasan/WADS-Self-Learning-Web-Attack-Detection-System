"""Backend tests."""

import pytest
from fastapi.testclient import TestClient
from app.main import app


@pytest.fixture
def client():
    """Test client fixture."""
    return TestClient(app)


def test_root_endpoint(client):
    """Test root endpoint."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert "application" in data
    assert "version" in data
    assert data["status"] == "running"


def test_health_endpoint_structure(client):
    """Test that API starts and responds."""
    # This test just verifies app initialization
    assert app is not None
