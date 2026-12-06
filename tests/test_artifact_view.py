"""Tests for the artifact view API (Commit 18).

Tests that:
* ``/api/artifact/<sha256>`` returns the artifact record plus relations
  (sessions, IPs, sensors, URLs).
* Unknown hash → 404.
* The route never returns file bytes — JSON only.
"""

import json

import pytest

from dashboard.app import create_app
from honeypot.telemetry_store import TelemetryStore


@pytest.fixture()
def client(tmp_path):
    """Create a test client with artifact_links for one sha256."""
    db_path = tmp_path / "test_artifact.db"
    store = TelemetryStore(db_path)
    store.open()

    sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"

    # Insert the artifact record directly
    store.log_artifact(
        sha256=sha,
        size=4096,
        content_type="application/x-executable",
        stored_path="data/artifacts/" + sha,
        kind="downloaded",
        timestamp="2026-02-01T08:00:00.000000",
    )

    # Link it to two sessions / IPs / a sensor / a URL
    store.log_artifact_link(
        sha256=sha,
        session_id="sess-1",
        source_ip="10.0.0.1",
        sensor_id="sensor-1",
        url="http://evil.example/payload.sh",
        observed_at="2026-02-01T08:00:00.000000",
    )
    store.log_artifact_link(
        sha256=sha,
        session_id="sess-2",
        source_ip="10.0.0.2",
        sensor_id="sensor-1",
        url="http://evil.example/payload.sh",
        observed_at="2026-02-01T09:00:00.000000",
    )

    app = create_app(db_path)
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

    store.close()


def test_artifact_api_returns_record_and_relations(client):
    resp = client.get("/api/artifact/" + "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "artifact" in data
    assert "relations" in data

    art = data["artifact"]
    assert art["sha256"] == "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
    assert art["size"] == 4096
    assert art["content_type"] == "application/x-executable"
    assert art["times_seen"] == 1

    rel = data["relations"]
    session_ids = {s["session_id"] for s in rel["sessions"]}
    assert session_ids == {"sess-1", "sess-2"}

    ip_addrs = {ip["source_ip"] for ip in rel["ips"]}
    assert ip_addrs == {"10.0.0.1", "10.0.0.2"}

    sensor_ids = {s["sensor_id"] for s in rel["sensors"]}
    assert sensor_ids == {"sensor-1"}

    urls = {u["url"] for u in rel["urls"]}
    assert urls == {"http://evil.example/payload.sh"}


def test_unknown_hash_returns_404(client):
    resp = client.get("/api/artifact/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
    assert resp.status_code == 404


def test_api_returns_json_only_no_file_bytes(client):
    """The route returns JSON metadata, never file bytes."""
    resp = client.get("/api/artifact/" + "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")
    assert resp.status_code == 200
    assert resp.content_type == "application/json"
    body = resp.get_data(as_text=True)
    # Must be valid JSON
    parsed = json.loads(body)
    assert "artifact" in parsed
    assert "relations" in parsed
    # No stored_path should leak raw file content; path is metadata only.
    assert "stored_path" in parsed["artifact"]
    # Confirm no binary content key exists
    assert "content" not in parsed["artifact"]
    assert "data" not in parsed["artifact"]
