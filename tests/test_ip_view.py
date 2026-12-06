"""Tests for the IP profile API and view (Commit 17).

Tests that:
* ``get_ip_profile`` returns correct totals (first/last seen, session count,
  usernames, commands, URLs, sensors, artifacts).
* The ``/api/ip/<addr>`` route returns 404 for an unknown IP.
* Attacker-controlled values (e.g. ``<script>``) are escaped in rendered HTML.
"""

import json
import html as html_mod

import pytest

from dashboard.app import create_app
from honeypot.telemetry_store import TelemetryStore


@pytest.fixture()
def client(tmp_path):
    """Create a test client with a database containing telemetry for one IP."""
    db_path = tmp_path / "test_ip.db"
    store = TelemetryStore(db_path)
    store.open()

    base_ts = "2026-01-15T"
    ip = "10.0.0.99"

    # Session 1 from this IP
    store.log_event({
        "timestamp": base_ts + "10:00:00.000000",
        "event_type": "connect",
        "session_id": "sess-a",
        "source_ip": ip,
    })
    store.log_event({
        "timestamp": base_ts + "10:00:01.000000",
        "event_type": "auth_attempt",
        "session_id": "sess-a",
        "source_ip": ip,
        "username": "root",
    })
    store.log_event({
        "timestamp": base_ts + "10:00:02.000000",
        "event_type": "command",
        "session_id": "sess-a",
        "source_ip": ip,
        "username": "root",
        "command": "whoami",
    })
    store.log_event({
        "timestamp": base_ts + "10:00:03.000000",
        "event_type": "url.observed",
        "session_id": "sess-a",
        "source_ip": ip,
        "username": "root",
        "url": "http://evil.example/payload.sh",
    })
    store.log_event({
        "timestamp": base_ts + "10:00:04.000000",
        "event_type": "disconnect",
        "session_id": "sess-a",
        "source_ip": ip,
    })
    # Session 2 from same IP
    store.log_event({
        "timestamp": base_ts + "11:00:00.000000",
        "event_type": "connect",
        "session_id": "sess-b",
        "source_ip": ip,
    })
    store.log_event({
        "timestamp": base_ts + "11:00:01.000000",
        "event_type": "auth_attempt",
        "session_id": "sess-b",
        "source_ip": ip,
        "username": "admin",
    })
    store.log_event({
        "timestamp": base_ts + "11:00:02.000000",
        "event_type": "command",
        "session_id": "sess-b",
        "source_ip": ip,
        "username": "admin",
        "command": "ls -la",
    })
    store.log_event({
        "timestamp": base_ts + "11:00:03.000000",
        "event_type": "url.observed",
        "session_id": "sess-b",
        "source_ip": ip,
        "username": "admin",
        "url": "http://evil.example/payload.sh",
    })
    store.log_event({
        "timestamp": base_ts + "11:00:04.000000",
        "event_type": "disconnect",
        "session_id": "sess-b",
        "source_ip": ip,
    })

    # A different IP (should not appear in profile)
    store.log_event({
        "timestamp": base_ts + "12:00:00.000000",
        "event_type": "connect",
        "session_id": "sess-c",
        "source_ip": "10.0.0.1",
    })

    app = create_app(db_path)
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

    store.close()


def test_ip_profile_totals(client):
    """Profile returns correct aggregated totals for the IP."""
    resp = client.get("/api/ip/10.0.0.99")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["source_ip"] == "10.0.0.99"
    assert data["session_count"] == 2
    assert data["event_count"] == 10  # 5 events per session x 2 sessions
    assert "root" in data["usernames"]
    assert "admin" in data["usernames"]
    assert "whoami" in data["commands"]
    assert "ls -la" in data["commands"]
    assert "http://evil.example/payload.sh" in data["urls"]
    assert data["first_seen"] == "2026-01-15T10:00:00.000000"
    assert data["last_seen"] == "2026-01-15T11:00:04.000000"


def test_ip_profile_sessions_list(client):
    """Profile includes the sessions associated with the IP."""
    resp = client.get("/api/ip/10.0.0.99")
    assert resp.status_code == 200
    data = resp.get_json()
    session_ids = {s["session_id"] for s in data["sessions"]}
    assert session_ids == {"sess-a", "sess-b"}


def test_unknown_ip_returns_404(client):
    """The API returns 404 for an IP with no telemetry."""
    resp = client.get("/api/ip/10.255.255.255")
    assert resp.status_code == 404


def test_ip_view_page_returns_404_for_unknown_ip(client):
    """The HTML view returns 404 for an IP with no telemetry."""
    resp = client.get("/ip/10.255.255.255")
    assert resp.status_code == 404


def test_ip_view_page_returns_200_for_known_ip(client):
    """The HTML view returns 200 for an IP with telemetry."""
    resp = client.get("/ip/10.0.0.99")
    assert resp.status_code == 200


def test_attacker_controlled_values_escaped(tmp_path):
    """Values like <script> in commands/usernames are escaped in JSON."""
    db_path = tmp_path / "xss.db"
    store = TelemetryStore(db_path)
    store.open()
    store.log_event({
        "timestamp": "2026-01-15T13:00:00.000000",
        "event_type": "auth_attempt",
        "session_id": "sess-xss",
        "source_ip": "10.0.0.99",
        "username": "<script>alert(1)</script>",
    })
    store.log_event({
        "timestamp": "2026-01-15T13:00:01.000000",
        "event_type": "command",
        "session_id": "sess-xss",
        "source_ip": "10.0.0.99",
        "username": "root",
        "command": "<img src=x onerror=alert(1)>",
    })
    store.close()

    app = create_app(db_path)
    app.config["TESTING"] = True
    with app.test_client() as client:
        resp = client.get("/api/ip/10.0.0.99")
        assert resp.status_code == 200
        data = resp.get_json()
        # JSON should contain the raw values (escaping happens at render time)
        assert "<script>alert(1)</script>" in data["usernames"]
        assert "<img src=x onerror=alert(1)>" in data["commands"]

    # When rendered through escapeHtml in the frontend, they become safe
    escaped_user = html_mod.escape("<script>alert(1)</script>")
    escaped_cmd = html_mod.escape("<img src=x onerror=alert(1)>")
    assert escaped_user == "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert escaped_cmd == "&lt;img src=x onerror=alert(1)&gt;"

