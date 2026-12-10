"""Tests for related activity / correlation view (Commit 20).

Covers:
* Correct counts for a seeded dataset (previous sessions, shared payloads,
  shared URLs, shared sensors).
* Empty case renders cleanly for a session with no related activity.
* No N+1 query explosion: ``get_related`` uses a bounded number of queries.
"""

import pytest

from honeypot.telemetry_store import TelemetryStore


@pytest.fixture()
def store(tmp_path):
    """Seed a store where session-a shares artifacts/URLs with session-b and
    session-c (both from the same IP 10.0.0.1).

    Expected related activity for session-a:
      * 2 previous sessions from the same IP (session-b, session-c)
      * 1 shared payload (sha-a)
      * 4 shared URLs (u1..u4)
      * 1 shared sensor (sensor-2, from session-c)
    """
    db_path = tmp_path / "test_related.db"
    s = TelemetryStore(db_path=str(db_path))
    s.open()

    ip = "10.0.0.1"

    # session-a (the target): fetches sha-a with 4 URLs
    for i, url in enumerate(["u1", "u2", "u3", "u4"]):
        s.log_artifact_link(
            "sha-a", "session-a", ip, "sensor-1", url,
            "2026-01-01T00:00:{:02d}".format(i),
        )

    # session-b: previous session from same IP, shares all 4 URLs of sha-a
    for i, url in enumerate(["u1", "u2", "u3", "u4"]):
        s.log_artifact_link(
            "sha-a", "session-b", ip, "sensor-1", url,
            "2026-01-02T00:00:{:02d}".format(i),
        )

    # session-c: previous session from same IP, different sensor, shares u1
    s.log_artifact_link(
        "sha-a", "session-c", ip, "sensor-2", "u1",
        "2026-01-03T00:00:00",
    )

    # source_ip detection relies on events table
    for sid in ("session-a", "session-b", "session-c"):
        s.log_event({
            "timestamp": "2026-01-01T00:00:00",
            "event_type": "connect",
            "session_id": sid,
            "source_ip": ip,
        })

    yield s
    s.close()


def test_related_counts(store):
    related = store.get_related("session-a")
    assert related["session_id"] == "session-a"
    assert related["source_ip"] == "10.0.0.1"
    assert related["counts"]["previous_sessions"] == 2
    assert related["counts"]["shared_artifacts"] == 1
    assert related["counts"]["shared_urls"] == 4
    assert related["counts"]["shared_sensors"] == 1


def test_related_previous_sessions(store):
    related = store.get_related("session-a")
    ids = {s["session_id"] for s in related["previous_sessions"]}
    assert ids == {"session-b", "session-c"}
    # The target session itself must not appear.
    assert "session-a" not in ids


def test_related_shared_artifacts(store):
    related = store.get_related("session-a")
    assert len(related["shared_artifacts"]) == 1
    art = related["shared_artifacts"][0]
    assert art["sha256"] == "sha-a"
    assert art["other_sessions"] == 2  # session-b + session-c
    assert art["other_ips"] == 1  # 10.0.0.1


def test_related_shared_urls(store):
    related = store.get_related("session-a")
    urls = {u["url"] for u in related["shared_urls"]}
    assert urls == {"u1", "u2", "u3", "u4"}
    # u1 seen by session-b AND session-c; u2-u4 seen by session-b only.
    times_by_url = {u["url"]: u["times_seen"] for u in related["shared_urls"]}
    assert times_by_url["u1"] == 2
    assert times_by_url["u2"] == 1
    assert times_by_url["u3"] == 1
    assert times_by_url["u4"] == 1


def test_related_shared_sensors(store):
    related = store.get_related("session-a")
    sensors = {s["sensor_id"] for s in related["shared_sensors"]}
    assert sensors == {"sensor-2"}


def test_related_empty_case(tmp_path):
    """A session with no activity returns an empty, clean result."""
    db_path = tmp_path / "empty.db"
    s = TelemetryStore(db_path=str(db_path))
    s.open()
    related = s.get_related("nonexistent-session")
    assert related["session_id"] == "nonexistent-session"
    assert related["source_ip"] is None
    assert related["previous_sessions"] == []
    assert related["shared_artifacts"] == []
    assert related["shared_urls"] == []
    assert related["shared_sensors"] == []
    assert related["counts"] == {
        "previous_sessions": 0,
        "shared_artifacts": 0,
        "shared_urls": 0,
        "shared_sensors": 0,
    }
    s.close()


def test_related_bounded_queries(store):
    """get_related must use a bounded number of queries (no N+1), regardless
    of how many artifacts/URLs the session has."""
    call_count = [0]
    original = store._query_all

    def counting(*args, **kwargs):
        call_count[0] += 1
        return original(*args, **kwargs)

    store._query_all = counting
    store.get_related("session-a")
    # Expected: source_ip(1) + previous(1) + artifacts(1) + shared sessions(1)
    #           + shared URLs(1) + shared sensors(1) = 6 queries total.
    assert call_count[0] <= 10, (
        "Possible N+1 query explosion: %d queries" % call_count[0]
    )
