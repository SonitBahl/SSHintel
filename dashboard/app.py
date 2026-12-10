"""Local web dashboard for SSHintel security telemetry."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Union

from flask import Flask, abort, jsonify, render_template, request

from honeypot.telemetry_store import TelemetryStore


DEFAULT_DB_PATH = Path(__file__).parent.parent / "data" / "sshintel.db"


def _synthesize_session(events):
    """Build a minimal session summary from events when no finalize record exists."""
    if not events:
        return None
    first = events[0]
    last = events[-1]
    # Find the most common non-empty username
    usernames = [e.get("username") for e in events if e.get("username")]
    username = max(set(usernames), key=usernames.count) if usernames else None
    # Find the most common non-empty source_ip
    ips = [e.get("source_ip") for e in events if e.get("source_ip")]
    source_ip = max(set(ips), key=ips.count) if ips else ""
    # Determine auth result from events (accept both dotted v3 names and
    # flat legacy names for backward compatibility).
    def _is_auth_event(event, kind):
        return (
            event.get("event_type") == kind
            or event.get("legacy_event_type") == kind
        )

    auth_success = any(_is_auth_event(e, "auth.succeeded") or _is_auth_event(e, "auth_success") for e in events)
    auth_failure = any(_is_auth_event(e, "auth.failed") or _is_auth_event(e, "auth_failure") for e in events)
    if auth_success:
        status = "success"
    elif auth_failure:
        status = "failure"
    else:
        status = "unknown"
    return {
        "session_id": first.get("session_id"),
        "source_ip": source_ip,
        "username": username,
        "started_at": first.get("timestamp"),
        "ended_at": last.get("timestamp"),
        "duration": None,
        "status": status,
        "disconnect_reason": None,
    }


def create_app(db_path: Optional[Union[str, os.PathLike]] = None) -> Flask:
    """Create and configure the Flask dashboard application.

    Args:
        db_path: Path to the SQLite telemetry database. If None, uses
            the default location (data/sshintel.db).
    """
    app = Flask(__name__)

    store = TelemetryStore(db_path if db_path else DEFAULT_DB_PATH)
    if store.db_path.exists():
        store.open()

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/session/<session_id>")
    def session_view(session_id):
        if not store.is_open:
            abort(404)
        session = store.get_session(session_id)
        if session is None:
            # Check if there are events for this session
            events = store.get_session_events(session_id, limit=1)
            if not events:
                abort(404)
        return render_template("session.html", session_id=session_id)

    @app.route("/api/session/<session_id>")
    def api_session(session_id):
        if not store.is_open:
            return jsonify({"error": "no_database"}), 404
        session = store.get_session(session_id)
        events = store.get_session_events(session_id)
        if session is None and not events:
            return jsonify({"error": "not_found"}), 404
        # Synthesize a minimal session summary from events if no finalize record
        if session is None:
            session = _synthesize_session(events)
        return jsonify({"session": session, "events": events})

    @app.route("/api/session/<session_id>/related")
    def api_session_related(session_id):
        """Return related activity for a session.

        Includes previous sessions from the same IP, shared artifacts,
        shared URLs, and shared sensors. Used by the "Related activity"
        panel on the session page.
        """
        if not store.is_open:
            return jsonify({"error": "no_database"}), 404
        related = store.get_related(session_id)
        return jsonify(related)

    @app.route("/api/metrics")
    def api_metrics():
        return jsonify({
            "sessions": store.count_sessions(),
            "unique_ips": store.unique_ips(),
            "auth_attempts": store.total_auth_attempts(),
            "auth_successes": store.successful_auths(),
            "auth_failures": store.failed_auth_attempts(),
            "commands": store.total_commands(),
        })

    @app.route("/api/top-commands")
    def api_top_commands():
        limit = request.args.get("limit", 10, type=int)
        return jsonify(store.top_commands(limit=limit))

    @app.route("/api/top-usernames")
    def api_top_usernames():
        limit = request.args.get("limit", 10, type=int)
        return jsonify(store.top_usernames(limit=limit))

    @app.route("/api/top-ips")
    def api_top_ips():
        limit = request.args.get("limit", 10, type=int)
        return jsonify(store.top_source_ips(limit=limit))

    @app.route("/api/recent-events")
    def api_recent_events():
        limit = request.args.get("limit", 50, type=int)
        return jsonify(store.get_recent_events(limit=limit))

    @app.route("/api/recent-sessions")
    def api_recent_sessions():
        limit = request.args.get("limit", 20, type=int)
        return jsonify(store.get_recent_sessions(limit=limit))

    @app.route("/api/activity")
    def api_activity():
        """Return event counts grouped by hour for the activity chart."""
        limit = request.args.get("hours", 24, type=int)
        rows = store.activity_by_hour(hours=limit)
        return jsonify(rows)

    @app.route("/api/events/after/<int:event_id>")
    def api_events_after(event_id):
        """Return events newer than event_id for live dashboard updates.

        This endpoint enables incremental polling: the client passes the
        highest event id it has already seen and receives only newer events.
        Returns at most 100 events per call to avoid overwhelming the client.
        """
        if not store.is_open:
            return jsonify({"error": "no_database", "events": [], "latest_id": 0}), 200
        limit = request.args.get("limit", 100, type=int)
        # Clamp limit to a sane range
        limit = max(1, min(limit, 500))
        events = store.get_events_after(event_id, limit=limit)
        latest_id = store.get_latest_event_id()
        return jsonify({"events": events, "latest_id": latest_id})

    @app.route("/api/ip/<path:addr>")
    def api_ip(addr):
        """Return a profile summary for the given source IP address.

        404s when no telemetry exists for the IP.
        """
        if not store.is_open:
            return jsonify({"error": "no_database"}), 404
        profile = store.get_ip_profile(addr)
        if profile is None:
            return jsonify({"error": "not_found"}), 404
        return jsonify(profile)

    @app.route("/ip/<path:addr>")
    def ip_view(addr):
        if not store.is_open:
            abort(404)
        # Verify the IP has telemetry before rendering
        if store.get_ip_profile(addr) is None:
            abort(404)
        return render_template("ip.html")

    @app.route("/api/artifact/<sha256>")
    def api_artifact(sha256):
        """Return an artifact record plus its related sessions/IPs/sensors/URLs.

        404s when the sha256 is unknown. Never serves file bytes — metadata
        only.
        """
        if not store.is_open:
            return jsonify({"error": "no_database"}), 404
        artifact = store.get_artifact(sha256)
        if artifact is None:
            return jsonify({"error": "not_found"}), 404
        relations = store.get_artifact_relations(sha256)
        return jsonify({"artifact": artifact, "relations": relations})

    @app.route("/artifact/<sha256>")
    def artifact_view(sha256):
        if not store.is_open:
            abort(404)
        if store.get_artifact(sha256) is None:
            abort(404)
        return render_template("artifact.html")

    @app.route("/api/search")
    def api_search():
        """Search events across command, username, source_ip, and url.

        Query parameters:
            q: search string (LIKE across command, username, source_ip, url)
            event_type: filter by event type
            source_ip: filter by source IP
            sensor_id: filter by sensor ID
            time_window: string like '24h', '7d', '30d'
            has_artifact: if 'true', only events linked to an artifact
            limit: max rows returned (clamped to 1..500)

        Returns JSON list of event dicts (with id).
        """
        if not store.is_open:
            return jsonify({"error": "no_database", "events": []}), 200
        q = request.args.get("q", "")
        filters = {}
        if request.args.get("event_type"):
            filters["event_type"] = request.args.get("event_type")
        if request.args.get("source_ip"):
            filters["source_ip"] = request.args.get("source_ip")
        if request.args.get("sensor_id"):
            filters["sensor_id"] = request.args.get("sensor_id")
        if request.args.get("time_window"):
            filters["time_window"] = request.args.get("time_window")
        if request.args.get("has_artifact") == "true":
            filters["has_artifact"] = True
        limit = request.args.get("limit", 50, type=int)
        events = store.search(q, filters=filters, limit=limit)
        return jsonify(events)

    @app.route("/api/events")
    def api_events():
        """Return events matching filters, most recent first.

        Query parameters (same filters as /api/search, without q):
            event_type, source_ip, sensor_id, time_window, has_artifact,
            limit, offset

        Returns JSON list of event dicts (with id).
        """
        if not store.is_open:
            return jsonify({"error": "no_database", "events": []}), 200
        filters = {}
        if request.args.get("event_type"):
            filters["event_type"] = request.args.get("event_type")
        if request.args.get("source_ip"):
            filters["source_ip"] = request.args.get("source_ip")
        if request.args.get("sensor_id"):
            filters["sensor_id"] = request.args.get("sensor_id")
        if request.args.get("time_window"):
            filters["time_window"] = request.args.get("time_window")
        if request.args.get("has_artifact") == "true":
            filters["has_artifact"] = True
        limit = request.args.get("limit", 50, type=int)
        offset = request.args.get("offset", 0, type=int)
        events = store.query_events(filters=filters, limit=limit, offset=offset)
        return jsonify(events)

    return app