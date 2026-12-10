/**
 * SSHintel session investigation view.
 * Fetches session data from the API and renders the summary, timeline,
 * and command sequence. All rendering uses textContent/escape to avoid XSS.
 */

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function eventBadge(eventType) {
    var labels = {
        connect: 'Connect',
        auth_attempt: 'Auth Attempt',
        auth_success: 'Auth Success',
        auth_failure: 'Auth Failure',
        command: 'Command',
        disconnect: 'Disconnect',
        connection_rejected: 'Rejected',
        tarpit: 'Tarpit'
    };
    var label = labels[eventType] || escapeHtml(eventType);
    return '<span class="event-badge event-' + escapeHtml(eventType) + '">' + label + '</span>';
}

function formatTimestamp(ts) {
    if (!ts) return '—';
    return ts.replace('T', ' ').replace('Z', '').slice(0, 23);
}

function formatDuration(seconds) {
    if (seconds == null) return '—';
    var s = Number(seconds);
    if (s < 60) return s.toFixed(1) + 's';
    var m = Math.floor(s / 60);
    var rem = (s % 60).toFixed(0);
    return m + 'm ' + rem + 's';
}

function eventDescription(event) {
    switch (event.event_type) {
        case 'connect':
            return escapeHtml(event.source_ip) + ' connected';
        case 'auth_attempt':
            return 'username=' + escapeHtml(event.username);
        case 'auth_success':
            return 'authenticated as ' + escapeHtml(event.username);
        case 'auth_failure':
            return 'authentication failed for ' + escapeHtml(event.username);
        case 'command':
            var cwd = event.cwd ? ' <span class="cwd">cwd=' + escapeHtml(event.cwd) + '</span>' : '';
            return escapeHtml(event.command) + cwd;
        case 'disconnect':
            var reason = event.reason ? ' (' + escapeHtml(event.reason) + ')' : '';
            return 'session closed' + reason;
        case 'connection_rejected':
            return 'connection rejected';
        case 'tarpit':
            return 'tarpit activated';
        default:
            return '';
    }
}

function renderSummary(session) {
    var el = document.getElementById('summary-content');
    var authLabel = session.status || 'unknown';
    var authClass = '';
    if (authLabel === 'success' || authLabel === 'closed') authClass = 'auth-success';
    else if (authLabel === 'failure') authClass = 'auth-failure';

    el.innerHTML =
        '<div class="summary-grid">' +
            '<div class="summary-item"><span class="summary-label">Session ID</span>' +
                '<span class="summary-value session-id-full">' + escapeHtml(session.session_id) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Source IP</span>' +
                '<span class="summary-value">' + escapeHtml(session.source_ip) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Username</span>' +
                '<span class="summary-value">' + escapeHtml(session.username || '—') + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Started</span>' +
                '<span class="summary-value">' + formatTimestamp(session.started_at) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Ended</span>' +
                '<span class="summary-value">' + formatTimestamp(session.ended_at) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Duration</span>' +
                '<span class="summary-value">' + formatDuration(session.duration) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Authentication</span>' +
                '<span class="summary-value ' + authClass + '">' + escapeHtml(authLabel) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Disconnect Reason</span>' +
                '<span class="summary-value">' + escapeHtml(session.disconnect_reason || '—') + '</span></div>' +
        '</div>';
}

function renderTimeline(events) {
    var el = document.getElementById('timeline');
    if (!events || events.length === 0) {
        el.innerHTML = '<div class="empty">No events recorded for this session</div>';
        return;
    }
    el.innerHTML = events.map(function(e) {
        return '<div class="timeline-row">' +
            '<div class="timeline-time">' + formatTimestamp(e.timestamp) + '</div>' +
            '<div class="timeline-content">' +
                '<div class="timeline-event">' + eventBadge(e.event_type) + '</div>' +
                '<div class="timeline-desc">' + eventDescription(e) + '</div>' +
            '</div>' +
        '</div>';
    }).join('');
}

function renderCommandSequence(events) {
    var el = document.getElementById('command-sequence');
    var commands = events.filter(function(e) { return e.event_type === 'command'; });
    if (commands.length === 0) {
        el.innerHTML = '<div class="empty">No commands executed in this session</div>';
        return;
    }
    el.innerHTML = commands.map(function(e) {
        return '<div class="cmd-line">' +
            '<span class="cmd-prompt">$</span> ' +
            '<span class="cmd-text">' + escapeHtml(e.command) + '</span>' +
        '</div>';
    }).join('');
}

async function loadSession() {
    var sessionId = window.location.pathname.split('/').pop();
    try {
        var resp = await fetch('/api/session/' + encodeURIComponent(sessionId));
        if (resp.status === 404) {
            document.getElementById('session-status').textContent = 'Session not found';
            document.getElementById('summary-content').innerHTML = '<div class="empty">Session not found</div>';
            return;
        }
        var data = await resp.json();
        renderSummary(data.session);
        renderTimeline(data.events);
        renderCommandSequence(data.events);
        loadRelated(sessionId);
        document.getElementById('session-status').textContent =
            data.events.length + ' events · session ' + escapeHtml(sessionId);
        // Track the latest event id for incremental polling
        updateLastEventId(data.events);
        // Start live polling if session is still active
        if (isSessionActive(data.events)) {
            startSessionPolling(sessionId);
        }
    } catch (err) {
        console.error('Failed to load session:', err);
        document.getElementById('session-status').textContent = 'Error loading session';
    }
}

// ---- Live polling for active sessions ----
var sessionPollTimer = null;
var sessionLastEventId = 0;
var currentSessionId = null;

function updateLastEventId(events) {
    if (!events || events.length === 0) return;
    for (var i = 0; i < events.length; i++) {
        if (events[i].id && events[i].id > sessionLastEventId) {
            sessionLastEventId = events[i].id;
        }
    }
}

function isSessionActive(events) {
    if (!events || events.length === 0) return false;
    // Session is active if there's no disconnect event
    for (var i = 0; i < events.length; i++) {
        if (events[i].event_type === 'disconnect') return false;
    }
    return true;
}

async function pollSessionEvents() {
    if (!currentSessionId) return;
    try {
        var resp = await fetch('/api/session/' + encodeURIComponent(currentSessionId));
        if (resp.status === 404) return;
        var data = await resp.json();
        var events = data.events || [];
        // Find new events
        var newEvents = [];
        for (var i = 0; i < events.length; i++) {
            if (events[i].id && events[i].id > sessionLastEventId) {
                newEvents.push(events[i]);
            }
        }
        if (newEvents.length > 0) {
            // Append new events to timeline
            appendTimelineEvents(newEvents);
            // Append new commands to sequence
            appendCommandSequence(newEvents);
            // Update last event id
            updateLastEventId(newEvents);
            // Update status
            document.getElementById('session-status').textContent =
                events.length + ' events · session ' + escapeHtml(currentSessionId);
        }
        // If session is now closed, stop polling
        if (!isSessionActive(events)) {
            stopSessionPolling();
            // Update summary with final state
            if (data.session) renderSummary(data.session);
        }
    } catch (err) {
        console.error('Session poll failed:', err);
    }
}

function appendTimelineEvents(events) {
    var el = document.getElementById('timeline');
    var html = events.map(function(e) {
        return '<div class="timeline-row event-new">' +
            '<div class="timeline-time">' + formatTimestamp(e.timestamp) + '</div>' +
            '<div class="timeline-content">' +
                '<div class="timeline-event">' + eventBadge(e.event_type) + '</div>' +
                '<div class="timeline-desc">' + eventDescription(e) + '</div>' +
            '</div>' +
        '</div>';
    }).join('');
    // Remove empty state if present
    var empty = el.querySelector('.empty');
    if (empty) empty.remove();
    el.insertAdjacentHTML('beforeend', html);
}

function appendCommandSequence(events) {
    var el = document.getElementById('command-sequence');
    var commands = events.filter(function(e) { return e.event_type === 'command'; });
    if (commands.length === 0) return;
    var html = commands.map(function(e) {
        return '<div class="cmd-line event-new">' +
            '<span class="cmd-prompt">$</span> ' +
            '<span class="cmd-text">' + escapeHtml(e.command) + '</span>' +
        '</div>';
    }).join('');
    // Remove empty state if present
    var empty = el.querySelector('.empty');
    if (empty) empty.remove();
    el.insertAdjacentHTML('beforeend', html);
}

// ---- Related activity ----

function renderRelated(related) {
    var el = document.getElementById('related-content');
    var counts = related.counts || {};
    var total =
        (counts.previous_sessions || 0) +
        (counts.shared_artifacts || 0) +
        (counts.shared_urls || 0) +
        (counts.shared_sensors || 0);

    if (total === 0) {
        el.innerHTML =
            '<div class="empty">No related activity found for this session.</div>';
        return;
    }

    var html = '<div class="related-summary">';
    html += '<strong>Related activity:</strong> ';
    var bits = [];
    if (counts.previous_sessions) {
        bits.push(counts.previous_sessions + ' previous session' +
            (counts.previous_sessions !== 1 ? 's' : '') +
            ' from the same IP');
    }
    if (counts.shared_artifacts) {
        bits.push(counts.shared_artifacts + ' shared payload' +
            (counts.shared_artifacts !== 1 ? 's' : ''));
    }
    if (counts.shared_urls) {
        bits.push(counts.shared_urls + ' shared URL' +
            (counts.shared_urls !== 1 ? 's' : ''));
    }
    if (counts.shared_sensors) {
        bits.push(counts.shared_sensors + ' shared sensor' +
            (counts.shared_sensors !== 1 ? 's' : ''));
    }
    html += bits.join(', ') + '.';
    html += '</div>';

    // Previous sessions from same IP
    if (related.previous_sessions && related.previous_sessions.length > 0) {
        html += '<div class="related-group">';
        html += '<div class="related-label">Previous sessions (same IP)</div>';
        html += '<div class="related-list">';
        related.previous_sessions.forEach(function(s) {
            html += '<div class="related-item">';
            html += '<a href="/session/' + escapeHtml(s.session_id) + '" ' +
                'class="session-link">' + escapeHtml(s.session_id) + '</a>';
            html += ' <span class="related-meta">(' +
                escapeHtml(s.source_ip || '—') + ' · ' +
                escapeHtml(s.started_at || '') + ')</span>';
            html += '</div>';
        });
        html += '</div>';
        html += '</div>';
    }

    // Shared artifacts
    if (related.shared_artifacts && related.shared_artifacts.length > 0) {
        html += '<div class="related-group">';
        html += '<div class="related-label">Shared payloads</div>';
        html += '<div class="related-list">';
        related.shared_artifacts.forEach(function(a) {
            html += '<div class="related-item">';
            html += '<span class="related-meta">#' +
                escapeHtml((a.other_sessions || 0)) +
                ' sessions · #' + escapeHtml((a.other_ips || 0)) + ' IPs</span>';
            if (a.url) {
                html += ' <span class="related-url">' +
                    escapeHtml(a.url) + '</span>';
            }
            html += '</div>';
        });
        html += '</div>';
        html += '</div>';
    }

    // Shared URLs
    if (related.shared_urls && related.shared_urls.length > 0) {
        html += '<div class="related-group">';
        html += '<div class="related-label">Shared URLs</div>';
        html += '<div class="related-list">';
        related.shared_urls.forEach(function(u) {
            html += '<div class="related-item">';
            html += '<span class="related-meta">#' +
                escapeHtml((u.times_seen || 0)) + ' sessions</span>';
            html += ' <span class="related-url">' +
                escapeHtml(u.url) + '</span>';
            html += '</div>';
        });
        html += '</div>';
        html += '</div>';
    }

    // Shared sensors
    if (related.shared_sensors && related.shared_sensors.length > 0) {
        html += '<div class="related-group">';
        html += '<div class="related-label">Shared sensors</div>';
        html += '<div class="related-list">';
        related.shared_sensors.forEach(function(s) {
            html += '<div class="related-item">';
            html += '<span class="related-meta">#' +
                escapeHtml((s.times_seen || 0)) + ' sessions</span>';
            html += ' <span class="related-url">' +
                escapeHtml(s.sensor_id) + '</span>';
            html += '</div>';
        });
        html += '</div>';
        html += '</div>';
    }

    el.innerHTML = html;
}

async function loadRelated(sessionId) {
    try {
        var resp = await fetch('/api/session/' +
            encodeURIComponent(sessionId) + '/related');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        var related = await resp.json();
        renderRelated(related);
    } catch (err) {
        console.error('Failed to load related activity:', err);
        document.getElementById('related-content').innerHTML =
            '<div class="empty">Error loading related activity</div>';
    }
}

function startSessionPolling(sessionId) {
    currentSessionId = sessionId;
    if (sessionPollTimer) clearInterval(sessionPollTimer);
    sessionPollTimer = setInterval(pollSessionEvents, 2000);
}

function stopSessionPolling() {
    if (sessionPollTimer) {
        clearInterval(sessionPollTimer);
        sessionPollTimer = null;
    }
    currentSessionId = null;
}

loadSession();