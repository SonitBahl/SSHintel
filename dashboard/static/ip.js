/**
 * SSHintel IP profile view.
 * Fetches IP profile data from the API and renders summary, usernames,
 * commands, URLs, artifacts, and sessions. All rendering uses
 * textContent/escape to avoid XSS from attacker-controlled data.
 */

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/\"/g, '&quot;')
        .replace(/'/g, '&#039;');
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

function renderRanking(elementId, items) {
    const container = document.getElementById(elementId);
    if (!items || items.length === 0) {
        container.innerHTML = '<div class="empty">None recorded</div>';
        return;
    }
    container.innerHTML = items.map(function(item, i) {
        var value = item.sha256 || item.url || item.command || item.username || item;
        return '<div class="rank-row">' +
            '<span class="rank-num">' + (i + 1) + '</span>' +
            '<span class="rank-name">' + escapeHtml(value) + '</span>' +
            '<span class="rank-count">' + escapeHtml(item.count || item.times_seen || '1') + '</span>' +
        '</div>';
    }).join('');
}

function renderSummary(profile) {
    document.getElementById('ip-address').textContent = escapeHtml(profile.source_ip || 'unknown');

    var html =
        '<div class="summary-grid">' +
            '<div class="summary-item"><span class="summary-label">Source IP</span>' +
                '<span class="summary-value">' + escapeHtml(profile.source_ip) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">First Seen</span>' +
                '<span class="summary-value">' + formatTimestamp(profile.first_seen) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Last Seen</span>' +
                '<span class="summary-value">' + formatTimestamp(profile.last_seen) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Events</span>' +
                '<span class="summary-value">' + (profile.event_count || 0) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Sessions</span>' +
                '<span class="summary-value">' + (profile.session_count || 0) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Usernames</span>' +
                '<span class="summary-value">' + (profile.usernames && profile.usernames.length ? profile.usernames.length : 0) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Commands</span>' +
                '<span class="summary-value">' + (profile.commands && profile.commands.length ? profile.commands.length : 0) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">URLs</span>' +
                '<span class="summary-value">' + (profile.urls && profile.urls.length ? profile.urls.length : 0) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Sensors</span>' +
                '<span class="summary-value">' + (profile.sensors && profile.sensors.length ? profile.sensors.length : 0) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Artifacts</span>' +
                '<span class="summary-value">' + (profile.artifacts && profile.artifacts.length ? profile.artifacts.length : 0) + '</span></div>' +
        '</div>';
    document.getElementById('summary-content').innerHTML = html;
}

function renderSessions(sessions) {
    var tbody = document.getElementById('sessions-body');
    if (!sessions || sessions.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty">No sessions yet</td></tr>';
        return;
    }
    tbody.innerHTML = sessions.map(function(s) {
        return '<tr>' +
            '<td>' + escapeHtml(s.session_id || '') + '</td>' +
            '<td>' + escapeHtml(s.username || '—') + '</td>' +
            '<td>' + formatTimestamp(s.started_at) + '</td>' +
            '<td>' + formatDuration(s.duration) + '</td>' +
            '<td>' + escapeHtml(s.status || '') + '</td>' +
        '</tr>';
    }).join('');
}

// ---- Load IP profile from API ----
async function loadIpProfile() {
    // Extract IP from URL path: /ip/10.0.0.9
    var path = window.location.pathname;
    var parts = path.split('/');
    var addr = parts[parts.length - 1];
    document.getElementById('ip-address').textContent = escapeHtml(addr);

    try {
        var resp = await fetch('/api/ip/' + encodeURIComponent(addr));
        if (resp.status === 404) {
            document.getElementById('summary-content').innerHTML =
                '<div class="empty">No telemetry found for IP ' + escapeHtml(addr) + '</div>';
            document.getElementById('ip-status').textContent = 'No data for ' + escapeHtml(addr);
            return;
        }
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        var profile = await resp.json();

        renderSummary(profile);
        renderRanking('usernames', profile.usernames || []);
        renderRanking('commands', profile.commands || []);
        renderRanking('urls', profile.urls || []);
        renderRanking('artifacts', profile.artifacts || []);
        renderSessions(profile.sessions || []);

        document.getElementById('ip-status').textContent =
            'Profile loaded · ' + (profile.event_count || 0) + ' events';
    } catch (err) {
        console.error('Failed to load IP profile:', err);
        document.getElementById('summary-content').innerHTML =
            '<div class="empty">Error loading profile</div>';
        document.getElementById('ip-status').textContent = 'Error loading profile';
    }
}

loadIpProfile();

