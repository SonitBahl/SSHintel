/**
 * SSHintel artifact view.
 * Fetches artifact data from the API and renders summary, sessions,
 * source IPs, sensors, and URLs. All rendering uses textContent/escape
 * to avoid XSS from attacker-controlled data.
 * Never serves file bytes — metadata only.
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

function formatTimestamp(ts) {
    if (!ts) return '—';
    return ts.replace('T', ' ').replace('Z', '').slice(0, 23);
}

function renderRanking(elementId, items) {
    const container = document.getElementById(elementId);
    if (!items || items.length === 0) {
        container.innerHTML = '<div class="empty">None recorded</div>';
        return;
    }
    container.innerHTML = items.map(function(item, i) {
        var value = item.sha256 || item.source_ip || item.sensor_id ||
            item.url || item;
        return '<div class="rank-row">' +
            '<span class="rank-num">' + (i + 1) + '</span>' +
            '<span class="rank-name">' + escapeHtml(value) + '</span>' +
            '<span class="rank-count">' +
                escapeHtml(item.count || item.times_seen || '1') + '</span>' +
        '</div>';
    }).join('');
}

function renderSummary(artifact) {
    document.getElementById('artifact-sha256').textContent =
        escapeHtml(artifact.sha256 || 'unknown');

    var html =
        '<div class="summary-grid">' +
            '<div class="summary-item"><span class="summary-label">SHA256</span>' +
                '<span class="summary-value session-id-full">' +
                escapeHtml(artifact.sha256) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Size</span>' +
                '<span class="summary-value">' +
                (artifact.size != null ? artifact.size + ' bytes' : '—') +
                '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Type</span>' +
                '<span class="summary-value">' +
                escapeHtml(artifact.content_type || '—') + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">First Seen</span>' +
                '<span class="summary-value">' +
                formatTimestamp(artifact.first_seen) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Last Seen</span>' +
                '<span class="summary-value">' +
                formatTimestamp(artifact.last_seen) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Times Seen</span>' +
                '<span class="summary-value">' +
                (artifact.times_seen || 1) + '</span></div>' +
            '<div class="summary-item"><span class="summary-label">Kind</span>' +
                '<span class="summary-value">' +
                escapeHtml(artifact.kind || '—') + '</span></div>' +
        '</div>';

function renderSessions(sessions) {
    var container = document.getElementById('sessions');
    if (!sessions || sessions.length === 0) {
        container.innerHTML = '<div class="empty">None recorded</div>';
        return;
    }
    container.innerHTML = sessions.map(function(s, i) {
        return '<div class="rank-row">' +
            '<span class="rank-num">' + (i + 1) + '</span>' +
            '<span class="rank-name">' +
                '<a href="/session/' + escapeHtml(s.session_id) + '" ' +
                'class="session-link" title="' +
                escapeHtml(s.session_id) + '">' +
                escapeHtml(s.session_id) + '</a>' +
            '</span>' +
            '<span class="rank-count">' +
                escapeHtml(s.source_ip || '—') + '</span>' +
        '</div>';
    }).join('');
}

function renderIps(ips) {
    var container = document.getElementById('ips');
    if (!ips || ips.length === 0) {
        container.innerHTML = '<div class="empty">None recorded</div>';
        return;
    }
    container.innerHTML = ips.map(function(ip, i) {
        return '<div class="rank-row">' +
            '<span class="rank-num">' + (i + 1) + '</span>' +
            '<span class="rank-name">' +
                '<a href="/ip/' + escapeHtml(ip.source_ip) + '" ' +
                'class="session-link" title="' +
                escapeHtml(ip.source_ip) + '">' +
                escapeHtml(ip.source_ip) + '</a>' +
            '</span>' +
            '<span class="rank-count">' +
                escapeHtml(ip.times_seen || '1') + '</span>' +
        '</div>';
    }).join('');
}

function renderSensors(sensors) {
    var container = document.getElementById('sensors');
    if (!sensors || sensors.length === 0) {
        container.innerHTML = '<div class="empty">None recorded</div>';
        return;
    }
    container.innerHTML = sensors.map(function(sensor, i) {
        return '<div class="rank-row">' +
            '<span class="rank-num">' + (i + 1) + '</span>' +
            '<span class="rank-name">' +
                escapeHtml(sensor.sensor_id || '—') + '</span>' +
            '<span class="rank-count">' +
                escapeHtml(sensor.times_seen || '1') + '</span>' +
        '</div>';
    }).join('');
}

function renderUrls(urls) {
    var container = document.getElementById('urls');
    if (!urls || urls.length === 0) {
        container.innerHTML = '<div class="empty">None recorded</div>';
        return;
    }
    container.innerHTML = urls.map(function(url, i) {
        return '<div class="rank-row">' +
            '<span class="rank-num">' + (i + 1) + '</span>' +
            '<span class="rank-name">' +
                escapeHtml(url.url || '—') + '</span>' +
            '<span class="rank-count">' +
                escapeHtml(url.times_seen || '1') + '</span>' +
        '</div>';
    }).join('');
}

// ---- Load artifact from API ----
async function loadArtifact() {
    // Extract sha256 from URL path: /artifact/<sha256>
    var path = window.location.pathname;
    var parts = path.split('/');
    var sha256 = parts[parts.length - 1];
    document.getElementById('artifact-sha256').textContent = escapeHtml(sha256);

    try {
        var resp = await fetch('/api/artifact/' + encodeURIComponent(sha256));
        if (resp.status === 404) {
            document.getElementById('summary-content').innerHTML =
                '<div class="empty">No artifact found for sha256 ' +
                escapeHtml(sha256) + '</div>';
            document.getElementById('artifact-status').textContent =
                'No data for ' + escapeHtml(sha256);
            return;
        }
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        var data = await resp.json();

        var artifact = data.artifact || {};
        var relations = data.relations || {};

        renderSummary(artifact);
        renderRanking('sessions', relations.sessions || []);
        renderRanking('ips', relations.ips || []);
        renderRanking('sensors', relations.sensors || []);
        renderRanking('urls', relations.urls || []);

        document.getElementById('artifact-status').textContent =
            'Artifact loaded · ' + artifact.times_seen + ' time(s) seen';
    } catch (err) {
        console.error('Failed to load artifact:', err);
        document.getElementById('summary-content').innerHTML =
            '<div class="empty">Error loading artifact</div>';
        document.getElementById('artifact-status').textContent =
            'Error loading artifact';
    }
}

loadArtifact();
