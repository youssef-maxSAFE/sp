/**
 * SOC Platform - Main Application
 * Frontend JavaScript for dashboard, incidents, workflows, and integrations
 */

const API_BASE = '/api';
let currentView = 'dashboard';
let charts = {};

// ==================== Initialization ====================

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initCharts();
    loadDashboardData();
    initEventListeners();
    startAutoRefresh();
});

function initNavigation() {
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            const view = item.dataset.view;
            if (view) switchView(view);
        });
    });

    // Handle browser back/forward
    window.addEventListener('hashchange', () => {
        const view = location.hash.slice(1) || 'dashboard';
        switchView(view, false);
    });
}

function switchView(view, updateHash = true) {
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

    document.getElementById(`view-${view}`)?.classList.add('active');
    document.querySelector(`.nav-item[data-view="${view}"]`)?.classList.add('active');

    if (updateHash) location.hash = view;
    currentView = view;

    // Load view-specific data
    switch (view) {
        case 'dashboard': loadDashboardData(); break;
        case 'incidents': loadIncidents(); break;
        case 'playbooks': loadPlaybooks(); break;
        case 'integrations': loadIntegrations(); break;
        case 'threat-intel': loadThreatIntel(); break;
        case 'assets': loadAssets(); break;
        case 'kpis': loadKPIs(); break;
        case 'mitre': loadMitreMatrix(); break;
        case 'raci': loadRaci(); break;
    }
}

function initEventListeners() {
    // Filter changes
    document.getElementById('filter-severity')?.addEventListener('change', loadIncidents);
    document.getElementById('filter-status')?.addEventListener('change', loadIncidents);
    document.getElementById('dashboard-timeframe')?.addEventListener('change', loadDashboardData);

    // Global search
    document.getElementById('global-search')?.addEventListener('keyup', debounce(globalSearch, 300));
}

// ==================== API Helpers ====================

async function api(endpoint, method = 'GET', data = null) {
    const options = {
        method,
        headers: { 'Content-Type': 'application/json' }
    };
    if (data) options.body = JSON.stringify(data);

    try {
        const response = await fetch(`${API_BASE}${endpoint}`, options);
        return await response.json();
    } catch (error) {
        console.error('API Error:', error);
        showNotification('API Error: ' + error.message, 'error');
        throw error;
    }
}

// ==================== Dashboard ====================

async function loadDashboardData() {
    try {
        const stats = await api('/dashboard/stats');
        updateDashboardStats(stats);
        updateCharts(stats);
        loadRecentIncidents();
        loadIntegrationHealth();
    } catch (error) {
        console.error('Failed to load dashboard:', error);
    }
}

function updateDashboardStats(stats) {
    // Severity counts
    const bySeverity = {};
    (stats.by_severity || []).forEach(s => bySeverity[s.severity] = s.count);
    
    document.getElementById('stat-critical').textContent = bySeverity.critical || 0;
    document.getElementById('stat-high').textContent = bySeverity.high || 0;

    // Metrics
    const metrics = stats.metrics || {};
    document.getElementById('stat-mttr').textContent = Math.round(metrics.mttr || 0);

    // SLA Compliance
    const sla = stats.sla || {};
    const slaRate = sla.total ? Math.round((sla.compliant / sla.total) * 100) : 0;
    document.getElementById('stat-sla').textContent = slaRate + '%';

    // Update incident count badge
    const openCount = (stats.by_status || [])
        .filter(s => !['closed', 'false_positive'].includes(s.status))
        .reduce((sum, s) => sum + parseInt(s.count), 0);
    document.getElementById('incident-count').textContent = openCount;
}

async function loadRecentIncidents() {
    const data = await api('/incidents?per_page=5');
    const tbody = document.getElementById('recent-incidents-table');
    
    if (!data.data?.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="loading">No incidents found</td></tr>';
        return;
    }

    tbody.innerHTML = data.data.map(inc => `
        <tr onclick="viewIncident(${inc.id})" style="cursor:pointer">
            <td><code>${inc.incident_number}</code></td>
            <td>${escapeHtml(inc.title.substring(0, 40))}${inc.title.length > 40 ? '...' : ''}</td>
            <td><span class="badge-severity ${inc.severity}">${inc.severity}</span></td>
            <td><span class="badge-status ${inc.status}">${formatStatus(inc.status)}</span></td>
            <td>${inc.assigned_name || '<span style="color:var(--text-muted)">Unassigned</span>'}</td>
            <td><span class="sla-indicator ${inc.sla_breach ? 'breached' : 'on_track'}">
                <i class="fas fa-${inc.sla_breach ? 'exclamation-circle' : 'check-circle'}"></i>
            </span></td>
        </tr>
    `).join('');
}

async function loadIntegrationHealth() {
    const integrations = await api('/integrations');
    const container = document.getElementById('integration-health');
    
    container.innerHTML = integrations.map(int => `
        <div class="health-item">
            <span class="health-dot ${int.health_status || 'unknown'}"></span>
            <div class="health-info">
                <span class="health-name">${escapeHtml(int.name)}</span>
                <span class="health-type">${int.type.toUpperCase()}</span>
            </div>
        </div>
    `).join('');
}

// ==================== Charts ====================

function initCharts() {
    const trendCtx = document.getElementById('trend-chart')?.getContext('2d');
    const categoryCtx = document.getElementById('category-chart')?.getContext('2d');

    if (trendCtx) {
        charts.trend = new Chart(trendCtx, {
            type: 'line',
            data: { labels: [], datasets: [] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#64748b' } },
                    y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#64748b' } }
                }
            }
        });
    }

    if (categoryCtx) {
        charts.category = new Chart(categoryCtx, {
            type: 'doughnut',
            data: { labels: [], datasets: [] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'right', labels: { color: '#94a3b8', boxWidth: 12 } }
                }
            }
        });
    }
}

function updateCharts(stats) {
    // Trend chart
    if (charts.trend && stats.trend) {
        charts.trend.data.labels = stats.trend.map(t => formatDate(t.date));
        charts.trend.data.datasets = [{
            label: 'Incidents',
            data: stats.trend.map(t => t.count),
            borderColor: '#3b82f6',
            backgroundColor: 'rgba(59, 130, 246, 0.1)',
            fill: true,
            tension: 0.4
        }];
        charts.trend.update();
    }

    // Category chart
    if (charts.category && stats.by_category) {
        const colors = ['#3b82f6', '#8b5cf6', '#06b6d4', '#10b981', '#f59e0b', '#ef4444', '#ec4899'];
        charts.category.data.labels = stats.by_category.map(c => c.category);
        charts.category.data.datasets = [{
            data: stats.by_category.map(c => c.count),
            backgroundColor: colors.slice(0, stats.by_category.length),
            borderWidth: 0
        }];
        charts.category.update();
    }
}

// ==================== Incidents ====================

async function loadIncidents(page = 1) {
    const severity = document.getElementById('filter-severity')?.value || '';
    const status = document.getElementById('filter-status')?.value || '';
    
    const params = new URLSearchParams({ page, per_page: 15 });
    if (severity) params.append('severity', severity);
    if (status) params.append('status', status);

    const data = await api(`/incidents?${params}`);
    renderIncidentsTable(data);
    renderPagination(data, loadIncidents);
}

function renderIncidentsTable(data) {
    const tbody = document.querySelector('#incidents-table tbody');
    
    if (!data.data?.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="loading">No incidents found</td></tr>';
        return;
    }

    tbody.innerHTML = data.data.map(inc => `
        <tr>
            <td><code>${inc.incident_number}</code></td>
            <td>${escapeHtml(inc.title)}</td>
            <td>${escapeHtml(inc.category || '-')}</td>
            <td><span class="badge-severity ${inc.severity}">${inc.severity}</span></td>
            <td><span class="badge-status ${inc.status}">${formatStatus(inc.status)}</span></td>
            <td>${inc.assigned_name || '-'}</td>
            <td>${formatDateTime(inc.created_at)}</td>
            <td>
                <span class="sla-indicator ${inc.sla_breach ? 'breached' : 'on_track'}">
                    <i class="fas fa-${inc.sla_breach ? 'times-circle' : 'check-circle'}"></i>
                    ${inc.sla_breach ? 'Breached' : 'OK'}
                </span>
            </td>
            <td>
                <button class="btn btn-sm btn-secondary" onclick="viewIncident(${inc.id})">
                    <i class="fas fa-eye"></i>
                </button>
            </td>
        </tr>
    `).join('');
}

async function viewIncident(id) {
    const incident = await api(`/incidents/${id}`);
    // Show incident detail modal or panel
    console.log('View incident:', incident);
    showNotification(`Viewing incident ${incident.incident_number}`, 'info');
}

async function submitIncident() {
    const form = document.getElementById('new-incident-form');
    const formData = new FormData(form);
    const data = Object.fromEntries(formData);

    try {
        const result = await api('/incidents', 'POST', data);
        showNotification(`Incident ${result.incident_number} created successfully`, 'success');
        closeModal();
        loadIncidents();
    } catch (error) {
        showNotification('Failed to create incident', 'error');
    }
}

// ==================== Playbooks ====================

async function loadPlaybooks() {
    const playbooks = await api('/playbooks');
    const grid = document.getElementById('playbooks-grid');

    grid.innerHTML = playbooks.map(pb => `
        <div class="playbook-card" onclick="viewPlaybook(${pb.id})">
            <div class="playbook-header">
                <div class="integration-icon">
                    <i class="fas fa-book"></i>
                </div>
                <div class="integration-info">
                    <h4>${escapeHtml(pb.name)}</h4>
                    <p>${escapeHtml(pb.category || 'General')}</p>
                </div>
            </div>
            <p style="color: var(--text-muted); font-size: 0.85rem; margin-bottom: 1rem;">
                ${escapeHtml(pb.description?.substring(0, 100) || 'No description')}...
            </p>
            <div class="playbook-status ${pb.status}">
                <i class="fas fa-circle" style="font-size: 0.5rem;"></i>
                ${pb.status.charAt(0).toUpperCase() + pb.status.slice(1)}
            </div>
        </div>
    `).join('') || '<p style="color: var(--text-muted);">No playbooks configured yet.</p>';
}

function viewPlaybook(id) {
    console.log('View playbook:', id);
}

// ==================== Integrations ====================

async function loadIntegrations() {
    const integrations = await api('/integrations');
    const grid = document.getElementById('integrations-grid');

    const typeIcons = {
        siem: 'chart-line',
        edr: 'shield-virus',
        ndr: 'network-wired',
        soar: 'robot',
        firewall: 'fire',
        threat_intel: 'skull-crossbones'
    };

    grid.innerHTML = integrations.map(int => `
        <div class="integration-card">
            <div class="integration-header">
                <div class="integration-icon ${int.type}">
                    <i class="fas fa-${typeIcons[int.type] || 'plug'}"></i>
                </div>
                <div class="integration-info">
                    <h4>${escapeHtml(int.name)}</h4>
                    <p>${int.type.toUpperCase()} ${int.vendor ? '- ' + int.vendor : ''}</p>
                </div>
            </div>
            <div class="integration-status ${int.health_status || 'unknown'}">
                <i class="fas fa-circle" style="font-size: 0.5rem;"></i>
                ${(int.health_status || 'Unknown').charAt(0).toUpperCase() + (int.health_status || 'unknown').slice(1)}
            </div>
            <div style="margin-top: 1rem; display: flex; gap: 0.5rem;">
                <button class="btn btn-sm btn-secondary" onclick="testIntegration(${int.id})">
                    <i class="fas fa-vial"></i> Test
                </button>
                <button class="btn btn-sm btn-secondary" onclick="configureIntegration(${int.id})">
                    <i class="fas fa-cog"></i>
                </button>
            </div>
        </div>
    `).join('') || '<p style="color: var(--text-muted);">No integrations configured yet.</p>';
}

async function testIntegration(id) {
    showNotification('Testing integration...', 'info');
    try {
        const result = await api(`/integrations/${id}/test`, 'POST');
        showNotification(`Integration status: ${result.status}`, result.success ? 'success' : 'error');
        loadIntegrations();
    } catch (error) {
        showNotification('Integration test failed', 'error');
    }
}

async function submitIntegration() {
    const form = document.getElementById('new-integration-form');
    const formData = new FormData(form);
    const data = Object.fromEntries(formData);

    try {
        await api('/integrations', 'POST', data);
        showNotification('Integration added successfully', 'success');
        closeModal();
        loadIntegrations();
    } catch (error) {
        showNotification('Failed to add integration', 'error');
    }
}

// ==================== Threat Intel ====================

async function loadThreatIntel() {
    const data = await api('/threat-intel');
    const tbody = document.querySelector('#threat-intel-table tbody');

    if (!data?.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="loading">No IOCs found</td></tr>';
        return;
    }

    tbody.innerHTML = data.map(ioc => `
        <tr>
            <td><span class="badge-status">${ioc.ioc_type}</span></td>
            <td><code style="word-break: break-all;">${escapeHtml(ioc.ioc_value)}</code></td>
            <td>${escapeHtml(ioc.threat_type || '-')}</td>
            <td><span class="badge-severity ${ioc.confidence}">${ioc.confidence}</span></td>
            <td><span class="badge-severity ${ioc.severity}">${ioc.severity}</span></td>
            <td>${escapeHtml(ioc.source || '-')}</td>
            <td>${formatDateTime(ioc.last_seen)}</td>
        </tr>
    `).join('');
}

async function lookupIoc() {
    const type = document.getElementById('ioc-type').value;
    const value = document.getElementById('ioc-value').value;

    if (!value) {
        showNotification('Please enter an IOC value', 'warning');
        return;
    }

    showNotification('Looking up IOC...', 'info');
    try {
        const result = await api('/threat-intel/lookup', 'POST', { type, value });
        console.log('IOC Lookup result:', result);
        showNotification('Lookup complete - check console for results', 'success');
    } catch (error) {
        showNotification('IOC lookup failed', 'error');
    }
}

// ==================== Assets ====================

async function loadAssets() {
    const data = await api('/assets');
    const tbody = document.querySelector('#assets-table tbody');

    if (!data?.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="loading">No assets found</td></tr>';
        return;
    }

    tbody.innerHTML = data.map(asset => `
        <tr>
            <td><code>${escapeHtml(asset.asset_id)}</code></td>
            <td>${escapeHtml(asset.hostname || '-')}</td>
            <td>${escapeHtml(asset.ip_address || '-')}</td>
            <td>${asset.asset_type}</td>
            <td><span class="badge-severity ${asset.criticality}">${asset.criticality}</span></td>
            <td>${escapeHtml(asset.owner || '-')}</td>
            <td>${asset.is_monitored ? '<i class="fas fa-check" style="color: var(--accent-success);"></i>' : '<i class="fas fa-times" style="color: var(--text-muted);"></i>'}</td>
        </tr>
    `).join('');
}

// ==================== KPIs ====================

async function loadKPIs() {
    const kpis = await api('/kpis');
    const container = document.getElementById('kpi-cards');

    container.innerHTML = kpis.map(kpi => {
        const value = Math.random() * (kpi.target_value || 100); // Mock value
        const progress = kpi.target_value ? (value / kpi.target_value) * 100 : 50;
        const status = progress > 90 ? 'good' : progress > 70 ? 'warning' : 'danger';

        return `
            <div class="kpi-card">
                <div class="kpi-header">
                    <span class="kpi-name">${escapeHtml(kpi.name)}</span>
                    <span class="kpi-target">Target: ${kpi.target_value || '-'} ${kpi.unit || ''}</span>
                </div>
                <div class="kpi-value">${Math.round(value)} <small style="font-size: 0.5em;">${kpi.unit || ''}</small></div>
                <div class="kpi-progress">
                    <div class="kpi-progress-bar ${status}" style="width: ${Math.min(progress, 100)}%"></div>
                </div>
            </div>
        `;
    }).join('');
}

// ==================== MITRE ATT&CK ====================

async function loadMitreMatrix() {
    const tactics = await api('/mitre/tactics');
    const layer = await api('/mitre/navigator-layer');
    
    const container = document.getElementById('mitre-matrix');
    const techniquesByTactic = {};

    // Group techniques by tactic
    layer.techniques?.forEach(t => {
        const tacticId = getTacticForTechnique(t.techniqueID);
        if (!techniquesByTactic[tacticId]) techniquesByTactic[tacticId] = [];
        techniquesByTactic[tacticId].push(t);
    });

    let html = '<div class="tactics-grid">';
    
    Object.entries(tactics).forEach(([id, tactic]) => {
        const techniques = techniquesByTactic[id] || [];
        const count = techniques.length;
        const maxScore = Math.max(...techniques.map(t => t.score), 0);
        
        html += `
            <div class="tactic-column">
                <div class="tactic-header" style="border-color: ${getHeatColor(maxScore)}">
                    <span class="tactic-name">${tactic.name}</span>
                    <span class="tactic-count">${count}</span>
                </div>
                <div class="techniques-list">
                    ${techniques.map(t => `
                        <div class="technique-item" style="background: ${t.color}20; border-left: 3px solid ${t.color}">
                            <span class="technique-id">${t.techniqueID}</span>
                            <span class="technique-score">${Math.round(t.score)}%</span>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;
    });
    
    html += '</div>';
    container.innerHTML = html;

    // Load top techniques
    const topTechniques = layer.techniques?.sort((a, b) => b.score - a.score).slice(0, 10) || [];
    document.getElementById('top-techniques').innerHTML = topTechniques.map(t => `
        <div class="technique-row">
            <span class="technique-id">${t.techniqueID}</span>
            <div class="technique-bar-container">
                <div class="technique-bar" style="width: ${t.score}%; background: ${t.color}"></div>
            </div>
            <span class="technique-count">${t.comment}</span>
        </div>
    `).join('') || '<p style="color: var(--text-muted)">No techniques detected in the last 30 days</p>';
}

function getTacticForTechnique(techniqueId) {
    const mappings = {
        'T1566': 'TA0001', 'T1110': 'TA0006', 'T1078': 'TA0001',
        'T1059': 'TA0002', 'T1021': 'TA0008', 'T1041': 'TA0010',
        'T1046': 'TA0007', 'T1486': 'TA0040', 'T1071': 'TA0011',
    };
    const baseId = techniqueId.split('.')[0];
    return mappings[baseId] || 'TA0002';
}

function getHeatColor(score) {
    if (score >= 75) return '#dc2626';
    if (score >= 50) return '#ea580c';
    if (score >= 25) return '#eab308';
    return '#22c55e';
}

async function exportMitreLayer() {
    const layer = await api('/mitre/navigator-layer');
    const blob = new Blob([JSON.stringify(layer, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mitre-attack-layer.json';
    a.click();
    URL.revokeObjectURL(url);
    showNotification('Navigator layer exported', 'success');
}

// ==================== Reports ====================

async function generateMonthlyReport() {
    const now = new Date();
    const year = now.getFullYear();
    const month = now.getMonth() + 1;
    
    showNotification('Generating report...', 'info');
    try {
        const result = await api(`/reports/monthly/${year}/${month}`);
        showNotification('Report generated successfully', 'success');
        window.open(result.url, '_blank');
    } catch (error) {
        showNotification('Failed to generate report', 'error');
    }
}

async function generateIncidentReport(incidentId) {
    showNotification('Generating incident report...', 'info');
    try {
        const result = await api(`/reports/incident/${incidentId}`);
        showNotification('Report generated', 'success');
        window.open(result.url, '_blank');
    } catch (error) {
        showNotification('Failed to generate report', 'error');
    }
}

// ==================== RACI ====================

async function loadRaci() {
    const data = await api('/raci');
    const tbody = document.querySelector('#raci-table tbody');

    if (!data?.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="loading">No RACI data found</td></tr>';
        return;
    }

    tbody.innerHTML = data.map(row => `
        <tr>
            <td>${escapeHtml(row.activity)}</td>
            <td class="raci-cell ${row.soc_manager}">${row.soc_manager}</td>
            <td class="raci-cell ${row.analyst_t1}">${row.analyst_t1}</td>
            <td class="raci-cell ${row.analyst_t2}">${row.analyst_t2}</td>
            <td class="raci-cell ${row.analyst_t3}">${row.analyst_t3}</td>
            <td class="raci-cell ${row.rssi}">${row.rssi}</td>
            <td class="raci-cell ${row.point_of_contact}">${row.point_of_contact}</td>
            <td class="raci-cell ${row.it_operations}">${row.it_operations}</td>
        </tr>
    `).join('');
}

// ==================== UI Helpers ====================

function showModal(modalId) {
    document.getElementById('modal-overlay').classList.add('active');
    document.getElementById(`modal-${modalId}`).classList.add('active');
}

function closeModal() {
    document.querySelectorAll('.modal-overlay, .modal').forEach(el => el.classList.remove('active'));
}

function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
}

function toggleNotifications() {
    document.getElementById('notification-panel').classList.toggle('active');
}

function showNotification(message, type = 'info') {
    // Simple notification - could be enhanced with a toast library
    console.log(`[${type.toUpperCase()}] ${message}`);
}

function refreshData() {
    switch (currentView) {
        case 'dashboard': loadDashboardData(); break;
        case 'incidents': loadIncidents(); break;
        default: switchView(currentView);
    }
    showNotification('Data refreshed', 'success');
}

function renderPagination(data, loadFunction) {
    const container = document.getElementById('incidents-pagination');
    if (!container) return;

    const { page, total_pages } = data;
    let html = '';

    html += `<button ${page <= 1 ? 'disabled' : ''} onclick="${loadFunction.name}(${page - 1})">Prev</button>`;
    
    for (let i = 1; i <= total_pages; i++) {
        if (i === 1 || i === total_pages || (i >= page - 2 && i <= page + 2)) {
            html += `<button class="${i === page ? 'active' : ''}" onclick="${loadFunction.name}(${i})">${i}</button>`;
        } else if (i === page - 3 || i === page + 3) {
            html += `<button disabled>...</button>`;
        }
    }

    html += `<button ${page >= total_pages ? 'disabled' : ''} onclick="${loadFunction.name}(${page + 1})">Next</button>`;

    container.innerHTML = html;
}

function globalSearch(event) {
    const query = event.target.value.trim();
    if (query.length < 2) return;
    console.log('Global search:', query);
    // Implement global search
}

function startAutoRefresh() {
    setInterval(() => {
        if (currentView === 'dashboard') {
            loadDashboardData();
        }
    }, 60000); // Refresh every minute
}

// ==================== Utilities ====================

function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        clearTimeout(timeout);
        timeout = setTimeout(() => func.apply(this, args), wait);
    };
}

function escapeHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function formatStatus(status) {
    return status?.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()) || '-';
}

function formatDate(dateStr) {
    if (!dateStr) return '-';
    return new Date(dateStr).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

function formatDateTime(dateStr) {
    if (!dateStr) return '-';
    return new Date(dateStr).toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

// Integration type options
function showIntegrationOptions() {
    const type = document.getElementById('integration-type').value;
    const vendorContainer = document.getElementById('integration-vendor-options');
    const vendorSelect = document.getElementById('integration-vendor');

    const vendors = {
        siem: ['LogPoint', 'Splunk', 'Elastic SIEM', 'IBM QRadar'],
        edr: ['CrowdStrike Falcon', 'SentinelOne', 'Microsoft Defender', 'Symantec ATP'],
        ndr: ['Darktrace', 'Vectra AI', 'ExtraHop Reveal(x)'],
        soar: ['Palo Alto XSOAR', 'Splunk SOAR', 'Swimlane'],
        firewall: ['Palo Alto NGFW', 'FortiGate', 'Cisco ASA'],
        threat_intel: ['VirusTotal', 'AlienVault OTX', 'IBM X-Force', 'MISP']
    };

    if (vendors[type]) {
        vendorSelect.innerHTML = vendors[type].map(v => `<option value="${v.toLowerCase().replace(/\s/g, '_')}">${v}</option>`).join('');
        vendorContainer.style.display = 'block';
    } else {
        vendorContainer.style.display = 'none';
    }
}
