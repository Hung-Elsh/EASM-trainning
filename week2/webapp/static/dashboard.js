// Plain JS dashboard. All API data is inserted via textContent / createElement only
// (scan results are untrusted); never build HTML strings here.
'use strict';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
let allFindings = [];
const charts = [];

function $(id) { return document.getElementById(id); }

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

async function getJSON(url) {
  const resp = await fetch(url, { headers: { Accept: 'application/json' } });
  let body = null;
  try { body = await resp.json(); } catch (e) { /* non-JSON body */ }
  if (!resp.ok) {
    throw new Error((body && body.error) || ('Request failed: ' + url + ' (' + resp.status + ')'));
  }
  return body;
}

function showError(message) {
  const banner = $('error-banner');
  banner.textContent = message;
  banner.hidden = false;
  $('content').hidden = true;
}

// ---- header and tiles ----

function renderTiles(summary, score) {
  $('last-scan').textContent = summary.generated_at || '-';
  $('tile-score').textContent = score.score;
  $('tile-hosts').textContent = summary.hosts;
  $('tile-services').textContent = summary.services;
  $('tile-critical').textContent = summary.by_severity.critical || 0;
  $('tile-high').textContent = summary.by_severity.high || 0;
}

// ---- charts ----

function barChart(canvasId, labels, values, colors, valueTitle) {
  const text = cssVar('--text-2');
  const grid = cssVar('--grid');
  const chart = new Chart($(canvasId), {
    type: 'bar',
    data: { labels, datasets: [{ data: values, backgroundColor: colors, borderRadius: 4, maxBarThickness: 22 }] },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { beginAtZero: true, title: { display: true, text: valueTitle, color: text }, ticks: { color: text, precision: 0 }, grid: { color: grid } },
        y: { ticks: { color: text }, grid: { display: false } },
      },
    },
  });
  charts.push(chart);
}

function renderCharts(summary) {
  // severity: fixed order, one hue stepped by severity
  barChart('chart-severity', SEVERITIES, SEVERITIES.map(s => summary.by_severity[s] || 0),
    SEVERITIES.map(s => cssVar('--sev-' + s)), 'Findings');

  const services = summary.top_services || [];
  barChart('chart-services', services.map(s => s.name || '(unknown)'), services.map(s => s.count),
    cssVar('--bar'), 'Open ports');

  const ports = summary.riskiest_ports || [];
  barChart('chart-ports', ports.map(p => p.ip + ':' + p.port + '/' + p.protocol), ports.map(p => p.penalty),
    cssVar('--bar'), 'Penalty');
}

// ---- findings table ----

function severityBadge(severity) {
  const known = SEVERITIES.includes(severity) ? severity : 'info';
  return el('span', severity, 'badge badge-' + known);
}

function findingRow(f) {
  const tr = document.createElement('tr');
  const sev = document.createElement('td');
  sev.appendChild(severityBadge(f.severity));
  tr.appendChild(sev);
  tr.appendChild(el('td', f.port + '/' + f.protocol, 'nowrap'));
  tr.appendChild(el('td', f.title));
  tr.appendChild(el('td', f.evidence, 'evidence'));
  tr.appendChild(el('td', f.confidence, 'nowrap'));
  tr.appendChild(el('td', f.remediation));
  tr.appendChild(runbookCell(f.runbook));
  return tr;
}

// Only a same-site /runbooks/ path becomes a link; anything else is shown as "none".
function runbookCell(link) {
  const td = el('td', null, 'nowrap');
  if (typeof link === 'string' && link.startsWith('/runbooks/')) {
    const a = el('a', 'Open', 'runbook-link');
    a.href = link;
    a.target = '_blank';
    a.rel = 'noopener';
    td.appendChild(a);
  } else {
    td.appendChild(el('span', 'none', 'muted'));
  }
  return td;
}

function renderFindings() {
  const sev = $('filter-severity').value;
  const conf = $('filter-confidence').value;
  const rows = allFindings.filter(f => (!sev || f.severity === sev) && (!conf || f.confidence === conf));
  const body = document.querySelector('#findings-table tbody');
  body.replaceChildren(...rows.map(findingRow));
  $('findings-count').textContent = '(' + rows.length + ' of ' + allFindings.length + ')';
}

// ---- hosts ----

function servicesTable(services) {
  const table = document.createElement('table');
  const head = document.createElement('tr');
  ['Port', 'State', 'Service', 'Product', 'Version'].forEach(h => head.appendChild(el('th', h)));
  const thead = document.createElement('thead');
  thead.appendChild(head);
  const tbody = document.createElement('tbody');
  services.forEach(s => {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', s.port + '/' + s.protocol, 'nowrap'));
    tr.appendChild(el('td', s.state));
    tr.appendChild(el('td', s.name));
    tr.appendChild(el('td', s.product));
    tr.appendChild(el('td', s.version));
    tbody.appendChild(tr);
  });
  table.append(thead, tbody);
  return table;
}

function hostBlock(asset, hostScore) {
  const box = el('div', null, 'host card');
  let title = asset.ip;
  if (hostScore) title += '  (score ' + hostScore.score + ', ' + hostScore.findings + ' findings)';
  box.appendChild(el('h3', title));
  const names = el('ul', null, 'names');
  (asset.names || []).forEach(n => names.appendChild(el('li', n)));
  box.appendChild(names);
  const wrap = el('div', null, 'table-scroll hosts-scroll');
  wrap.appendChild(servicesTable(asset.services || []));
  box.appendChild(wrap);
  return box;
}

function renderHosts(assets, score) {
  const byIp = {};
  (score.hosts || []).forEach(h => { byIp[h.ip] = h; });
  $('hosts').replaceChildren(...assets.map(a => hostBlock(a, byIp[a.ip])));
}

// ---- monitor (week 4 history) ----
// Loaded on its own: no history yet must not break the week 2 panels above.

const SERIES_SLOTS = 8;

function shortTime(iso) {
  // "2026-12-09T03:00:00+00:00" -> "2026-12-09 03:00"
  return String(iso).replace('T', ' ').slice(0, 16);
}

function seriesColor(index) {
  // fixed order by sorted IP, never cycled: the lab /29 has at most 6 hosts
  return cssVar('--series-' + (Math.min(index, SERIES_SLOTS - 1) + 1));
}

function changeItem(kind, text) {
  const li = document.createElement('li');
  li.append(el('span', kind, 'kind'), el('span', text));
  return li;
}

function renderNewAssets(changes) {
  const box = $('new-assets');
  if (changes.baseline_only) {
    box.replaceChildren(el('p', 'First run (' + shortTime(changes.current) +
      '): this is the baseline, nothing to compare yet.', 'muted'));
    return;
  }
  const items = [];
  (changes.hosts.new || []).forEach(ip => items.push(changeItem('new host', ip)));
  (changes.names.new || []).forEach(n => items.push(changeItem('new name', n.name + ' → ' + n.ip)));
  (changes.names.moved || []).forEach(n => items.push(changeItem('moved name', n.name + ': ' + n.from + ' → ' + n.to)));
  (changes.hosts.unreachable || []).forEach(ip => items.push(changeItem('unreachable', ip)));
  if (!items.length) {
    box.replaceChildren(el('p', 'No new or moved assets in the latest run.', 'muted'));
    return;
  }
  const list = el('ul', null, 'change-list');
  list.append(...items);
  box.replaceChildren(list);
}

function renderHostScores(latest, statusOf) {
  // Only measured hosts get a bar: a bar of 0 or 100 for an unknown host would be a lie.
  const measured = Object.entries(latest.hosts).filter(([, s]) => s !== null).sort((a, b) => a[1] - b[1]);
  const unknown = Object.entries(latest.hosts).filter(([, s]) => s === null).map(([ip]) => ip);
  const text = cssVar('--text-2');
  charts.push(new Chart($('chart-host-score'), {
    type: 'bar',
    data: { labels: measured.map(([ip]) => ip),
            datasets: [{ label: 'Score', data: measured.map(([, s]) => s), backgroundColor: cssVar('--bar'),
                         borderRadius: 4, maxBarThickness: 22 }] },
    options: {
      indexAxis: 'y', responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { min: 0, max: 100, title: { display: true, text: 'Score (worst first)', color: text },
             ticks: { color: text }, grid: { color: cssVar('--grid') } },
        y: { ticks: { color: text }, grid: { display: false } },
      },
    },
  }));
  const note = $('host-unmeasured');
  note.hidden = unknown.length === 0;
  note.textContent = 'Not measured in this run: ' +
    unknown.map(ip => ip + ' (' + statusOf(ip, -1) + ')').join(', ');
}

function renderTrend(points, hosts, statusOf) {
  const labels = points.map(p => shortTime(p.generated_at));
  const text = cssVar('--text-2');
  const datasets = [{
    label: 'Total', data: points.map(p => p.total), borderColor: text, backgroundColor: text,
    borderDash: [6, 4], borderWidth: 2, pointRadius: 4, spanGaps: false, clip: false,
  }];
  hosts.forEach((ip, i) => datasets.push({
    label: ip, data: points.map(p => (ip in p.hosts ? p.hosts[ip] : null)),
    borderColor: seriesColor(i), backgroundColor: seriesColor(i),
    borderWidth: 2, pointRadius: 4, pointHoverRadius: 6, spanGaps: false,   // null = a gap, never 0 or 100
    clip: false,                                                            // keep points at 100 whole
  }));
  charts.push(new Chart($('chart-trend'), {
    type: 'line',
    data: { labels, datasets },
    options: {
      responsive: true, maintainAspectRatio: false,
      layout: { padding: { top: 8 } },
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { labels: { color: text, usePointStyle: true } },
        tooltip: {
          callbacks: {
            // Chart.js leaves null points out of the tooltip, so list them here with the reason.
            footer: items => {
              if (!items.length) return '';
              const idx = items[0].dataIndex;
              const missing = hosts.filter(ip => typeof points[idx].hosts[ip] !== 'number');   // null >= 0 is true in JS
              return missing.map(ip => ip + ': not measured (' + statusOf(ip, idx) + ')');
            },
          },
        },
      },
      scales: {
        y: { min: 0, max: 100, ticks: { color: text }, grid: { color: cssVar('--grid') } },
        x: { ticks: { color: text }, grid: { display: false } },
      },
    },
  }));
  renderTrendTable(points, hosts, statusOf);
}

function renderTrendTable(points, hosts, statusOf) {
  const head = document.createElement('tr');
  ['Run', 'Total', ...hosts].forEach(h => head.appendChild(el('th', h)));
  document.querySelector('#trend-table thead').replaceChildren(head);
  const rows = points.map((p, idx) => {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', shortTime(p.generated_at), 'nowrap'));
    tr.appendChild(el('td', p.total === null ? '– (partial run)' : p.total));
    hosts.forEach(ip => {
      const s = p.hosts[ip];
      tr.appendChild(el('td', s === null || s === undefined ? '– (' + statusOf(ip, idx) + ')' : s));
    });
    return tr;
  });
  document.querySelector('#trend-table tbody').replaceChildren(...rows);
}

async function initMonitor() {
  try {
    const [changes, scores] = await Promise.all([getJSON('/api/changes'), getJSON('/api/scores')]);
    const points = scores.points || [];
    const hosts = [...new Set(points.flatMap(p => Object.keys(p.hosts)))].sort();
    // per-host series carry each run's coverage status (up / down / error / not scanned)
    const perHost = await Promise.all(hosts.map(ip => getJSON('/api/scores?ip=' + encodeURIComponent(ip))));
    const statusByHost = {};
    perHost.forEach(h => { statusByHost[h.ip] = h.points.map(p => p.status); });
    const statusOf = (ip, idx) => {
      const list = statusByHost[ip] || [];
      return list.at(idx) || 'not scanned';
    };
    $('monitor-meta').textContent = points.length
      ? '(' + points.length + ' runs, latest ' + shortTime(points[points.length - 1].generated_at) + ')' : '';
    renderNewAssets(changes);
    renderHostScores(points[points.length - 1], statusOf);
    renderTrend(points, hosts, statusOf);
  } catch (err) {
    $('monitor-body').hidden = true;
    const note = $('monitor-note');
    note.textContent = err.message;
    note.hidden = false;
  }
}

// ---- main ----

async function init() {
  try {
    const [summary, assets, findings, score] = await Promise.all([
      getJSON('/api/summary'), getJSON('/api/assets'), getJSON('/api/findings'), getJSON('/api/score'),
    ]);
    renderTiles(summary, score);
    renderCharts(summary);
    allFindings = findings.findings || [];
    renderFindings();
    renderHosts(assets.assets || [], score);
  } catch (err) {
    charts.forEach(c => c.destroy());
    showError(err.message);
  }
}

$('filter-severity').addEventListener('change', renderFindings);
$('filter-confidence').addEventListener('change', renderFindings);
init();
initMonitor();
