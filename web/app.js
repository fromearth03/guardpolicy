'use strict';

const $ = id => document.getElementById(id);
const ecosystemNames = {
  npm: 'Node.js (npm)', PyPI: 'Python (PyPI)', Go: 'Go',
  'crates.io': 'Rust (Cargo)', Maven: 'Java (Maven)', NuGet: '.NET (NuGet)',
  Packagist: 'PHP (Composer)', RubyGems: 'Ruby (Gems)',
};
const scanLabels = {clean: 'No matches', findings: 'Findings', incomplete: 'Incomplete'};
const releaseLabels = {promoted: 'Promoted', rolled_back: 'Rolled back', blocked: 'Blocked', eligible: 'Eligible'};
const integer = new Intl.NumberFormat();
const dateFormat = new Intl.DateTimeFormat(undefined, {dateStyle: 'medium', timeStyle: 'short'});
let report;
let releaseVersion;
let refreshing = false;

function element(tag, label, className) {
  const node = document.createElement(tag);
  if (label !== undefined) node.textContent = label;
  if (className) node.className = className;
  return node;
}

function dateLabel(value) {
  const date = new Date(value);
  return value && Number.isFinite(date.valueOf()) ? dateFormat.format(date) : 'Unknown';
}

function nameOf(ecosystem) {
  return ecosystemNames[ecosystem] || ecosystem;
}

function scoreAvailable(score) {
  return Number.isFinite(score) && score >= 0 && score <= 1;
}

function scoreLabel(score) {
  if (!scoreAvailable(score)) return 'Unknown';
  if (score > .9999 && score < 1) return '>99.99%';
  if (score > 0 && score < .0001) return '<0.01%';
  return (score * 100).toFixed(2) + '%';
}

function displayTheme(theme) {
  const dark = theme === 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $('theme').setAttribute('aria-pressed', String(dark));
  $('theme').textContent = dark ? 'Light mode' : 'Dark mode';
}

try {
  displayTheme(localStorage.getItem('guardpolicy-theme'));
} catch {
  displayTheme('light');
}
$('theme').addEventListener('click', () => {
  const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  displayTheme(theme);
  try { localStorage.setItem('guardpolicy-theme', theme); } catch { /* Theme persists for this page. */ }
});

const pages = new Map([...document.querySelectorAll('[data-page]')].map(page => ['#' + page.id, page]));

function updateNavigation(moveFocus = false) {
  const selected = pages.has(location.hash) ? location.hash : '#overview';
  for (const [route, page] of pages) page.hidden = route !== selected;
  for (const link of document.querySelectorAll('.nav-link')) {
    const active = link.hash === selected;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const heading = pages.get(selected).querySelector('h1');
  document.title = 'GuardPolicy | ' + heading.textContent;
  if (moveFocus) {
    window.scrollTo(0, 0);
    heading.focus({preventScroll: true});
  }
}
window.addEventListener('hashchange', () => updateNavigation(true));
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  $('main-content').focus();
});
updateNavigation();

function detailRow(label, value, tone) {
  const row = element('div', undefined, 'detail-row');
  const definition = element('dd');
  definition.append(tone ? element('span', value, 'pill ' + tone) : document.createTextNode(value));
  row.append(element('dt', label), definition);
  return row;
}

function checkRow(label, value, failure = 'Needs review') {
  if (value === true) return detailRow(label, 'Passed', 'good');
  if (value === false) return detailRow(label, failure, 'warn');
  return detailRow(label, 'Not recorded', 'neutral');
}

function drawBars(target, entries, onSelect) {
  const max = Math.max(1, ...entries.map(entry => entry.count));
  target.replaceChildren(...entries.map(entry => {
    const item = element('li');
    const row = element(onSelect ? 'button' : 'div', undefined, 'bar-row');
    const bar = element('progress');
    bar.max = max;
    bar.value = entry.count;
    bar.setAttribute('aria-hidden', 'true');
    row.append(element('span', entry.label, 'bar-label'), bar,
      element('span', integer.format(entry.count), 'bar-value'));
    if (onSelect) {
      row.type = 'button';
      row.dataset.filter = entry.id;
      row.setAttribute('aria-label', `${entry.label}, ${entry.count} advisory records`);
      row.addEventListener('click', () => onSelect(entry.id));
    }
    item.append(row);
    return item;
  }));
}

function renderCharts(ecosystems) {
  const counts = new Map(ecosystems.map(ecosystem => [ecosystem, 0]));
  const ranges = ['<1%', '1% to <10%', '10% to <70%', '70% and up', 'No score']
    .map(label => ({label, count: 0}));
  for (const finding of report.findings) {
    counts.set(finding.ecosystem, (counts.get(finding.ecosystem) || 0) + 1);
    const score = finding.epss;
    const bucket = !scoreAvailable(score) ? 4 : score < .01 ? 0 : score < .1 ? 1 : score < .7 ? 2 : 3;
    ranges[bucket].count += 1;
  }
  const entries = Array.from(counts, ([id, count]) => ({id, label: nameOf(id), count}))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  drawBars($('ecosystem-bars'), entries, id => {
    $('ecosystem').value = id;
    $('search').value = '';
    renderRows();
    location.hash = 'findings';
  });
  drawBars($('risk-bars'), ranges);
  const scored = report.findings.length - ranges[4].count;
  $('score-summary').textContent = `${integer.format(scored)} of ${integer.format(report.findings.length)} advisory records have an EPSS score.`;
}

function renderRows() {
  if (!report) return;
  const query = $('search').value.trim().toLowerCase();
  const ecosystem = $('ecosystem').value;
  const rows = report.findings.filter(item =>
    (!ecosystem || ecosystem === item.ecosystem)
    && [item.package, item.id, item.cve, item.summary].join(' ').toLowerCase().includes(query)
  );
  $('rows').replaceChildren(...rows.map(item => {
    const row = element('tr');
    const name = element('td');
    name.append(element('strong', item.package), element('small', nameOf(item.ecosystem) + ' · ' + item.version));
    const finding = element('td');
    const link = element('a', item.id);
    link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(item.id);
    link.rel = 'noreferrer';
    finding.append(link);
    if (item.cve && item.cve !== item.id) finding.append(element('small', item.cve));
    if (item.summary) finding.append(element('small', item.summary));

    const policy = element('td');
    const details = element('details');
    const actions = item.policy.actions;
    const primary = actions.includes('block_deployment') ? 'Block deployment'
      : actions.includes('urgent_review') ? 'Urgent review'
      : actions[0]?.replaceAll('_', ' ') || 'Monitor';
    const summary = element('summary');
    summary.append(element('span', primary, actions.includes('block_deployment') || actions.includes('urgent_review') ? 'pill warn' : 'pill'));
    details.append(summary);
    if (actions.length) details.append(element('div', 'Actions: ' + actions.join(', ').replaceAll('_', ' ')));
    for (const rule of item.policy.matchedRules) details.append(element('div', rule));
    if (item.fixed_versions.length) details.append(element('div', 'Listed fixes: ' + item.fixed_versions.join(', ')));
    policy.append(details);
    row.append(name, finding, element('td', Number.isFinite(item.cvss) ? item.cvss.toFixed(1) : 'Unknown'),
      element('td', scoreLabel(item.epss)), policy);
    return row;
  }));
  $('finding-table').hidden = rows.length === 0;
  $('empty').hidden = rows.length > 0;
  $('empty').textContent = report.findings.length
    ? 'No findings match your filters.'
    : report.status === 'incomplete' ? 'The scan could not establish complete coverage.' : 'No advisory records matched this inventory.';
  $('table-summary').textContent = `Showing ${integer.format(rows.length)} of ${integer.format(report.findings.length)} advisory records`;
  for (const bar of $('ecosystem-bars').querySelectorAll('button')) {
    bar.setAttribute('aria-pressed', String(bar.dataset.filter === ecosystem));
  }
}

function renderChecks(ecosystems) {
  const inventory = report.inventory;
  const errors = report.enrichment_errors || [];
  const scored = report.findings.filter(item => scoreAvailable(item.epss)).length;
  $('checks').replaceChildren(
    detailRow('OSV lookup', report.lookup_complete ? 'Completed' : 'Incomplete', report.lookup_complete ? 'good' : 'warn'),
    detailRow('Inventory files', integer.format(inventory.manifests.length)),
    detailRow('Ecosystems scanned', integer.format(ecosystems.length)),
    detailRow('EPSS score coverage', `${scored} of ${report.findings.length} advisory records`),
    detailRow('Scan finished', dateLabel(report.timestamp)),
  );
  const notices = [report.scan_error, ...inventory.warnings, ...errors].filter(Boolean);
  $('warning-list').replaceChildren(...notices.map(notice => element('li', notice)));
  $('warnings').hidden = notices.length === 0;
}

function renderReleaseChanges(release) {
  const target = $('release-changes');
  target.replaceChildren();
  const evidence = release.update_evidence;
  if (evidence?.changes?.length) {
    const changes = element('ul', undefined, 'update-list');
    for (const change of evidence.changes) {
      const row = element('li');
      row.append(element('strong', change.package),
        element('span', nameOf(change.ecosystem) + ' · ' + change.from + ' → ' + change.to, 'secondary'));
      changes.append(row);
    }
    const updateTitle = release.status === 'promoted'
      ? 'Dependency updates in the promoted release'
      : 'Dependency updates in the staged candidate';
    target.append(element('h4', updateTitle), changes,
      element('p', `Sandbox scan: ${evidence.before_advisories} before → ${evidence.after_advisories} after`, 'secondary'));
  }
  const promoted = release.status === 'promoted';
  for (const [label, items] of [
    [promoted ? 'Advisory records cleared in the promoted release' : 'Advisory records cleared in the candidate scan', release.removed_findings],
    ['Unresolved advisory records in the candidate', release.remaining_findings],
  ]) {
    if (!items?.length) continue;
    const details = element('details', undefined, 'advisory-details');
    const list = element('ul');
    for (const [ecosystem, name, id] of items) {
      const item = element('li');
      const link = element('a', id);
      link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(id);
      item.append(link, document.createTextNode(' · ' + nameOf(ecosystem) + ' · ' + name));
      list.append(item);
    }
    details.append(element('summary', `${label} (${items.length})`), list);
    target.append(details);
  }
}

function renderRelease(release, failed) {
  if (!release || failed) {
    $('release-status').textContent = failed ? 'Release report unavailable.' : 'No release decision recorded.';
    $('release-evidence').replaceChildren();
    $('release-changes').replaceChildren();
    return;
  }
  const scope = release.update_evidence?.scope ? release.update_evidence.scope + ' · ' : '';
  $('release-status').textContent = `${scope}${releaseLabels[release.status] || release.status} · ${dateLabel(release.timestamp)}`;
  $('release-evidence').replaceChildren(
    detailRow('Active release at decision', release.active || 'Unknown'),
    detailRow('Candidate', release.candidate || 'Unknown'),
    checkRow('Candidate tests', release.tests_passed, 'Failed'),
    checkRow('Preflight health', release.health_ok, release.tests_passed === false ? 'Skipped' : 'Failed'),
    checkRow('Post-activation health', release.activation_health_ok, 'Failed'),
    checkRow('Rescan coverage', release.scans_complete, 'Incomplete'),
    detailRow(release.status === 'promoted' ? 'Advisory records cleared in release' : 'Advisory records cleared in candidate',
      integer.format(release.removed_findings.length)),
    detailRow('Advisory records remaining in candidate', integer.format(release.remaining_findings.length)),
  );
  renderReleaseChanges(release);
}

function showState(id, label, detail, tone = 'neutral') {
  $(id + '-state').textContent = label;
  $(id + '-state').dataset.tone = tone;
  $(id + '-detail').textContent = detail;
}

function renderSystem(health, release, releaseFailed) {
  const service = health?.service;
  if (service?.state === 'not_configured') {
    showState('service', 'Monitoring off', 'No live health endpoint configured');
  } else if (service) {
    const states = {healthy: 'Healthy', unhealthy: 'Unhealthy', unreachable: 'Unreachable'};
    const detail = service.status_code ? `HTTP ${service.status_code} · ${service.elapsed_ms} ms` : 'No HTTP response';
    showState('service', states[service.state], `${detail} · ${dateLabel(service.checked_at)}`,
      service.state === 'healthy' ? 'good' : 'warn');
  } else {
    showState('service', 'Status unavailable', 'Could not reach the dashboard health API', 'warn');
  }

  if (health?.release.state === 'active') {
    showState('active', health.release.name, 'Current release pointer');
  } else if (release?.active && health?.release.state !== 'unavailable') {
    showState('active', release.active, 'Last recorded · ' + dateLabel(release.timestamp));
  } else if (health?.release.state === 'not_configured') {
    showState('active', 'Monitoring off', 'No release store configured');
  } else {
    showState('active', 'Unavailable', 'Could not verify the active release', 'warn');
  }

  if (release) {
    const tone = release.status === 'promoted' ? 'good' : 'warn';
    const count = release.status === 'promoted' ? release.update_evidence?.changes?.length : 0;
    const updated = count ? `${count} ${count === 1 ? 'dependency' : 'dependencies'} updated · ` : '';
    showState('decision', releaseLabels[release.status] || release.status, updated + dateLabel(release.timestamp), tone);
  } else {
    showState('decision', releaseFailed ? 'Unavailable' : 'No decision recorded', '');
  }
}

function renderSourceReview() {
  const review = report.source_review;
  $('source-list').hidden = !review;
  if (!review) {
    $('source-model').textContent = 'No source review attached to this scan.';
    $('source-list').replaceChildren();
    return;
  }
  $('source-model').textContent = review.model + ' · Findings for human review';
  $('source-list').replaceChildren(...review.findings.map(item => element('li',
    item.file + ':' + item.line + ' · Model score ' + (item.confidence * 100).toFixed(1) + '%'
  )));
  if (!review.findings.length) $('source-list').append(element('li', 'No functions flagged.'));
}

function renderReport() {
  const ecosystems = [...new Set(report.inventory.dependencies.map(item => item.ecosystem))]
    .sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  $('project').textContent = 'Scan target: ' + report.project;
  $('scan-time').textContent = report.project + ' · ' + dateLabel(report.timestamp);
  $('packages').textContent = integer.format(report.checked_packages);
  $('ecosystem-count').textContent = `Across ${ecosystems.length} ${ecosystems.length === 1 ? 'ecosystem' : 'ecosystems'}`;
  $('advisories').textContent = integer.format(report.findings.length);
  $('urgent').textContent = integer.format(report.findings.filter(item => item.policy.actions.includes('urgent_review')).length);
  $('status').textContent = scanLabels[report.status] || report.status;
  $('status').dataset.status = report.status;
  $('coverage-summary').textContent = report.status === 'incomplete' ? 'See maintenance notices' : 'Scan completed';
  const prior = $('ecosystem').value;
  $('ecosystem').replaceChildren(new Option('All ecosystems', ''), ...ecosystems.map(item => new Option(nameOf(item), item)));
  if (ecosystems.includes(prior)) $('ecosystem').value = prior;
  renderCharts(ecosystems);
  renderRows();
  renderChecks(ecosystems);
  renderSourceReview();
}

function renderAlert(alert, failed) {
  const states = {scanning: 'Checking installed versions', no_verified_match: 'No confirmed version match',
    repairing: 'Preparing and testing update', match_verified: 'Affected version confirmed',
    scan_incomplete: 'Scan incomplete', failed: 'Processing failed',
    ...releaseLabels};
  $('alert-status').textContent = alert ? states[alert.status] || alert.status
    : failed ? 'Alert status unavailable.' : 'No alert received yet.';
  const target = $('alert-details');
  target.replaceChildren();
  if (alert) {
    target.append(detailRow('Repository', alert.repository), detailRow('Package', alert.package),
      detailRow('Advisory', alert.advisories.join(', ')), detailRow('Received', dateLabel(alert.received_at)));
    if (alert.matches?.length) {
      const versions = [...new Set(alert.matches.map(([, version]) => version))];
      target.append(detailRow('Affected version', versions.join(', ')));
    }
    if (alert.finished_at) target.append(detailRow('Finished', dateLabel(alert.finished_at)));
  }
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  $('refresh').disabled = true;
  try {
    const [scanResult, releaseResult, healthResult, alertResult] = await Promise.allSettled(
      ['/api/report', '/api/release', '/api/health', '/api/alert'].map(async url => {
        const response = await fetch(url, {cache: 'no-store', signal: AbortSignal.timeout(7000)});
        if (!response.ok) throw new Error('Unable to load status');
        return response.json();
      }),
    );
    const latest = scanResult.value;
    if (latest && (latest.timestamp !== report?.timestamp || latest.project !== report?.project)) {
      report = latest;
      renderReport();
    }
    $('connection').textContent = latest ? 'Scan report loaded' : report ? 'Showing last loaded scan'
      : scanResult.status === 'rejected' ? 'Scan report unavailable' : 'No scan available';
    $('connection').dataset.ready = String(Boolean(latest));
    const release = releaseResult.value;
    const releaseFailed = releaseResult.status === 'rejected';
    const version = release?.timestamp || (releaseFailed ? 'unavailable' : 'missing');
    if (version !== releaseVersion) {
      renderRelease(release, releaseFailed);
      releaseVersion = version;
    }
    renderSystem(healthResult.value, release, releaseFailed);
    renderAlert(alertResult.value, alertResult.status === 'rejected');
  } finally {
    $('refresh').disabled = false;
    refreshing = false;
  }
}
$('refresh').addEventListener('click', refresh);
$('search').addEventListener('input', renderRows);
$('ecosystem').addEventListener('change', renderRows);
refresh();
setInterval(refresh, 30000);
