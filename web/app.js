'use strict';

const $ = id => document.getElementById(id);
const integer = new Intl.NumberFormat();
const dateFormat = new Intl.DateTimeFormat(undefined, {dateStyle: 'medium', timeStyle: 'medium'});
const svgNamespace = 'http://www.w3.org/2000/svg';
const ecosystemNames = new Map(Object.entries({
  npm: 'Node.js (npm)', PyPI: 'Python (PyPI)', Go: 'Go',
  'crates.io': 'Rust (Cargo)', Maven: 'Java (Maven)', NuGet: '.NET (NuGet)',
  Packagist: 'PHP (Composer)', RubyGems: 'Ruby (Gems)',
}));
const severityBands = [
  ['critical', 'Critical', 9], ['high', 'High', 7], ['medium', 'Medium', 4],
  ['low', 'Low', .1], ['none', 'None', 0], ['unscored', 'Unscored', -1],
];
const severityNames = new Map(severityBands.map(([key, name]) => [key, name]));
const outcomes = new Map(Object.entries({
  clean: 'No matches', findings: 'Findings', incomplete: 'Incomplete', failed: 'Failed',
  promoted: 'Promoted', rolled_back: 'Rolled back', blocked: 'Blocked', eligible: 'Eligible',
}));
const alertOutcomes = new Map(Object.entries({
  scanning: 'Checking installed versions', no_verified_match: 'No confirmed version match',
  repairing: 'Preparing and testing update', match_verified: 'Affected version confirmed',
  scan_incomplete: 'Scan incomplete', failed: 'Processing failed',
}));
const pageInfo = {
  overview: ['Overview', 'Dependency risk and agent activity'],
  findings: ['Advisory findings', 'Advisory records for resolved dependency versions'],
  remediation: ['Remediation', 'Scan evidence, dependency changes and release checks'],
  agent: ['Agent', 'Scheduled and webhook-triggered decisions from the Java agent'],
  'source-review': ['Source review', 'C/C++ function scores and ranked lines for human review'],
};
const pages = [...document.querySelectorAll('[data-page]')];
let currentPage;
let refreshing = false;

function element(tag, label, className) {
  const node = document.createElement(tag);
  if (label !== undefined) node.textContent = label;
  if (className) node.className = className;
  return node;
}

function svg(tag, attributes = {}) {
  const node = document.createElementNS(svgNamespace, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

function icon(name) {
  const node = svg('svg', {class: 'icon', 'aria-hidden': 'true'});
  node.append(svg('use', {href: '#i-' + name}));
  return node;
}

function dateLabel(value) {
  const date = new Date(value);
  return value && Number.isFinite(date.valueOf()) ? dateFormat.format(date) : 'Time not recorded';
}

function timestamp(value) {
  const node = element('time', dateLabel(value));
  if (value) node.dateTime = value;
  return node;
}

function nameOf(ecosystem) {
  return ecosystemNames.get(ecosystem) || ecosystem;
}

function humanize(value) {
  return String(value || 'Unknown').replaceAll('_', ' ');
}

function outcome(value) {
  return outcomes.get(value) || humanize(value);
}

function outcomeTone(status) {
  if (['clean', 'promoted', 'eligible'].includes(status)) return 'good';
  if (['failed', 'rolled_back', 'blocked', 'findings', 'incomplete'].includes(status)) return 'warn';
  return 'neutral';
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

function severityOf(score) {
  if (!Number.isFinite(score) || score < 0 || score > 10) return 'unscored';
  return severityBands.find(([, , threshold]) => score >= threshold)[0];
}

function advisoryLink(id) {
  const link = element('a', id, 'advisory-link');
  link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(id);
  return link;
}

function badge(label, tone = 'neutral') {
  const node = element('span', label, 'badge');
  node.dataset.tone = tone;
  return node;
}

function updateBadge(id, label, tone = 'neutral') {
  const node = $(id);
  if (node.textContent !== label) node.textContent = label;
  if (node.dataset.tone !== tone) node.dataset.tone = tone;
}

function notice(id, message) {
  $(id).textContent = message;
  $(id).hidden = !message;
}

function detailRow(label, value) {
  const row = element('div', undefined, 'detail-row');
  row.append(element('dt', label), element('dd', value));
  return row;
}

function displayTheme(theme) {
  const dark = theme !== 'light';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const label = dark ? 'Use light theme' : 'Use dark theme';
  $('theme').setAttribute('aria-label', label);
  $('theme').title = label;
  $('theme').replaceChildren(icon(dark ? 'sun' : 'moon'));
}

try {
  displayTheme(localStorage.getItem('guardpolicy-theme'));
} catch {
  displayTheme('dark');
}
$('theme').addEventListener('click', () => {
  const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  displayTheme(theme);
  try { localStorage.setItem('guardpolicy-theme', theme); } catch { /* Keep the current page theme. */ }
});

function menuOpen(open) {
  $('menu').setAttribute('aria-expanded', String(open));
  $('navigation').classList.toggle('open', open);
}

$('menu').addEventListener('click', () => menuOpen($('menu').getAttribute('aria-expanded') !== 'true'));
document.querySelector('.sidebar').addEventListener('keydown', event => {
  if (event.key === 'Escape' && $('menu').getAttribute('aria-expanded') === 'true') {
    menuOpen(false);
    $('menu').focus();
  }
});
$('navigation').addEventListener('click', event => {
  if (event.target.closest('a')?.hash === '#' + currentPage && $('menu').getAttribute('aria-expanded') === 'true') {
    menuOpen(false);
    $('page-title').focus({preventScroll: true});
  }
});

function updateNavigation(moveFocus = false) {
  const hash = location.hash.slice(1);
  const requested = hash === 'maintenance' ? 'remediation' : hash;
  currentPage = Object.hasOwn(pageInfo, requested) ? requested : 'overview';
  const [title, description] = pageInfo[currentPage];
  for (const page of pages) page.hidden = page.dataset.page !== currentPage;
  for (const link of document.querySelectorAll('.nav-link')) {
    const active = link.hash === '#' + currentPage;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  menuOpen(false);
  $('page-title').textContent = title;
  $('page-description').textContent = description;
  document.title = 'GuardPolicy | ' + title;
  if (moveFocus) {
    window.scrollTo(0, 0);
    $('page-title').focus({preventScroll: true});
  }
}
window.addEventListener('hashchange', () => updateNavigation(true));
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  $('main-content').focus();
});
updateNavigation();

function barImage(ratio, className = '') {
  const image = svg('svg', {class: ('bar-image ' + className).trim(), viewBox: '0 0 100 8',
    preserveAspectRatio: 'none', 'aria-hidden': 'true'});
  image.append(svg('rect', {class: 'bar-track', width: 100, height: 8}),
    svg('rect', {class: 'bar-fill', width: Math.max(0, Math.min(100, ratio * 100)), height: 8}));
  return image;
}

function drawBars(target, entries, onSelect) {
  const max = Math.max(1, ...entries.map(entry => entry.count));
  target.replaceChildren(...entries.map(entry => {
    const item = element('li');
    const row = element(onSelect ? 'button' : 'div', undefined, 'bar-row');
    row.append(element('span', entry.label, 'bar-label'), barImage(entry.count / max),
      element('span', integer.format(entry.count), 'bar-value'));
    if (onSelect) {
      row.type = 'button';
      row.setAttribute('aria-label', entry.label + ', ' + entry.count + ' advisory records');
      row.addEventListener('click', () => onSelect(entry.id));
    }
    item.append(row);
    return item;
  }));
}

function drawSeverity(findings) {
  const counts = new Map(severityBands.map(([key]) => [key, 0]));
  for (const item of findings) {
    const key = severityOf(item.cvss);
    counts.set(key, counts.get(key) + 1);
  }
  const image = svg('svg', {class: 'donut', viewBox: '0 0 160 160', role: 'img',
    'aria-labelledby': 'donut-description'});
  const title = svg('title', {id: 'donut-description'});
  title.textContent = findings.length
    ? severityBands.map(([key, label]) => label + ' ' + counts.get(key)).join(', ')
    : 'No advisory records';
  const ring = svg('g', {transform: 'rotate(-90 80 80)'});
  ring.append(svg('circle', {class: 'donut-track', cx: 80, cy: 80, r: 66}));
  let offset = 0;
  const populated = [...counts.values()].filter(Boolean).length;
  const legend = element('ul', undefined, 'severity-legend');
  for (const [key, label] of severityBands) {
    const count = counts.get(key);
    if (count) {
      const share = count * 100 / findings.length;
      const gap = populated > 1 ? Math.min(1.25, share / 3) : 0;
      ring.append(svg('circle', {class: 'donut-segment', 'data-tone': key, cx: 80, cy: 80, r: 66,
        pathLength: 100, 'stroke-dasharray': (share - gap) + ' 100', 'stroke-dashoffset': -offset}));
      offset += share;
    }
    if (key === 'unscored' && !count) continue;
    const item = element('li');
    const dot = element('span', undefined, 'legend-dot');
    dot.dataset.tone = key;
    dot.setAttribute('aria-hidden', 'true');
    item.append(dot, element('span', label), element('strong', integer.format(count)));
    legend.append(item);
  }
  const number = svg('text', {x: 80, y: 79, class: 'donut-number'});
  number.textContent = integer.format(findings.length);
  const caption = svg('text', {x: 80, y: 100, class: 'donut-caption'});
  caption.textContent = 'Advisories';
  image.append(title, ring, number, caption);
  $('severity-chart').replaceChildren(image, legend);
  return counts;
}

function selectFindingEcosystem(ecosystem) {
  $('ecosystem').value = ecosystem;
  $('severity').value = '';
  $('search').value = '';
  renderRows();
  location.hash = 'findings';
}

function renderCharts(ecosystems, findings) {
  const counts = new Map(ecosystems.map(ecosystem => [ecosystem, 0]));
  const ranges = ['<1%', '1% to <10%', '10% to <70%', '70% and up', 'No score']
    .map(label => ({label, count: 0}));
  let maxScore;
  for (const finding of findings) {
    counts.set(finding.ecosystem, (counts.get(finding.ecosystem) || 0) + 1);
    const score = finding.epss;
    const bucket = !scoreAvailable(score) ? 4 : score < .01 ? 0 : score < .1 ? 1 : score < .7 ? 2 : 3;
    ranges[bucket].count += 1;
    if (scoreAvailable(score)) maxScore = Math.max(maxScore ?? 0, score);
  }
  const entries = Array.from(counts, ([id, count]) => ({id, label: nameOf(id), count}))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  if (entries.length) drawBars($('ecosystem-bars'), entries, selectFindingEcosystem);
  else $('ecosystem-bars').replaceChildren(element('li', 'No ecosystems recorded.', 'empty'));
  drawBars($('risk-bars'), ranges);
  const scored = findings.length - ranges[4].count;
  $('score-summary').textContent = `${integer.format(scored)} of ${integer.format(findings.length)} advisory records scored`;
  $('max-epss').textContent = scoreLabel(maxScore);
  const severities = drawSeverity(findings);
  $('urgent-count').textContent = `${integer.format(severities.get('critical'))} / ${integer.format(severities.get('high'))}`;
}

function updateOptions(target, label, values, format = value => value) {
  const selected = target.value;
  target.replaceChildren(new Option(label, ''), ...values.map(value => new Option(format(value), value)));
  if (values.includes(selected)) target.value = selected;
}

const expanded = new Set();
let sort = {key: 'cvss', direction: -1};
const sortValues = {
  package: item => item.package,
  id: item => item.id,
  cvss: item => item.cvss,
  epss: item => item.epss,
  decision: primaryAction,
};

function primaryAction(item) {
  const actions = item.policy?.actions || [];
  if (actions.includes('block_deployment')) return 'Block deployment';
  if (actions.includes('urgent_review')) return 'Urgent review';
  return actions.length ? humanize(actions[0]) : 'Monitor';
}

function scoreCell(score) {
  const node = element('div', undefined, 'score-cell');
  node.append(element('span', scoreLabel(score)));
  if (scoreAvailable(score)) node.append(barImage(score));
  return node;
}

function findingDetails(item, detailId) {
  const row = element('tr', undefined, 'finding-details');
  row.id = detailId;
  const cell = element('td');
  cell.colSpan = 6;
  const content = element('div', undefined, 'finding-details-body');
  if (item.summary) content.append(element('p', item.summary));
  const fields = element('dl', undefined, 'detail-list');
  fields.append(
    detailRow('Fixed versions', item.fixed_versions?.join(', ') || 'None listed'),
    detailRow('Actions', item.policy?.actions?.map(humanize).join(', ') || 'None recorded'),
    detailRow('Matched rules', item.policy?.matchedRules?.join(', ') || 'None'),
  );
  content.append(fields);
  cell.append(content);
  row.append(cell);
  return row;
}

function renderRows() {
  const report = evidence.scan.data;
  if (!report) return;
  const query = $('search').value.trim().toLowerCase();
  const ecosystem = $('ecosystem').value;
  const severity = $('severity').value;
  const rows = report.findings.filter(item =>
    (!ecosystem || ecosystem === item.ecosystem) &&
    (!severity || severity === severityOf(item.cvss)) &&
    [item.package, item.id, item.cve, item.summary].join(' ').toLowerCase().includes(query),
  );
  rows.sort((left, right) => {
    const a = sortValues[sort.key](left);
    const b = sortValues[sort.key](right);
    if (a == null || b == null) return Number(a == null) - Number(b == null);
    const order = typeof a === 'number' ? a - b : a.localeCompare(b);
    return sort.direction * order;
  });
  const output = document.createDocumentFragment();
  for (const [index, item] of rows.entries()) {
    const [key, detailId] = [JSON.stringify([item.ecosystem, item.package, item.version, item.id, item.manifest]), 'finding-' + index];
    const row = element('tr', undefined, 'finding-row');
    const toggle = element('button', undefined, 'row-toggle');
    const details = findingDetails(item, detailId);
    toggle.type = 'button';
    toggle.setAttribute('aria-label', 'Details for ' + item.package + ', ' + item.id);
    toggle.setAttribute('aria-controls', detailId);
    toggle.append(icon('chevron'));
    const setExpanded = open => {
      toggle.setAttribute('aria-expanded', String(open));
      details.hidden = !open;
    };
    setExpanded(expanded.has(key));
    toggle.addEventListener('click', () => {
      const open = toggle.getAttribute('aria-expanded') !== 'true';
      if (open) expanded.add(key);
      else expanded.delete(key);
      setExpanded(open);
    });
    const control = element('td');
    control.append(toggle);
    const name = element('td');
    name.append(element('strong', item.package), element('small', nameOf(item.ecosystem) + ' · ' + item.version));
    const finding = element('td');
    finding.append(advisoryLink(item.id));
    if (item.cve && item.cve !== item.id) finding.append(advisoryLink(item.cve));
    if (item.summary) {
      const summary = element('small', item.summary, 'summary-snippet');
      summary.title = item.summary;
      finding.append(summary);
    }
    const severity = severityOf(item.cvss);
    const severityCell = element('td');
    const severityLabel = Number.isFinite(item.cvss) ? severityNames.get(severity) + ' ' + item.cvss.toFixed(1) : 'Unscored';
    severityCell.append(badge(severityLabel, severity));
    const epss = element('td');
    epss.append(scoreCell(item.epss));
    const policy = element('td');
    const primary = primaryAction(item);
    policy.append(badge(primary, ['Block deployment', 'Urgent review'].includes(primary) ? 'warn' : 'neutral'));
    row.append(control, name, finding, severityCell, epss, policy);
    output.append(row, details);
  }
  $('rows').replaceChildren(output);
  $('table-scroll').hidden = rows.length === 0;
  $('table-hint').hidden = rows.length === 0;
  const empty = report.findings.length ? 'No findings match these filters.'
    : report.status === 'incomplete' ? 'The scan could not establish complete coverage.' : 'No advisories matched this inventory.';
  notice('findings-empty', rows.length ? '' : empty);
  $('table-summary').textContent = `Showing ${integer.format(rows.length)} of ${integer.format(report.findings.length)} advisory records`;
}

for (const button of document.querySelectorAll('[data-sort]')) {
  button.addEventListener('click', () => {
    const key = button.dataset.sort;
    const direction = sort.key === key ? -sort.direction : (key === 'cvss' || key === 'epss' ? -1 : 1);
    document.querySelector('th[aria-sort]')?.removeAttribute('aria-sort');
    button.closest('th').setAttribute('aria-sort', direction === 1 ? 'ascending' : 'descending');
    sort = {key, direction};
    renderRows();
  });
}
$('search').addEventListener('input', renderRows);
$('ecosystem').addEventListener('change', renderRows);
$('severity').addEventListener('change', renderRows);
updateOptions($('severity'), 'All severities', [...severityNames.keys()], key => severityNames.get(key));

function renderScan() {
  const {data: report, failed} = evidence.scan;
  const message = failed ? 'Scan report unavailable.' : 'No scan report yet. Run a dependency scan to populate this view.';
  notice('overview-notice', !report ? message : failed ? 'Scan report unavailable. Showing the last loaded scan.' : '');
  notice('findings-notice', report && failed ? 'Scan report unavailable. Showing the last loaded findings.' : '');
  if (!report) {
    $('project').textContent = failed ? 'Report unavailable' : 'No scan report';
    $('scan-time').textContent = 'No scan timestamp';
    $('scan-time').removeAttribute('datetime');
    updateBadge('scan-status', failed ? 'Unavailable' : 'Awaiting scan', failed ? 'warn' : 'neutral');
    for (const id of ['packages', 'advisories', 'urgent-count', 'max-epss']) $(id).textContent = '–';
    $('severity-chart').replaceChildren(element('p', 'No severity data.', 'empty'));
    $('ecosystem-bars').replaceChildren(element('li', 'No ecosystem data.', 'empty'));
    $('risk-bars').replaceChildren();
    $('score-summary').textContent = 'No EPSS data.';
    $('table-summary').textContent = failed ? 'Unable to load findings' : 'No advisory report';
    $('table-scroll').hidden = true;
    $('table-hint').hidden = true;
    notice('findings-empty', message);
    $('checks-status').textContent = message;
    $('checks').replaceChildren();
    $('warnings').hidden = true;
    return;
  }
  const ecosystems = [...new Set([
    ...report.inventory.dependencies.map(item => item.ecosystem),
    ...report.findings.map(item => item.ecosystem),
  ])].sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  const scored = report.findings.filter(item => scoreAvailable(item.epss)).length;
  const urgent = report.findings.filter(item => item.policy?.actions?.includes('urgent_review')).length;
  $('project').textContent = report.project;
  $('scan-time').textContent = dateLabel(report.timestamp);
  $('scan-time').dateTime = report.timestamp;
  $('packages').textContent = integer.format(report.checked_packages);
  $('ecosystem-count').textContent = `Across ${ecosystems.length} ${ecosystems.length === 1 ? 'ecosystem' : 'ecosystems'}`;
  $('advisories').textContent = integer.format(report.findings.length);
  $('urgent').textContent = `${integer.format(urgent)} flagged for urgent review`;
  updateBadge('scan-status', outcome(report.status), outcomeTone(report.status));
  updateOptions($('ecosystem'), 'All ecosystems', ecosystems, nameOf);
  renderCharts(ecosystems, report.findings);
  renderRows();
  $('checks-status').textContent = failed ? 'Showing the last loaded scan.' : '';
  $('checks').replaceChildren(
    detailRow('OSV lookup', report.lookup_complete ? 'Completed' : 'Incomplete'),
    detailRow('Inventory files', integer.format(report.inventory.manifests.length)),
    detailRow('Ecosystems scanned', integer.format(ecosystems.length)),
    detailRow('EPSS score coverage', `${scored} of ${report.findings.length} advisory records`),
    detailRow('Scan finished', dateLabel(report.timestamp)),
  );
  const warnings = [report.scan_error, ...report.inventory.warnings, ...(report.enrichment_errors || [])].filter(Boolean);
  $('warning-list').replaceChildren(...warnings.map(warning => element('li', warning)));
  $('warnings').hidden = warnings.length === 0;
}

function showState(id, label, detail, tone = 'neutral') {
  $(id + '-state').textContent = label;
  $(id + '-state').dataset.tone = tone;
  $(id + '-detail').textContent = detail;
}

function renderSystem() {
  const {data: health, failed} = evidence.health;
  const release = evidence.release.data;
  const service = health?.service;
  const states = {
    healthy: ['Healthy', 'good'], unhealthy: ['Degraded', 'warn'], unreachable: ['Down', 'critical'],
    not_configured: ['Monitoring off', 'neutral'],
  };
  const [label, tone] = failed ? ['Unavailable', 'warn'] : states[service?.state] || ['Unavailable', 'warn'];
  if (service && !failed && service.state !== 'not_configured') {
    const response = service.status_code ? 'HTTP ' + service.status_code : 'No HTTP response';
    showState('service', label, `${response} · ${service.elapsed_ms} ms · ${dateLabel(service.checked_at)}`, tone);
  } else {
    const detail = label === 'Monitoring off' ? 'No live health endpoint configured' : 'Health API unavailable';
    showState('service', label, detail, tone);
  }

  const liveRelease = health?.release;
  if (liveRelease?.state === 'active' && !failed) {
    showState('active', liveRelease.name, 'Current release pointer');
  } else if (release?.active && (liveRelease?.state !== 'unavailable' || failed)) {
    showState('active', release.active, 'Last recorded · ' + dateLabel(release.timestamp));
  } else if (liveRelease?.state === 'not_configured' && !failed) {
    showState('active', 'Monitoring off', 'No release store configured');
  } else {
    showState('active', 'Unavailable', 'Could not verify the active release', 'warn');
  }

  const incomplete = Object.values(evidence).some(entry => entry.failed);
  const [liveLabel, liveTone] = service?.state === 'unreachable' && !failed ? states.unreachable
    : service?.state === 'healthy' && !incomplete ? states.healthy : ['Degraded', 'warn'];
  updateBadge('connection', liveLabel, liveTone);
  $('connection').title = incomplete ? 'One or more dashboard data sources are unavailable'
    : label === 'Monitoring off' ? 'Live app health is not configured' : 'App health: ' + label;
}

function renderAlert() {
  const {data: alert, failed} = evidence.alert;
  $('alert-status').textContent = failed ? (alert ? 'Showing the last loaded alert.' : 'Alert status unavailable.')
    : alert ? alertOutcomes.get(alert.status) || outcome(alert.status) : 'No alert received yet.';
  const target = $('alert-details');
  target.replaceChildren();
  if (!alert) return;
  if (failed) target.append(detailRow('Status', alertOutcomes.get(alert.status) || outcome(alert.status)));
  target.append(detailRow('Repository', alert.repository), detailRow('Package', alert.package),
    detailRow('Advisory', alert.advisories.join(', ')), detailRow('Received', dateLabel(alert.received_at)));
  if (alert.matches?.length) {
    const versions = [...new Set(alert.matches.map(([, version]) => version))];
    target.append(detailRow('Affected version', versions.join(', ')));
  }
  if (alert.finished_at) target.append(detailRow('Finished', dateLabel(alert.finished_at)));
}

function listAdvisories(label, records) {
  const details = element('details', undefined, 'advisory-details');
  const list = element('ul');
  for (const [ecosystem, name, id] of records) {
    const item = element('li');
    item.append(advisoryLink(id), document.createTextNode(' · ' + nameOf(ecosystem) + ' · ' + name));
    list.append(item);
  }
  details.append(element('summary', label + ' (' + records.length + ')'), list);
  return details;
}

function renderReleaseChanges(release) {
  const evidence = release?.update_evidence;
  const changes = evidence?.changes || [];
  const promoted = release?.status === 'promoted';
  $('changes-summary').textContent = changes.length
    ? `${promoted ? 'Promoted release' : 'Staged candidate'} · ${evidence.before_advisories} advisories before → ${evidence.after_advisories} after`
    : release ? 'No dependency version changes recorded.' : 'Version changes appear after a release decision.';
  $('release-changes').replaceChildren(...changes.map(change => {
    const row = element('li');
    const names = element('div');
    names.append(element('strong', change.package), element('small', nameOf(change.ecosystem), 'secondary'));
    const diff = element('div', undefined, 'version-diff');
    diff.append(element('del', change.from), icon('arrow'), element('ins', change.to));
    row.append(names, diff);
    return row;
  }));
  const advisories = $('release-advisories');
  advisories.replaceChildren();
  if (!release) return;
  for (const [label, records] of [
    [promoted ? 'Cleared in promoted release' : 'Cleared in candidate scan', release.removed_findings],
    ['Remaining in candidate', release.remaining_findings],
  ]) {
    advisories.append(records.length ? listAdvisories(label, records)
      : element('p', label + ' (0)', 'advisory-empty secondary'));
  }
}

function step(title, state, description, time, link) {
  const tones = {Passed: 'good', Recorded: 'good', Staged: 'good', Failed: 'critical', Incomplete: 'warn',
    Merged: 'good', 'Already fixed': 'good', Skipped: 'neutral', 'Not recorded': 'neutral'};
  const tone = tones[state] || 'neutral';
  const row = element('li', undefined, 'pipeline-step');
  const symbol = element('span', undefined, 'step-icon');
  symbol.dataset.tone = tone;
  symbol.append(icon(tone === 'good' ? 'check' : tone === 'neutral' ? 'dash' : 'alert'));
  const heading = element('div', undefined, 'step-heading');
  heading.append(element('h3', title), badge(state, tone));
  const body = element('div', undefined, 'step-body');
  const date = timestamp(time);
  date.className = 'step-time secondary';
  const detail = element('p', description, 'secondary');
  if (link) detail.prepend(link, ' · ');
  body.append(heading, detail, date);
  row.append(symbol, body);
  return row;
}

function sourceFixStep(release) {
  const fix = release.source_fix;
  if (!fix) return step('Source fix', release.status === 'promoted' ? 'Not recorded' : 'Skipped',
    release.status === 'promoted' ? 'No source publishing result is available.' : 'Source publishing requires a promotion.');
  const states = new Map([
    ['merged', 'Merged'], ['already_fixed', 'Already fixed'], ['open', 'Open'], ['queued', 'Queued'],
    ['closed', 'Closed'], ['head_changed', 'Head changed'], ['failed', 'Failed'],
  ]);
  let link;
  if (Number.isSafeInteger(fix.number) && fix.number > 0 &&
      /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*$/.test(fix.url) &&
      fix.url.endsWith('/' + fix.number)) {
    link = element('a', 'PR #' + fix.number, 'advisory-link');
    link.href = fix.url;
  }
  return step('Source fix', states.get(fix.status) || 'Not recorded', fix.message, release.timestamp, link);
}

function repairStep(release) {
  const attempts = Array.isArray(release.llm_attempts) ? release.llm_attempts : [];
  const unavailable = release.llm_unavailable_reason;
  if (!attempts.length && !unavailable && !release.llm_patch) return [];
  const state = attempts.some(attempt => attempt.outcome === 'ok') ? 'Recorded'
    : attempts.length ? 'Failed' : 'Skipped';
  const summary = unavailable || (attempts.length ? 'Gemini model requests' : 'No model requests recorded.');
  const row = step('LLM repair', state, summary);
  if (attempts.length) {
    const list = element('ul', undefined, 'secondary');
    for (const attempt of attempts) {
      const seconds = Number(attempt.elapsed_seconds).toFixed(3);
      const detail = [attempt.model, attempt.outcome, seconds + ' s', attempt.reason].filter(Boolean).join(' · ');
      list.append(element('li', detail));
    }
    row.querySelector('.step-body').append(list);
  }
  return [row];
}

function checkState(result, failure = 'Failed') {
  if (result === true) return 'Passed';
  if (result === false) return failure;
  return 'Not recorded';
}

function renderRemediation() {
  const {data: release, failed} = evidence.release;
  const pipeline = $('pipeline');
  $('release-badge').hidden = !release;
  pipeline.replaceChildren();
  renderReleaseChanges(release);
  if (!release) {
    $('release-status').textContent = failed ? 'Release report unavailable.' : 'No release decision recorded.';
    return;
  }
  const scope = release.update_evidence?.scope;
  const releaseTime = dateLabel(release.timestamp);
  $('release-status').textContent = [failed && 'Showing the last loaded decision', scope, releaseTime].filter(Boolean).join(' · ');
  updateBadge('release-badge', outcome(release.status), outcomeTone(release.status));

  const alert = evidence.alert.data;
  const report = evidence.scan.data;
  const connectionTime = Date.parse(alert?.finished_at) - Date.parse(release.timestamp);
  const linkedAlert = alert && alert.active_release && alert.active_release === release.active
    && release.status === alert.status && connectionTime >= 0 && connectionTime < 30000 ? alert : null;
  const scanTime = Date.parse(report?.timestamp);
  const linkedScan = linkedAlert?.delivery && report?.trigger?.delivery === linkedAlert.delivery
    && scanTime >= Date.parse(linkedAlert.received_at) && scanTime <= Date.parse(release.timestamp) ? report : null;

  const update = release.update_evidence;
  const rules = release.policy?.matchedRules || [];
  const actions = release.policy?.actions || [];
  const matchingIds = new Set(linkedAlert?.matches?.map(([id]) => id));
  const triggerPolicies = (linkedScan?.findings || []).filter(item => item.ecosystem === linkedAlert.ecosystem
    && matchingIds.has(item.id) && item.policy).map(item => item.policy);
  const triggerRules = [...new Set(triggerPolicies.flatMap(policy => policy.matchedRules || []))];
  const triggerActions = [...new Set(triggerPolicies.flatMap(policy => policy.actions || []))];
  const policyEvidence = triggerPolicies.length
    ? `Matched rules: ${triggerRules.join(', ') || 'None'} · Actions: ${triggerActions.map(humanize).join(', ') || 'None'}`
    : release.policy ? `Release rules: ${rules.join(', ') || 'None'} · Actions: ${actions.map(humanize).join(', ') || 'None'}`
      : 'No policy evaluation recorded.';
  const testsState = checkState(release.tests_passed);
  const preflight = release.tests_passed === false ? 'Skipped' : checkState(release.health_ok);
  const activated = checkState(release.activation_health_ok);
  const rescan = checkState(release.scans_complete, 'Incomplete');
  const finalTitle = release.status === 'rolled_back' ? 'Rollback' : release.status === 'promoted' ? 'Promote' : 'Promote or rollback';
  const finalState = release.status === 'promoted' ? 'Passed' : release.status === 'rolled_back' ? 'Recorded'
    : release.status === 'blocked' ? 'Skipped' : 'Not recorded';
  const finalEvidence = `${outcome(release.status)} · Active release at decision: ${release.active || 'Unknown'} · Candidate: ${release.candidate || 'Unknown'}`;
  pipeline.append(
    step('Alert', linkedAlert ? 'Recorded' : 'Not recorded', linkedAlert
      ? `${linkedAlert.repository} · ${linkedAlert.package} · ${linkedAlert.advisories.join(', ')}`
      : 'No pushed alert linked to this release.', linkedAlert?.received_at),
    step('Scan', linkedScan || Number.isFinite(update?.before_advisories) ? 'Recorded' : 'Not recorded',
      linkedScan ? `${outcome(linkedScan.status)} · ${linkedScan.checked_packages} packages · ${linkedScan.findings.length} advisories`
        : Number.isFinite(update?.before_advisories) ? `${update.before_advisories} baseline advisories`
          : 'No baseline scan counts recorded in the release report.', linkedScan?.timestamp),
    step('Policy decision', triggerPolicies.length || release.policy ? 'Recorded' : 'Not recorded', policyEvidence),
    step('Update', update?.changes?.length ? 'Staged' : 'Not recorded',
      update?.changes?.length ? `${update.changes.length} dependency changes in ${release.candidate || 'the candidate'}`
        : 'No version change evidence recorded.'),
    step('Tests', testsState, 'Candidate tests: ' + testsState),
    ...repairStep(release),
    step('Health', activated === 'Failed' ? 'Failed' : preflight,
      'Preflight health: ' + preflight + ' · Post-activation health: ' + activated),
    step('Rescan', rescan, `Coverage: ${rescan} · ${release.removed_findings.length} cleared · ${release.remaining_findings.length} remaining`),
    step(finalTitle, finalState, finalEvidence, release.timestamp),
    sourceFixStep(release),
  );
}

function projectName(path) {
  return path.split(/[\\/]/).filter(Boolean).at(-1) || path;
}

function timelineEvent(title, time, source, status, tone) {
  const row = element('li', undefined, 'timeline-event');
  const dot = element('span', undefined, 'event-dot');
  dot.dataset.tone = tone;
  dot.setAttribute('aria-hidden', 'true');
  const body = element('div', undefined, 'event-body');
  const heading = element('div', undefined, 'event-heading');
  heading.append(element('h3', title), badge(status, tone));
  const meta = element('p', undefined, 'event-meta secondary');
  if (source) meta.append(document.createTextNode(source + ' · '));
  meta.append(timestamp(time));
  body.append(heading, meta);
  row.append(dot, body);
  return {row, body};
}

function renderActivity() {
  const {data: decisions, failed: agentFailed} = evidence.agent;
  const {data: release, failed: releaseFailed} = evidence.release;
  const alert = evidence.alert.data;
  const report = evidence.scan.data;
  const entries = (decisions || []).slice(-5).map(decision => [
    projectName(decision.project), decision.timestamp, decision.source, outcome(decision.status), outcomeTone(decision.status),
  ]);
  if (alert) entries.push(['Alert for ' + alert.package, alert.finished_at || alert.received_at,
    'Pushed alert', alertOutcomes.get(alert.status) || outcome(alert.status), outcomeTone(alert.status)]);
  if (report) entries.push(['Dependency scan', report.timestamp, report.project, outcome(report.status), outcomeTone(report.status)]);
  entries.sort((a, b) => Date.parse(b[1]) - Date.parse(a[1]));
  const list = $('overview-activity');
  const rows = entries.slice(0, 3).map(entry => timelineEvent(...entry).row);
  if (agentFailed) rows.push(element('li', 'Java agent log unavailable.', 'empty'));
  if (!rows.length) rows.push(element('li', 'No activity recorded yet.', 'empty'));
  list.replaceChildren(...rows);

  $('decision-link').textContent = release ? outcome(release.status) : releaseFailed ? 'Unavailable' : 'No decision recorded';
  $('decision-link').dataset.tone = outcomeTone(release?.status);
  const updates = release?.status === 'promoted' && release.update_evidence?.changes?.length;
  $('decision-detail').textContent = release
    ? [updates && `${updates} ${updates === 1 ? 'dependency' : 'dependencies'} updated`, dateLabel(release.timestamp)].filter(Boolean).join(' · ')
    : '';
}

const eventPageSize = 30;
let visibleEvents = eventPageSize;

function renderAgentTimeline() {
  const {data: decisions, failed} = evidence.agent;
  const target = $('agent-events');
  target.replaceChildren();
  $('agent-more').hidden = true;
  if (!decisions?.length) {
    $('agent-summary').textContent = failed ? 'Unable to load decision log.'
      : decisions ? 'The decision log is empty.' : 'No Java decision log found.';
    target.append(element('li', decisions || failed ? 'Agent decisions will appear here when available.'
      : 'Start a Java agent or set GUARDPOLICY_AGENT_LOG to its --log file.', 'empty'));
    return;
  }
  const source = $('agent-source').value;
  const project = $('agent-project').value;
  const filtered = decisions.filter(event => (!source || source === event.source) && (!project || project === event.project));
  const visible = filtered.slice(-visibleEvents).reverse();
  $('agent-summary').textContent = `Showing ${visible.length} of ${filtered.length} matching decisions`;
  if (!visible.length) target.append(element('li', 'No decisions match these filters.', 'empty'));
  for (const event of visible) {
    const {row, body} = timelineEvent(projectName(event.project), event.timestamp,
      event.source, outcome(event.status), outcomeTone(event.status));
    const fields = element('dl', undefined, 'detail-list');
    fields.append(detailRow('Matched rules', event.matchedRules?.join(', ') || 'None'),
      detailRow('Actions', event.actions?.map(humanize).join(', ') || 'None'));
    if (event.activeRelease) fields.append(detailRow('Active release', event.activeRelease));
    if (event.suppressed?.length) fields.append(detailRow('Diagnostics', event.suppressed.join(', ')));
    body.append(fields);
    target.append(row);
  }
  $('agent-more').hidden = filtered.length <= visibleEvents;
}

function renderAgent() {
  const {data: decisions, failed} = evidence.agent;
  notice('agent-notice', failed && decisions ? 'Decision log unavailable. Showing the last loaded events.' : '');
  const projects = new Map();
  for (const decision of decisions || []) {
    const worker = projects.get(decision.project) || {count: 0};
    worker.count += 1;
    worker.latest = decision;
    projects.set(decision.project, worker);
  }
  updateOptions($('agent-project'), 'All projects', [...projects.keys()], projectName);
  const count = projects.size;
  $('worker-summary').textContent = count ? `${count} ${count === 1 ? 'project' : 'projects'} in this decision log` : 'No observed workers.';
  $('worker-list').replaceChildren(...Array.from(projects, ([project, worker]) => {
    const row = element('li');
    const marker = element('span', undefined, 'worker-icon');
    marker.append(icon('agent'));
    const content = element('div');
    content.append(element('h3', projectName(project)), element('p', project, 'secondary path'),
      element('small', `${worker.count} ${worker.count === 1 ? 'decision' : 'decisions'} · ${outcome(worker.latest.status)}`, 'secondary'));
    row.append(marker, content);
    return row;
  }));
  renderAgentTimeline();
}

for (const id of ['agent-source', 'agent-project']) {
  $(id).addEventListener('change', () => {
    visibleEvents = eventPageSize;
    renderAgentTimeline();
  });
}
$('agent-more').addEventListener('click', () => {
  visibleEvents += eventPageSize;
  renderAgentTimeline();
  if ($('agent-more').hidden) {
    const target = $('agent-events').lastElementChild;
    target?.setAttribute('tabindex', '-1');
    target?.focus();
  }
});

function codeLines(hints) {
  const pre = element('pre', undefined, 'code-block');
  pre.tabIndex = 0;
  pre.setAttribute('aria-label', 'Ranked source lines');
  const code = element('code');
  for (const hint of [...hints].sort((a, b) => a.line - b.line)) {
    const line = element('span', undefined, 'code-line');
    const rank = hints.indexOf(hint) + 1;
    line.title = 'Attention rank ' + rank;
    line.append(element('span', String(hint.line), 'line-number'),
      element('span', hint.text ?? 'Source text unavailable', 'line-text'),
      element('span', 'Rank ' + rank, 'line-rank'));
    code.append(line);
  }
  pre.append(code);
  return pre;
}

function functionCard(item, flagged, threshold) {
  const node = element('article', undefined, 'source-function');
  const header = element('div', undefined, 'function-heading');
  const location = item.file + ':' + item.start + (item.end > item.start ? '-' + item.end : '');
  const label = element('div');
  label.append(element('h3', item.name || location));
  if (item.name) label.append(element('p', location, 'secondary'));
  if (item.truncated) label.append(badge('Truncated'));
  const findings = item.analyzer_findings ?? [];
  const badges = element('div', undefined, 'function-badges');
  if (flagged) badges.append(badge('Needs review', 'warn'));
  badges.append(badge(findings.length ? 'Corroborated' : 'Model only', findings.length ? 'warn' : 'neutral'));
  header.append(label, badges);
  const probability = element('div', undefined, 'function-score');
  const score = element('span', 'Model probability', 'secondary');
  probability.append(score, scoreCell(item.probability));
  if (Number.isFinite(threshold)) probability.append(element('small', 'Review threshold ' + scoreLabel(threshold), 'secondary'));
  node.append(header, probability);
  if (item.suspicious_lines?.length) {
    node.append(element('h4', 'Top suspicious lines'), codeLines(item.suspicious_lines));
  }
  if (findings.length) {
    const list = element('dl', undefined, 'detail-list');
    for (const finding of findings) {
      const severity = finding.tool === 'flawfinder' ? 'level ' + finding.severity : finding.severity;
      list.append(detailRow(`${finding.tool} ${finding.rule_id} · Line ${finding.line} · ${severity}`, finding.message));
    }
    node.append(element('h4', 'Static analyzer findings', 'analyzer-heading'), list);
  }
  return node;
}

function renderSource() {
  const {data: review, failed} = evidence.source;
  const list = $('source-list');
  list.replaceChildren();
  $('source-count').hidden = !review;
  $('source-commit').hidden = !review?.commit;
  $('source-files').hidden = !review?.files;
  $('source-skipped').hidden = true;
  notice('source-notice', failed && review ? 'Source report unavailable. Showing the last loaded review.' : '');
  if (!review) {
    $('source-model').textContent = failed ? 'Source review unavailable.' : 'No source review recorded.';
    notice('source-empty', failed ? 'Refresh after checking the source report.'
      : 'Run GuardPolicy LineVul in GitHub Actions or attach a local review.');
    return;
  }
  const flagged = review.findings.length;
  $('source-model').textContent = review.model + ' · C/C++' + (review.run_id ? ' · GitHub Actions' : '');
  if (review.commit) {
    const commit = element('code', review.commit);
    const metadata = $('source-commit');
    metadata.replaceChildren('Commit ', commit);
    if (review.timestamp) metadata.append(' · ', timestamp(review.timestamp));
  }
  if (review.files) {
    $('source-files-count').textContent = `${review.files.length} C/C++ ${review.files.length === 1 ? 'file' : 'files'}`;
    $('source-files-list').replaceChildren(...review.files.map(file => element('li', file)));
  }
  updateBadge('source-count', `${flagged} flagged ${flagged === 1 ? 'line' : 'lines'}`, flagged ? 'warn' : 'neutral');
  const functions = review.functions || [];
  const hasNativeFunctions = functions.length > 0;
  notice('source-empty', flagged ? '' : hasNativeFunctions ? 'No ranked lines flagged.' : 'No functions flagged.');
  if (review.skipped_files?.length) {
    $('source-skipped').replaceChildren(...review.skipped_files.map(item =>
      element('li', typeof item === 'string' ? item : [item.file, item.reason].filter(Boolean).join(' · '))));
    $('source-skipped').hidden = false;
  }
  if (!hasNativeFunctions) {
    for (const item of review.findings) {
      const article = element('article', undefined, 'source-function');
      const probability = element('div', undefined, 'function-score');
      probability.append(element('span', 'Model probability', 'secondary'), scoreCell(item.confidence));
      article.append(element('h3', item.file + ':' + item.line), probability, codeLines([item]));
      list.append(article);
    }
    return;
  }
  for (const item of [...functions].sort((a, b) => b.probability - a.probability)) {
    const flaggedFunction = Number.isFinite(review.threshold) && Number.isFinite(item.probability)
      ? item.probability >= review.threshold
      : review.findings.some(finding => finding.file === item.file && finding.line >= item.start && finding.line <= item.end);
    list.append(functionCard(item, flaggedFunction, review.threshold));
  }
}

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const records = (items, predicate) => Array.isArray(items) && items.every(item => isObject(item) && predicate(item));
const strings = items => Array.isArray(items) && items.every(item => typeof item === 'string');
const optionalStrings = items => items === undefined || strings(items);
const policyShape = policy => policy === undefined || (isObject(policy) && optionalStrings(policy.actions) && optionalStrings(policy.matchedRules));
const advisoryTuples = items => Array.isArray(items) && items.every(item => strings(item) && item.length === 3);
const validators = {
  scan: data => isObject(data?.inventory) && records(data.inventory.dependencies, item => typeof item.ecosystem === 'string')
    && Array.isArray(data.inventory.manifests) && Array.isArray(data.inventory.warnings)
    && records(data.findings, item => typeof item.id === 'string' && typeof item.package === 'string'
      && typeof item.ecosystem === 'string' && policyShape(item.policy) && optionalStrings(item.fixed_versions))
    && optionalStrings(data.enrichment_errors) && typeof data.project === 'string',
  release: data => typeof data?.status === 'string' && advisoryTuples(data.removed_findings)
    && advisoryTuples(data.remaining_findings) && policyShape(data.policy)
    && (data.update_evidence?.changes === undefined || records(data.update_evidence.changes, change => typeof change.package === 'string')),
  health: data => isObject(data?.service) && isObject(data.release),
  alert: data => typeof data?.status === 'string' && strings(data.advisories)
    && (data.matches === undefined || (Array.isArray(data.matches) && data.matches.every(strings))),
  agent: data => records(data, event => typeof event.project === 'string' && optionalStrings(event.actions)
    && optionalStrings(event.matchedRules) && optionalStrings(event.suppressed)),
  source: data => records(data?.findings, item => typeof item.file === 'string' && Number.isInteger(item.line))
    && typeof data.model === 'string' && optionalStrings(data.files)
    && (data.skipped_files === undefined || Array.isArray(data.skipped_files))
    && (data.functions === undefined || records(data.functions, item => typeof item.file === 'string'
      && (item.suspicious_lines === undefined || records(item.suspicious_lines, hint => Number.isInteger(hint.line)))
      && (item.analyzer_findings === undefined || records(item.analyzer_findings, finding => Number.isInteger(finding.line)
        && [finding.tool, finding.rule_id, finding.severity, finding.message].every(value => typeof value === 'string'))))),
};
const endpoints = {
  scan: '/api/report', release: '/api/release', health: '/api/health',
  alert: '/api/alert', agent: '/api/agent-log', source: '/api/source-review',
};
const evidence = Object.fromEntries(Object.keys(endpoints).map(key => [key, {data: null, raw: undefined, failed: false}]));

async function loadEvidence(key, path) {
  const entry = evidence[key];
  const previousFailure = entry.failed;
  try {
    const response = await fetch(path, {cache: 'no-store', signal: AbortSignal.timeout(7000)});
    if (!response.ok) throw new Error('Evidence request failed');
    const raw = await response.text();
    if (raw !== entry.raw) {
      const data = JSON.parse(raw);
      if (data !== null && !validators[key](data)) throw new Error('Unexpected evidence format');
      entry.raw = raw;
      entry.data = data;
      entry.failed = false;
      return key;
    }
    entry.failed = false;
  } catch {
    entry.failed = true;
  }
  if (entry.failed !== previousFailure) return key;
  return null;
}

async function refresh(manual = false) {
  if (refreshing) return;
  refreshing = true;
  $('refresh').setAttribute('aria-disabled', 'true');
  if (manual) $('refresh-announcement').textContent = 'Refreshing dashboard.';
  try {
    const changed = new Set(await Promise.all(Object.entries(endpoints).map(([key, path]) => loadEvidence(key, path))));
    if (changed.has('scan')) renderScan();
    if (changed.has('scan') || changed.has('release') || changed.has('alert')) renderRemediation();
    if (changed.has('alert')) renderAlert();
    if (changed.has('agent')) renderAgent();
    if (changed.has('source')) renderSource();
    if (['scan', 'release', 'alert', 'agent'].some(key => changed.has(key))) renderActivity();
    renderSystem();
    const now = new Date();
    $('last-updated').textContent = dateLabel(now);
    $('last-updated').title = now.toISOString();
    if (manual) $('refresh-announcement').textContent = 'Dashboard refreshed.';
  } finally {
    $('refresh').setAttribute('aria-disabled', 'false');
    refreshing = false;
  }
}

$('refresh').addEventListener('click', () => refresh(true));
refresh();
setInterval(() => {
  if (currentPage === 'overview' || currentPage === 'agent') refresh();
}, 30000);
