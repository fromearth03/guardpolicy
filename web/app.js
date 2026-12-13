'use strict';

const $ = id => document.getElementById(id);
const integer = new Intl.NumberFormat();
const dateFormat = new Intl.DateTimeFormat(undefined, {dateStyle: 'medium', timeStyle: 'medium'});
const relativeFormat = new Intl.RelativeTimeFormat(undefined, {numeric: 'auto'});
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
  findings: ['Advisory Findings', 'Advisory records for resolved dependency versions'],
  remediation: ['Maintenance', 'Scan evidence, dependency changes and release checks'],
  agent: ['Agent', 'Scheduled and webhook-triggered decisions from the Java agent'],
  'source-review': ['Source Review', 'C/C++ function scores and ranked lines for human review'],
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

function recordedDate(value) {
  const date = new Date(value);
  return value && Number.isFinite(date.valueOf()) ? date : null;
}

function absoluteDate(date) {
  return dateFormat.format(date);
}

function relativeDate(date) {
  const seconds = (date - Date.now()) / 1000;
  for (const [unit, length] of [['year', 31536000], ['month', 2592000], ['day', 86400],
    ['hour', 3600], ['minute', 60], ['second', 1]]) {
    if (Math.abs(seconds) >= length || unit === 'second') {
      return relativeFormat.format(Math.trunc(seconds / length), unit);
    }
  }
}

function dateLabel(value) {
  const date = recordedDate(value);
  return date ? relativeDate(date) + ' · ' + absoluteDate(date) : 'Time not recorded';
}

function timestamp(value, relative = true) {
  const date = recordedDate(value);
  const node = element('time', date ? (relative ? dateLabel(value) : absoluteDate(date)) : 'Time not recorded');
  if (date) {
    node.dateTime = date.toISOString();
    node.title = node.dateTime;
  }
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
  const link = markExplanation(element('a', id, 'advisory-link'), 'col-advisory');
  link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(id);
  return link;
}

function badge(label, tone, explanation) {
  const node = markExplanation(element('span', label, 'badge'), explanation);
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

function appendValue(node, value) {
  if (value instanceof Node) {
    node.append(value);
  } else if (typeof value === 'string' && value.length > 180) {
    const details = element('details', undefined, 'expand-text');
    const summary = markExplanation(element('summary', 'Read full text'), 'expand-text');
    summary.prepend(element('span', value.slice(0, 150).trim() + '…', 'text-preview'), ' ');
    details.append(summary, element('div', value, 'expanded-text'));
    node.append(details);
  } else {
    node.textContent = value ?? '';
  }
  return node;
}

function detailRow(label, value, explanation) {
  const row = element('div', undefined, 'detail-row');
  if (explanation) markExplanation(row, explanation, true);
  row.append(element('dt', label), appendValue(element('dd'), value));
  return row;
}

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
  document.title = 'SgrA* | ' + title;
  if (moveFocus) {
    window.scrollTo(0, 0);
    $('page-title').focus({preventScroll: true});
  }
}
window.addEventListener('hashchange', () => updateNavigation(true));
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
      markExplanation(row, 'ecosystem-bar');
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

const yesNo = value => value === true ? 'Yes' : value === false ? 'No' : 'Unknown';

function findingDetails(item, detailId) {
  const row = element('tr', undefined, 'finding-details');
  row.id = detailId;
  const cell = element('td');
  cell.colSpan = 6;
  const content = element('div', undefined, 'finding-details-body');
  if (item.summary) content.append(element('p', item.summary));
  const fields = element('dl', undefined, 'detail-list');
  fields.append(
    detailRow('Fixed versions', element('code', item.fixed_versions?.join(', ') || 'None listed')),
    detailRow('Attacks seen (CISA KEV)', yesNo(item.kev)),
    detailRow('Public exploit (Exploit-DB)', yesNo(item.public_exploit)),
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
    const toggle = markExplanation(element('button', undefined, 'row-toggle'), 'finding-detail');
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
    const version = element('small', nameOf(item.ecosystem) + ' · ');
    version.append(element('code', item.version));
    name.append(element('strong', item.package), version);
    markExplanation(name, 'col-package');
    const finding = element('td');
    finding.append(advisoryLink(item.id));
    if (item.cve && item.cve !== item.id) finding.append(advisoryLink(item.cve));
    if (item.kev === true) finding.append(badge('Attacks seen', 'critical', 'finding-kev'));
    if (item.public_exploit === true) finding.append(badge('Public exploit', 'warn', 'finding-exploit'));
    if (item.summary) {
      const summary = element('small', item.summary, 'summary-snippet');
      summary.title = item.summary;
      finding.append(summary);
    }
    const severity = severityOf(item.cvss);
    const severityCell = markExplanation(element('td'), 'col-cvss');
    const severityLabel = Number.isFinite(item.cvss) ? severityNames.get(severity) + ' ' + item.cvss.toFixed(1) : 'Unscored';
    severityCell.append(badge(severityLabel, severity, 'col-cvss'));
    const epss = markExplanation(element('td'), 'col-epss');
    epss.append(scoreCell(item.epss));
    const policy = markExplanation(element('td'), 'col-policy');
    const primary = primaryAction(item);
    policy.append(badge(primary, ['Block deployment', 'Urgent review'].includes(primary) ? 'warn' : 'neutral', 'col-policy'));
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
    $('project').removeAttribute('title');
    $('scan-time').textContent = 'No scan timestamp';
    $('scan-absolute').replaceChildren();
    $('ecosystem-count').textContent = 'Resolved inventory';
    $('urgent').textContent = 'No urgent-review count';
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
  refreshScanTime(report.timestamp);
  $('project').title = report.project;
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
  $('warning-list').replaceChildren(...warnings.map(warning => appendValue(element('li'), warning)));
  $('warnings').hidden = warnings.length === 0;
}

function refreshScanTime(value) {
  const date = recordedDate(value);
  $('scan-time').textContent = date ? relativeDate(date) : 'Time not recorded';
  $('scan-absolute').replaceChildren(timestamp(value, false));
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
  } else if (release?.active) {
    const prefix = liveRelease?.state === 'unavailable' || failed ? 'Pointer unavailable. Last recorded '
      : 'Last recorded ';
    showState('active', release.active, prefix + dateLabel(release.timestamp));
  } else if (liveRelease?.state === 'not_configured' && !failed) {
    showState('active', 'Monitoring off', 'No release store configured');
  } else {
    showState('active', 'Unavailable', 'Could not verify the active release', 'warn');
  }

  const incomplete = Object.values(evidence).some(entry => entry.failed);
  showConnection(Boolean(evidence.scan.data), incomplete, 'App health: ' + label);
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
    target.append(detailRow('Affected version', element('code', versions.join(', '))));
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
  details.append(markExplanation(element('summary', label + ' (' + records.length + ')'), 'release-advisories'), list);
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
    const row = markExplanation(element('li'), 'changes');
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
    [promoted ? 'Still open in promoted release' : 'Remaining in candidate', release.remaining_findings],
  ]) {
    advisories.append(records.length ? listAdvisories(label, records)
      : element('p', label + ' (0)', 'advisory-empty secondary'));
  }
  const skipped = release.skipped_updates || evidence?.skipped || [];
  if (skipped.length) {
    const details = element('details', undefined, 'advisory-details');
    const list = element('ul');
    list.append(...skipped.map(reason => element('li', reason)));
    details.append(markExplanation(element('summary', `Packages that need a person (${skipped.length})`), 'skipped-updates'), list);
    advisories.append(details);
  }
}

function step(title, state, description, time, link) {
  const tones = {Passed: 'good', Recorded: 'good', Staged: 'good', Failed: 'critical', Incomplete: 'warn',
    Merged: 'good', 'Already fixed': 'good', Skipped: 'neutral', 'Not recorded': 'neutral'};
  const tone = tones[state] || 'neutral';
  const row = markExplanation(element('li', undefined, 'pipeline-step'), 'pipeline-step', true);
  const symbol = element('span', undefined, 'step-icon');
  symbol.dataset.tone = tone;
  symbol.append(icon(tone === 'good' ? 'check' : tone === 'neutral' ? 'dash' : 'alert'));
  const heading = element('div', undefined, 'step-heading');
  heading.append(element('h3', title), badge(state, tone, 'pipeline-step'));
  const body = element('div', undefined, 'step-body');
  const date = timestamp(time);
  date.className = 'step-time secondary';
  const detail = appendValue(element('div', undefined, 'step-description secondary'), description);
  if (link) detail.prepend(link, ' · ');
  body.append(heading, detail, date);
  row.append(symbol, body);
  return row;
}

const fixStates = new Map([
  ['merged', 'Merged'], ['already_fixed', 'Already fixed'], ['open', 'Open'], ['queued', 'Queued'],
  ['closed', 'Closed'], ['head_changed', 'Head changed'], ['failed', 'Failed'],
]);

function fixLink(fix) {
  if (Number.isSafeInteger(fix.number) && fix.number > 0 &&
      /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*$/.test(fix.url) &&
      fix.url.endsWith('/' + fix.number)) {
    const link = markExplanation(element('a', 'PR #' + fix.number, 'advisory-link'), 'repair-pr');
    link.href = fix.url;
    return link;
  }
  return null;
}

function fixStatus(fix) {
  const result = element('span');
  const link = fixLink(fix);
  if (link) result.append(link, ' · ');
  result.append(fixStates.get(fix.status) || 'Status unknown');
  return result;
}

function sourceFixStep(release) {
  const fix = release.source_fix;
  if (!fix) return step('Source fix', release.status === 'promoted' ? 'Not recorded' : 'Skipped',
    release.status === 'promoted' ? 'No source publishing result is available.' : 'Source publishing requires a promotion.');
  return step('Source fix', fixStates.get(fix.status) || 'Not recorded', fix.message, release.timestamp, fixLink(fix));
}

function attemptsFrom(value) {
  return Array.isArray(value) ? value.filter(attempt => typeof attempt?.outcome === 'string') : [];
}

function renderAttempts(list, attempts) {
  list.replaceChildren(...attempts.map(attempt => {
    const seconds = Number.isFinite(attempt.elapsed_seconds) ? attempt.elapsed_seconds.toFixed(3) + ' s' : '';
    const label = [attempt.model, humanize(attempt.outcome), seconds].filter(Boolean).join(' · ');
    const row = markExplanation(element('li'), 'repair-attempt');
    row.append(element('span', label));
    if (attempt.reason) row.append(appendValue(element('div', undefined, 'secondary'), attempt.reason));
    return row;
  }));
}

function attemptList(attempts) {
  const list = element('ul', undefined, 'attempts');
  renderAttempts(list, attempts);
  return list;
}

function repairStep(release) {
  const attempts = attemptsFrom(release.llm_attempts);
  const unavailable = release.llm_unavailable_reason;
  if (!attempts.length && !unavailable && !release.llm_patch) return [];
  const state = attempts.some(attempt => attempt.outcome === 'ok') ? 'Recorded'
    : attempts.some(attempt => attempt.model) ? 'Failed' : 'Skipped';
  const summary = unavailable || (attempts.length ? 'Recorded repair attempts' : 'No model requests recorded.');
  const row = step('Code repair', state, summary, release.timestamp);
  if (attempts.length) row.querySelector('.step-body').append(attemptList(attempts));
  return [row];
}

function renderRepair() {
  const release = evidence.release.data;
  const event = evidence.agent.data?.findLast(entry => attemptsFrom(entry.llmAttempts).length || entry.llmPatchApproved);
  const releaseAttempts = attemptsFrom(release?.llm_attempts);
  const hasReleaseRepair = release && (release.llm_patch || release.llm_unavailable_reason || releaseAttempts.length);
  const useRelease = hasReleaseRepair && (!event || Date.parse(release.timestamp) >= Date.parse(event.timestamp));
  const attempts = useRelease ? releaseAttempts : attemptsFrom(event?.llmAttempts);
  const approved = useRelease ? release.llm_patch_approved : event?.llmPatchApproved;
  const verified = useRelease && release.llm_patch_verified;
  const fix = useRelease ? release.source_fix : event?.sourceFix;
  const unavailable = useRelease ? release.llm_unavailable_reason : null;
  const latestTime = useRelease ? release.timestamp : event?.timestamp;
  const count = attempts.filter(attempt => attempt.model).length;
  const capReached = attempts.some(attempt => attempt.outcome === 'daily_cap_reached');
  const cooldown = attempts.find(attempt => attempt.outcome === 'cooldown');
  const cooldownReason = cooldown?.reason || (/cool-down/i.test(unavailable || '') ? unavailable : '');
  const until = recordedDate(cooldownReason?.match(/until (\S+)/i)?.[1]);
  const cooling = until ? until > Date.now() : Boolean(cooldown || cooldownReason);

  let label = 'No repair evidence';
  let tone = 'neutral';
  if (approved) [label, tone] = ['Approved', 'good'];
  else if (verified) [label, tone] = ['Needs review', 'warn'];
  else if (cooling) [label, tone] = ['Cooling down', 'warn'];
  else if (capReached) [label, tone] = ['Daily cap reached', 'warn'];
  else if (count || useRelease) [label, tone] = ['Attempt recorded', 'neutral'];
  else if (release?.llm_available === true) [label, tone] = ['Available', 'good'];
  else if (release?.llm_available === false) [label, tone] = ['Unavailable at decision', 'warn'];

  const attemptCount = count ? count + (count === 1 ? ' model request recorded' : ' model requests recorded')
    : 'No model requests recorded';
  showState('llm', label, fix ? 'Pull request ' + (fixStates.get(fix.status) || 'status unknown').toLowerCase() : attemptCount, tone);
  updateBadge('repair-status', label, tone);
  $('repair-details').replaceChildren(
    detailRow('Latest recorded attempts', attemptCount, 'repair-attempt'),
    detailRow('Daily cap usage', capReached ? 'Limit reached at this decision' : 'Daily total unavailable in release evidence', 'repair-cap'),
    detailRow('Cool-down', until ? (cooling ? 'Ends ' : 'Ended ') + dateLabel(until) : cooldownReason || 'No cool-down recorded', 'repair-cooldown'),
    detailRow('Latest patch / PR', fix ? fixStatus(fix) : verified ? 'Verified patch awaiting human review'
      : count ? 'No pull request recorded for these attempts' : 'No patch or pull request recorded', 'repair-pr'),
    detailRow('Decision time', latestTime ? timestamp(latestTime) : 'No repair decision timestamp'),
  );
  if (unavailable && unavailable !== cooldownReason) {
    $('repair-details').append(detailRow('Availability', unavailable));
  }
  renderAttempts($('repair-attempts'), attempts);
  $('repair-attempts').hidden = attempts.length === 0;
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
  const finalEvidence = element('span');
  finalEvidence.append(outcome(release.status) + ' · Active release at decision: ', element('code', release.active || 'Unknown'),
    ' · Candidate: ', element('code', release.candidate || 'Unknown'));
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
  const row = markExplanation(element('li', undefined, 'timeline-event'), 'timeline-item', true);
  const dot = element('span', undefined, 'event-dot');
  dot.dataset.tone = tone;
  dot.setAttribute('aria-hidden', 'true');
  const body = element('div', undefined, 'event-body');
  const heading = element('div', undefined, 'event-heading');
  heading.append(element('h3', title), badge(status, tone, 'timeline-item'));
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
  const groups = groupDecisions(decisions || []).slice(-6).reverse();
  const rows = groups.map(feedItem);
  if (!rows.length && evidence.scan.data) {
    const report = evidence.scan.data;
    rows.push(feedItem({title: report.findings.length ? 'Scan found vulnerable packages' : 'Routine scan, nothing found',
      detail: '', tone: outcomeTone(report.status), count: 1, first: report.timestamp, last: report.timestamp,
      sources: new Set(['scan'])}));
  }
  if (agentFailed) rows.push(element('li', 'Java agent log unavailable.', 'empty'));
  if (!rows.length) rows.push(element('li', 'No activity recorded yet.', 'empty'));
  $('overview-activity').replaceChildren(...rows);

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
  const emptyRow = text => {
    const row = element('tr');
    const cell = element('td', text, 'empty');
    cell.colSpan = 5;
    row.append(cell);
    return row;
  };
  if (!decisions?.length) {
    $('agent-summary').textContent = failed ? 'Unable to load decision log.'
      : decisions ? 'The decision log is empty.' : 'No Java decision log found.';
    target.append(emptyRow(decisions || failed ? 'Agent decisions will appear here when available.'
      : 'Start a Java agent or set GUARDPOLICY_AGENT_LOG to its --log file.'));
    return;
  }
  const source = $('agent-source').value;
  const project = $('agent-project').value;
  const filtered = decisions.filter(event => (!source || source === event.source) && (!project || project === event.project));
  const visible = filtered.slice(-visibleEvents).reverse();
  $('agent-summary').textContent = `Showing ${visible.length} of ${filtered.length} matching decisions`;
  if (!visible.length) target.append(emptyRow('No decisions match these filters.'));
  let routineRun = null;
  for (const event of visible) {
    const routine = event.status === 'clean' && !event.matchedRules?.length && !attemptsFrom(event.llmAttempts).length;
    if (routine && routineRun?.project === event.project) {
      routineRun.count += 1;
      routineRun.title.textContent = `${integer.format(routineRun.count)} routine scans, nothing found`;
      continue;
    }
    const [title, , tone] = describeDecision(event);
    const row = markExplanation(element('tr', undefined, 'decision-row'), 'timeline-item', true);
    row.dataset.tone = tone;
    const outcomeCell = element('td');
    const heading = element('span', routine ? 'Routine scan, nothing found' : title, 'decision-title');
    outcomeCell.append(heading, element('small', `${projectName(event.project)} · ${outcome(event.status)}`, 'secondary'));
    const notes = element('div', undefined, 'decision-notes');
    if (event.suppressed?.length) notes.append(element('span', event.suppressed.join('; ')));
    const attempts = attemptsFrom(event.llmAttempts);
    if (attempts.length) notes.append(element('span', attempts.map(attempt => `${attempt.model}: ${attempt.outcome}`).join(', ')));
    if (event.sourceFix && (attempts.length || event.llmPatchApproved)) notes.append(fixStatus(event.sourceFix));
    if (event.actions?.length) notes.append(element('span', 'Actions: ' + event.actions.map(humanize).join(', '), 'secondary'));
    row.append(cellText(timestamp(event.timestamp), 'nowrap'), cellText(sourceName(event.source), 'secondary'), outcomeCell,
      cellText(event.matchedRules?.length ? event.matchedRules.map(ruleName).join(' · ') : '–', 'secondary'),
      cellText(notes.childElementCount ? notes : '–'));
    routineRun = routine ? {count: 1, project: event.project, title: heading} : null;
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
    const row = markExplanation(element('li'), 'workers');
    const marker = element('span', undefined, 'worker-icon');
    marker.append(icon('agent'));
    const content = element('div');
    content.append(element('h3', projectName(project)), element('p', project, 'secondary path'),
      element('small', `${worker.count} ${worker.count === 1 ? 'decision' : 'decisions'} · ${outcome(worker.latest.status)}`, 'secondary'));
    row.append(marker, content);
    return row;
  }));
  renderAgentStats(decisions);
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
  const pre = markExplanation(element('pre', undefined, 'code-block'), 'source-lines');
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
  const node = markExplanation(element('article', undefined, 'source-function'), 'source-function', true);
  const header = element('div', undefined, 'function-heading');
  const location = item.file + ':' + item.start + (item.end > item.start ? '-' + item.end : '');
  const label = element('div');
  label.append(element('h3', item.name || location));
  if (item.name) label.append(element('p', location, 'secondary'));
  if (item.truncated) label.append(badge('Truncated', 'neutral', 'source-truncated'));
  const findings = item.analyzer_findings ?? [];
  const badges = element('div', undefined, 'function-badges');
  if (flagged) badges.append(badge('Needs review', 'warn', 'source-flag'));
  const agreement = !findings.length ? 'Model only' : flagged ? 'Corroborated' : 'Checker only';
  badges.append(badge(agreement, findings.length ? 'warn' : 'neutral', 'source-corroboration'));
  header.append(label, badges);
  const probability = markExplanation(element('div', undefined, 'function-score'), 'source-probability', true);
  const score = element('span', 'Model probability', 'secondary');
  probability.append(score, scoreCell(item.probability));
  if (Number.isFinite(threshold)) probability.append(element('small', 'Review threshold ' + scoreLabel(threshold), 'secondary'));
  node.append(header, probability);
  if (item.suspicious_lines?.length) {
    node.append(element('h4', 'Top suspicious lines'), codeLines(item.suspicious_lines));
  }
  if (findings.length) {
    node.append(element('h4', 'Static analyzer findings', 'analyzer-heading'), analyzerList(findings));
  }
  return node;
}

function analyzerList(findings) {
  const list = markExplanation(element('dl', undefined, 'detail-list'), 'source-analyzers', true);
  for (const finding of findings) {
    const severity = finding.tool === 'flawfinder' ? 'level ' + finding.severity : finding.severity;
    const place = (finding.file ? finding.file + ' · ' : '') + 'Line ' + finding.line;
    list.append(detailRow(`${finding.tool} ${finding.rule_id} · ${place} · ${severity}`, finding.message));
  }
  return list;
}

function renderSource() {
  const {data: review, failed} = evidence.source;
  const list = $('source-list');
  list.replaceChildren();
  $('source-index').replaceChildren();
  $('source-count').hidden = !review;
  $('source-commit').hidden = !review?.commit;
  $('source-files').hidden = !review?.files;
  $('source-skipped').hidden = true;
  $('source-other').hidden = true;
  notice('source-notice', failed && review ? 'Source report unavailable. Showing the last loaded review.' : '');
  if (!review) {
    $('source-model').textContent = failed ? 'Source review unavailable.' : 'No source review recorded.';
    notice('source-empty', failed ? 'Refresh after checking the source report.'
      : 'Run the SgrA* LineVul workflow or attach a local C/C++ review report.');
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
  const others = review.other_findings ?? [];
  $('source-other').hidden = !others.length;
  if (others.length) {
    $('source-other').replaceChildren(
      element('h3', 'Static analyzer findings outside reviewed functions'), analyzerList(others));
  }
  if (!hasNativeFunctions) {
    for (const item of review.findings) {
      const article = markExplanation(element('article', undefined, 'source-function'), 'source-function', true);
      const probability = markExplanation(element('div', undefined, 'function-score'), 'source-probability', true);
      probability.append(element('span', 'Model probability', 'secondary'), scoreCell(item.confidence));
      article.append(element('h3', item.file + ':' + item.line), probability, codeLines([item]));
      list.append(article);
    }
    return;
  }
  const index = $('source-index');
  const sorted = [...functions].sort((a, b) => b.probability - a.probability);
  const show = (item, flaggedFunction, button) => {
    list.replaceChildren(functionCard(item, flaggedFunction, review.threshold));
    for (const node of index.querySelectorAll('button')) node.setAttribute('aria-pressed', String(node === button));
  };
  index.replaceChildren(...sorted.map((item, position) => {
    const flaggedFunction = Number.isFinite(review.threshold) && Number.isFinite(item.probability)
      ? item.probability >= review.threshold
      : review.findings.some(finding => finding.file === item.file && finding.line >= item.start && finding.line <= item.end);
    const entry = element('li');
    const button = element('button', undefined, 'source-entry');
    button.type = 'button';
    button.dataset.flagged = String(flaggedFunction);
    button.append(element('strong', item.name || item.file), element('span', `${item.file}:${item.start}`, 'secondary'), scoreCell(item.probability));
    button.addEventListener('click', () => show(item, flaggedFunction, button));
    entry.append(button);
    if (position === 0) queueMicrotask(() => show(item, flaggedFunction, button));
    return entry;
  }));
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
    && optionalStrings(data.skipped_updates) && optionalStrings(data.update_evidence?.skipped)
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
function sourceName(source) {
  return {SCHEDULE: 'scheduled', WEBHOOK: 'GitHub webhook', MANUAL: 'manual run'}[source] || humanize(source).toLowerCase();
}

function plural(count, word, many = word + 's') {
  return `${integer.format(count)} ${count === 1 ? word : many}`;
}

function ruleName(rule) {
  return String(rule).replace(/^\d+\s+/, '');
}

function versionDiff(from, to) {
  const diff = element('span', undefined, 'version-diff');
  diff.append(element('del', from), icon('arrow'), element('ins', to));
  return diff;
}

function successfulAttempt(attempts) {
  return attempts.find(attempt => attempt.outcome === 'ok');
}

function seconds(value) {
  return Number.isFinite(value) ? `${Math.round(value)} s` : '';
}

function renderHero() {
  const report = evidence.scan.data;
  const release = evidence.release.data;
  const findings = report?.findings || [];
  const packages = new Set(findings.map(item => `${item.ecosystem}:${item.package}`)).size;
  const severe = findings.filter(item => ['critical', 'high'].includes(severityOf(item.cvss))).length;
  const update = release?.update_evidence;
  const fixed = Number.isFinite(update?.before_advisories) && Number.isFinite(update?.after_advisories)
    ? Math.max(0, update.before_advisories - update.after_advisories) : null;
  let tone = 'good';
  let title;
  let detail;
  if (!report) {
    tone = evidence.scan.failed ? 'warn' : 'neutral';
    title = evidence.scan.failed ? 'Scan evidence is unavailable' : 'Waiting for the first scan';
    detail = 'The status appears after the agent records a dependency scan.';
  } else if (findings.length) {
    tone = severe ? 'critical' : 'warn';
    title = `${plural(findings.length, 'open advisory', 'open advisories')} in ${plural(packages, 'package')}`;
    detail = severe ? `${integer.format(severe)} rated Critical or High.` : 'None are rated Critical or High.';
    if (release?.status === 'blocked') detail += ' Deployment is on hold until a verified fix passes the policy.';
  } else if (!report.lookup_complete || report.status === 'incomplete') {
    tone = 'warn';
    title = 'Scan coverage is incomplete';
    detail = 'Some packages could not be checked against the advisory database.';
  } else if (release?.status === 'rolled_back') {
    tone = 'warn';
    title = 'Rolled back to the last safe release';
    detail = 'The newest candidate failed its checks after the switch, so the previous release is serving again.';
  } else {
    title = 'Production is protected';
    detail = release?.active ? `Release ${release.active} is live with no known vulnerable dependencies.`
      : 'The latest scan found no known vulnerable dependencies.';
    if (fixed) detail += ` The last update removed ${plural(fixed, 'advisory', 'advisories')}.`;
  }
  $('hero').dataset.tone = tone;
  $('hero-title').textContent = title;
  $('hero-detail').textContent = detail;
  const date = recordedDate(report?.timestamp);
  const facts = [
    ['Packages checked', report ? integer.format(report.checked_packages) : '–', 'packages'],
    ['Open advisories', report ? integer.format(findings.length) : '–', 'advisories'],
    ['Fixed by last update', fixed === null ? '–' : integer.format(fixed), 'story'],
    ['Last scan', date ? relativeDate(date) : '–', 'last-scan'],
  ];
  $('hero-facts').replaceChildren(...facts.map(([label, value, explanation]) => {
    const row = markExplanation(element('div', undefined, 'hero-fact'), explanation, true);
    row.append(element('dt', label), element('dd', value));
    return row;
  }));
}

function storyStep(label, detail, tone) {
  const item = element('li', undefined, 'story-step');
  item.dataset.tone = tone;
  const mark = element('span', undefined, 'story-mark');
  mark.append(icon(tone === 'good' || tone === 'ai' ? 'check' : tone === 'neutral' ? 'dash' : 'alert'));
  const body = element('div');
  body.append(element('strong', label), appendValue(element('span', undefined, 'secondary'), detail));
  item.append(mark, body);
  return item;
}

function renderStory() {
  const release = evidence.release.data;
  const target = $('story-body');
  if (!release) {
    target.replaceChildren(element('p', evidence.release.failed ? 'Release evidence is unavailable.'
      : 'No update has been prepared yet.', 'empty'));
    return;
  }
  const update = release.update_evidence || {};
  const parts = [];
  if (Number.isFinite(update.before_advisories) && Number.isFinite(update.after_advisories)) {
    const delta = element('div', undefined, 'story-delta');
    const side = (count, label, tone) => {
      const node = element('div', undefined, 'delta-side');
      node.dataset.tone = tone;
      node.append(element('strong', integer.format(count)), element('span', label));
      return node;
    };
    const arrow = icon('arrow');
    arrow.classList.add('delta-arrow');
    delta.append(side(update.before_advisories, 'advisories before', update.before_advisories ? 'critical' : 'good'),
      arrow, side(update.after_advisories, 'advisories after', update.after_advisories ? 'warn' : 'good'));
    parts.push(delta);
  }
  const changes = update.changes || [];
  if (changes.length) {
    const list = element('ul', undefined, 'story-changes');
    list.append(...changes.map(change => {
      const row = element('li');
      row.append(element('strong', change.package), element('span', nameOf(change.ecosystem), 'secondary'),
        versionDiff(change.from, change.to));
      return row;
    }));
    parts.push(list);
  }
  const steps = element('ol', undefined, 'story-steps');
  steps.append(storyStep('Sandbox tests', release.tests_passed === true ? 'Passed'
    : release.tests_passed === false ? 'Failed on the upgraded packages' : 'Not run',
    release.tests_passed === true ? 'good' : release.tests_passed === false ? 'warn' : 'neutral'));
  const attempts = attemptsFrom(release.llm_attempts);
  if (release.llm_patch || attempts.length) {
    const ok = successfulAttempt(attempts);
    steps.append(storyStep('Code repair', ok
      ? `${ok.model} wrote the fix in ${seconds(ok.elapsed_seconds)}${release.llm_patch_verified ? ', tests passed again' : ''}`
      : `No model produced a valid fix after ${plural(attempts.length, 'attempt')}`, ok ? 'good' : 'warn'));
  }
  if (release.source_fix) {
    const review = element('span');
    const link = fixLink(release.source_fix);
    if (link) review.append(link, ' ');
    review.append((fixStates.get(release.source_fix.status) || 'status unknown').toLowerCase());
    steps.append(storyStep('Human review', review, release.source_fix.status === 'merged' ? 'good' : 'neutral'));
  }
  const deploy = {
    promoted: ['Switched traffic to the new release, health check passed', 'good'],
    blocked: ['Held back by policy', 'warn'], rolled_back: ['Rolled back after a failed check', 'warn'],
  }[release.status] || [outcome(release.status), outcomeTone(release.status)];
  steps.append(storyStep('Blue/green deploy', ...deploy));
  parts.push(steps);
  const rules = release.policy?.matchedRules || [];
  if (rules.length) parts.push(element('p', 'Policy rules: ' + rules.map(ruleName).join(' · '), 'story-rules secondary'));
  const when = timestamp(release.timestamp);
  when.classList.add('secondary', 'story-time');
  parts.push(when);
  target.replaceChildren(...parts);
}

function describeDecision(decision) {
  const rules = (decision.matchedRules || []).map(ruleName);
  const attempts = attemptsFrom(decision.llmAttempts);
  const ok = successfulAttempt(attempts);
  const ai = !attempts.length ? '' : ok ? `AI fix by ${ok.model}` : `${plural(attempts.length, 'AI attempt')} failed`;
  const join = (...items) => items.filter(Boolean).join(' · ');
  switch (decision.status) {
    case 'promoted':
      return [decision.llmPatchApproved ? 'Deployed the approved AI fix' : 'Deployed a verified update',
        join(decision.activeRelease), 'good'];
    case 'blocked': {
      const reason = rules.find(rule => /review|reject|block|repair/i.test(rule)) || rules.at(-1);
      return [ok ? 'Opened an AI fix for human review' : 'Held back a risky change', join(reason, ai), 'warn'];
    }
    case 'rolled_back': return ['Rolled back a failed release', join(decision.activeRelease), 'warn'];
    case 'clean': return ['Routine scan, nothing found', '', 'good'];
    case 'findings': return ['Scan found vulnerable packages', join(...rules), 'warn'];
    default: return [outcome(decision.status), join(...rules, ai), outcomeTone(decision.status)];
  }
}

function groupDecisions(decisions) {
  const groups = [];
  for (const decision of decisions) {
    const [title, detail, tone] = describeDecision(decision);
    const last = groups.at(-1);
    if (last && last.title === title && last.detail === detail && last.project === decision.project) {
      last.count += 1;
      last.last = decision.timestamp;
      last.sources.add(decision.source);
      last.decisions.push(decision);
      continue;
    }
    groups.push({title, detail, tone, count: 1, first: decision.timestamp, last: decision.timestamp,
      project: decision.project, sources: new Set([decision.source]), decisions: [decision]});
  }
  return groups;
}

function feedItem(group) {
  const row = markExplanation(element('li', undefined, 'feed-item'), 'timeline-item', true);
  row.dataset.tone = group.tone;
  const dot = element('span', undefined, 'feed-dot');
  dot.setAttribute('aria-hidden', 'true');
  const body = element('div', undefined, 'feed-body');
  const heading = element('div', undefined, 'feed-heading');
  heading.append(element('strong', group.title));
  if (group.count > 1) heading.append(element('span', '×' + integer.format(group.count), 'feed-count'));
  body.append(heading);
  if (group.detail) body.append(element('p', group.detail, 'feed-detail secondary'));
  const meta = element('p', undefined, 'feed-meta secondary');
  meta.append(timestamp(group.last));
  if (group.count > 1) {
    const first = recordedDate(group.first);
    if (first) meta.append(` · since ${relativeDate(first)}`);
  }
  meta.append(' · ' + [...group.sources].map(sourceName).join(', '));
  body.append(meta);
  row.append(dot, body);
  return row;
}

function renderResolved() {
  const release = evidence.release.data;
  const removed = Array.isArray(release?.removed_findings) ? release.removed_findings : [];
  const changes = new Map((release?.update_evidence?.changes || []).map(change => [`${change.ecosystem}:${change.package}`, change]));
  const byPackage = new Map();
  for (const entry of removed) {
    const [ecosystem, name, id] = Array.isArray(entry) ? entry : [entry?.ecosystem, entry?.package, entry?.id];
    if (!name || !id) continue;
    const key = `${ecosystem}:${name}`;
    if (!byPackage.has(key)) byPackage.set(key, {ecosystem, name, ids: []});
    byPackage.get(key).ids.push(id);
  }
  $('resolved-count').textContent = plural(removed.length, 'advisory', 'advisories');
  $('resolved-detail').textContent = release?.active
    ? `Release ${release.active} · ${dateLabel(release.timestamp)}` : '';
  const items = [...byPackage.values()].map(({ecosystem, name, ids}) => {
    const row = markExplanation(element('li', undefined, 'resolved-item'), 'resolved', true);
    const head = element('div', undefined, 'resolved-head');
    head.append(element('strong', name), element('span', nameOf(ecosystem), 'secondary'));
    const change = changes.get(`${ecosystem}:${name}`);
    if (change) head.append(versionDiff(change.from, change.to));
    const links = element('div', undefined, 'resolved-ids');
    links.append(...ids.map(advisoryLink));
    row.append(head, links);
    return row;
  });
  $('resolved-list').replaceChildren(...(items.length ? items
    : [element('li', release ? 'The current release did not remove any advisories.' : 'No release evidence yet.', 'empty')]));
}


function cellText(value, className) {
  const cell = element('td', undefined, className);
  appendValue(cell, value ?? '–');
  return cell;
}

function renderFindingsExtras() {
  const report = evidence.scan.data;
  const strip = $('findings-strip');
  const rows = $('package-rows');
  if (!report) {
    strip.replaceChildren(element('p', 'Waiting for a dependency scan.', 'empty'));
    rows.replaceChildren();
    $('packages-summary').textContent = 'No inventory yet.';
    return;
  }
  const findings = report.findings;
  const counts = new Map(severityBands.map(([key]) => [key, 0]));
  for (const item of findings) counts.set(severityOf(item.cvss), counts.get(severityOf(item.cvss)) + 1);
  const head = element('div', undefined, 'strip-head');
  head.append(element('strong', findings.length ? plural(findings.length, 'open advisory', 'open advisories') : 'No open advisories'),
    element('span', `${plural(report.checked_packages, 'package')} checked · ${dateLabel(report.timestamp)}`, 'secondary'));
  const bar = element('div', undefined, 'severity-strip');
  const legend = element('div', undefined, 'strip-legend');
  for (const [key, name] of severityBands) {
    const count = counts.get(key);
    if (findings.length && count) {
      const part = element('span', undefined, 'strip-part');
      part.dataset.tone = key;
      part.style.flexGrow = String(count);
      bar.append(part);
    }
    const label = element('span', undefined, 'strip-label');
    label.dataset.tone = key;
    label.append(element('b', integer.format(count)), ' ' + name);
    legend.append(label);
  }
  if (!findings.length) bar.classList.add('is-empty');
  strip.replaceChildren(head, bar, legend);

  const open = new Map();
  for (const item of findings) {
    const key = `${item.ecosystem}:${item.package}`;
    open.set(key, (open.get(key) || 0) + 1);
  }
  const dependencies = [...report.inventory.dependencies]
    .sort((a, b) => (open.get(`${b.ecosystem}:${b.name}`) || 0) - (open.get(`${a.ecosystem}:${a.name}`) || 0) || String(a.name).localeCompare(String(b.name)));
  $('packages-summary').textContent = `${plural(dependencies.length, 'package')} in ${plural(report.inventory.manifests.length, 'manifest')}`;
  rows.replaceChildren(...dependencies.map(dependency => {
    const row = element('tr');
    const count = open.get(`${dependency.ecosystem}:${dependency.name}`) || 0;
    const risk = element('span', count ? plural(count, 'advisory', 'advisories') : 'None', count ? 'risk-count' : 'secondary');
    row.append(cellText(element('strong', dependency.name)), cellText(element('code', dependency.version || '–')),
      cellText(nameOf(dependency.ecosystem), 'secondary'), cellText(dependency.manifest || '–', 'secondary'), cellText(risk));
    return row;
  }));
}

function renderAgentStats(decisions) {
  const list = decisions || [];
  const count = status => list.filter(decision => decision.status === status).length;
  const last = recordedDate(list.at(-1)?.timestamp);
  const stats = [
    ['Decisions', integer.format(list.length)], ['Deployed', integer.format(count('promoted'))],
    ['Held back', integer.format(count('blocked'))], ['Rolled back', integer.format(count('rolled_back'))],
    ['Last decision', last ? relativeDate(last) : '–'],
  ];
  $('agent-stats').replaceChildren(...stats.map(([label, value]) => {
    const node = element('div', undefined, 'mini-stat');
    node.append(element('span', label), element('strong', value));
    return node;
  }));
}

const endpoints = {
  scan: '/api/report', release: '/api/release', health: '/api/health',
  alert: '/api/alert', agent: '/api/agent-log', source: '/api/source-review',
};
const evidence = Object.fromEntries(Object.keys(endpoints).map(key => [key, {data: null, raw: undefined, failed: false}]));

const RETRY_DELAYS = [500, 2000];

/** Reads one endpoint. A dropped connection is tried again; an error reply or a timeout is not. */
async function fetchEvidence(path) {
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(path, {cache: 'no-store', signal: AbortSignal.timeout(7000)});
      if (!response.ok) throw new Error('Evidence request failed');
      return await response.text();
    } catch (error) {
      if (!(error instanceof TypeError) || attempt === RETRY_DELAYS.length) throw error;
      await new Promise(resolve => setTimeout(resolve, RETRY_DELAYS[attempt]));
    }
  }
}

async function loadEvidence(key, path) {
  const entry = evidence[key];
  const previousFailure = entry.failed;
  try {
    const raw = await fetchEvidence(path);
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
    if (changed.has('scan')) renderFindingsExtras();
    if (changed.has('scan') || changed.has('release') || changed.has('alert')) renderRemediation();
    if (changed.has('alert')) renderAlert();
    if (changed.has('agent')) renderAgent();
    if (changed.has('source')) renderSource();
    if (changed.has('agent') || changed.has('release')) renderRepair();
    if (['scan', 'release', 'alert', 'agent'].some(key => changed.has(key))) renderActivity();
    renderHero();
    if (changed.has('release')) { renderStory(); renderResolved(); }
    renderSystem();
    if (evidence.scan.data) refreshScanTime(evidence.scan.data.timestamp);
    $('last-updated').replaceChildren(timestamp(new Date()));
    reposition();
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
