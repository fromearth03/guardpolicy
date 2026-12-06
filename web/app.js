'use strict';
const $ = id => document.getElementById(id);
let report;

function element(tag, label) {
  const node = document.createElement(tag);
  if (label !== undefined) node.textContent = label;
  return node;
}
function renderRows() {
  if (!report) return;
  const query = $('search').value.toLowerCase();
  const ecosystem = $('ecosystem').value;
  const rows = report.findings.filter(item =>
    (!ecosystem || ecosystem === item.ecosystem)
    && [item.package, item.id, item.cve, item.summary].join(' ').toLowerCase().includes(query)
  );
  $('rows').replaceChildren(...rows.map(item => {
    const row = element('tr');
    const name = element('td');
    name.append(element('strong', item.package), element('br'),
      element('small', item.ecosystem + ' · ' + item.version));
    const finding = element('td');
    const link = element('a', item.id);
    link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(item.id);
    link.rel = 'noreferrer';
    finding.append(link, element('br'), element('small', item.summary || ''));
    const policy = element('td');
    const details = element('details');
    details.append(element('summary', item.policy.actions.join(', ').replaceAll('_', ' ') || 'Monitor'));
    for (const rule of item.policy.matchedRules) details.append(element('div', rule));
    if (item.fixed_versions.length) {
      details.append(element('div', 'Listed fixes: ' + item.fixed_versions.join(', ')));
    }
    policy.append(details);
    row.append(name, finding, element('td', item.cvss ?? 'Unknown'),
      element('td', item.epss == null ? 'Unknown' : (item.epss * 100).toFixed(2) + '%'), policy);
    return row;
  }));
  $('finding-table').hidden = rows.length === 0;
  $('empty').hidden = rows.length > 0;
  $('empty').textContent = report.findings.length
    ? 'No findings match your filters.'
    : report.status === 'incomplete' ? 'The scan did not establish complete coverage.' : 'No advisories matched this inventory.';
}
async function renderRelease() {
  const response = await fetch('/api/release', {cache: 'no-store'});
  const release = response.ok ? await response.json() : null;
  $('release-card').hidden = !release;
  if (!release) return;
  $('release-status').textContent = release.candidate + ' · ' + release.status.replaceAll('_', ' ')
    + ' · Active release: ' + release.active;
  $('release-evidence').textContent = release.removed_findings.length + ' advisories addressed · '
    + release.remaining_findings.length + ' remaining · '
    + new Date(release.timestamp).toLocaleString();
}
async function refresh() {
  $('refresh').disabled = true;
  try {
    const response = await fetch('/api/report', {cache: 'no-store'});
    if (!response.ok) throw new Error('Unable to load report');
    report = await response.json();
    $('connection').textContent = report ? 'Latest scan loaded' : 'No scan available';
    if (!report) return;
    $('project').textContent = report.project + ' · ' + new Date(report.timestamp).toLocaleString();
    $('packages').textContent = report.checked_packages;
    $('advisories').textContent = report.findings.length;
    $('urgent').textContent = report.findings.filter(item => item.policy.actions.includes('urgent_review')).length;
    $('status').textContent = report.status;
    $('status').dataset.status = report.status;
    const notices = [report.scan_error, ...report.inventory.warnings, ...report.enrichment_errors].filter(Boolean);
    $('warning-list').replaceChildren(...notices.map(notice => element('li', notice)));
    $('warnings').hidden = !notices.length;
    const prior = $('ecosystem').value;
    const ecosystems = [...new Set(report.inventory.dependencies.map(item => item.ecosystem))].sort();
    $('ecosystem').replaceChildren(new Option('All ecosystems', ''), ...ecosystems.map(item => new Option(item, item)));
    if (ecosystems.includes(prior)) $('ecosystem').value = prior;
    const review = report.source_review;
    $('source-review').hidden = !review;
    if (review) {
      $('source-model').textContent = review.model + ' · Findings for review';
      $('source-list').replaceChildren(...review.findings.map(item => element('li',
        item.file + ':' + item.line + ' · Model score ' + (item.confidence * 100).toFixed(1) + '%'
      )));
      if (!review.findings.length) $('source-list').append(element('li', 'No functions flagged.'));
    }
    renderRows();
    await renderRelease();
  } catch {
    $('connection').textContent = 'Report unavailable';
  } finally {
    $('refresh').disabled = false;
  }
}
$('refresh').addEventListener('click', refresh);
$('search').addEventListener('input', renderRows);
$('ecosystem').addEventListener('change', renderRows);
refresh();
setInterval(refresh, 30000);
