'use strict';

const explanations = Object.freeze({
  brand: 'Return to the overview for the latest scan and release evidence.',
  menu: 'Open the dashboard navigation on a narrow screen.',
  'nav-overview': 'See the latest scan, active release, app health and recent activity.',
  'nav-findings': 'Inspect the advisories that match installed dependency versions.',
  'nav-maintenance': 'Follow candidate checks, version changes, review and release outcomes.',
  'nav-agent': 'See which policy rules matched, what ran and what was suppressed.',
  'nav-source': 'See C/C++ lines that the source review ranked for human inspection.',
  'nav-docs': 'Read how the scan, repair and release workflow fits together.',
  connection: 'Live means the browser has scan evidence. Stale means scan evidence or a dashboard data source is unavailable.',
  'focus-toggle': 'Turn on explanations for dashboard controls and data. Press Escape to leave Focus mode.',
  project: 'This is the project path recorded when the dependency scan ran.',
  'refresh-time': 'This is when the dashboard last fetched its data. The scan has its own timestamp.',
  refresh: 'Fetch the latest dashboard evidence now.',
  'scan-status': 'This shows whether the last dependency scan found advisories or had incomplete coverage.',
  'severity-kpi': 'Critical and High are the highest CVSS severity bands. Urgent review is a separate policy action.',
  'active-release': 'This is the current release pointer or the most recent recorded active release.',
  'last-scan': 'This is when the dependency inventory was last checked.',
  'llm-status': 'This is the latest recorded LLM repair state. A verified repair still needs human approval.',
  packages: 'This is the number of resolved dependency entries checked by the scanner.',
  advisories: 'This counts advisory matches against the versions installed in the scan target.',
  'max-epss': 'This is the highest known 30-day exploitation probability among the advisories.',
  'app-health': 'This shows the latest health probe, including its HTTP result and response time when available.',
  'severity-chart': 'This chart groups all advisory matches by CVSS base score.',
  'ecosystem-chart': 'These bars show how many advisory matches each dependency ecosystem has.',
  'ecosystem-bar': 'Select this ecosystem to filter the Findings page.',
  'epss-chart': 'These bands show the spread of 30-day exploitation estimates and how many advisories lack a score.',
  activity: 'Recent agent decisions in plain words. Repeated identical scans are grouped with a count.',
  'findings-strip': 'Open advisories split by severity. The bar widths are proportional to the counts.',
  'packages-table': 'Every package found in the scanned manifests, with how many open advisories match its installed version.',
  'agent-stats': 'Totals from the Java agent decision log: how often it deployed, held back a change or rolled back.',
  'source-index': 'Functions ranked by the model probability. Select one to see its suspicious lines.',
  'nav-settings': 'Change scan, repair, GitHub and policy settings. Requires GitHub sign-in with write access to the project repository.',
  'admin-login': 'Sign in through GitHub. Access follows the repository: people with write access can change settings, everyone else can only view.',
  'admin-signout': 'End this admin session on this browser.',
  'admin-repair': 'Which Gemini models the agent asks for code fixes, in what order, and how much it may use them per day.',
  'admin-usage': 'Gemini requests made today against the daily cap. The agent pauses after repeated failures.',
  'admin-secret': 'Secrets can only be replaced, never read back. Only the last characters of a key are shown so you can tell which one is set.',
  'admin-agent': 'How often the agent scans and whether verified dependency fixes merge without a person.',
  'admin-policy': 'The policy rules in the SgrA* DSL. They are checked by the same parser the agent uses before they can be saved.',
  'admin-policy-check': 'Parser result: problems with line numbers, or the list of rules that will run.',
  'admin-audit': 'Every settings, policy and secret change with who made it. Settings and policy changes can be rolled back.',
  hero: 'The one-line answer: is production safe right now, and why. It combines the latest scan with the latest release decision.',
  story: 'How the latest update was made: advisories before and after, packages changed, tests, AI repair, human review and the blue/green switch.',
  resolved: 'Advisories that the current release removed, grouped by package, with the version change that fixed them.',
  'findings-table': 'Each row is an advisory match for a package in the scanned inventory.',
  'finding-count': 'The displayed count reflects the current search and filters.',
  'finding-search': 'Search package names, advisory IDs, CVEs or advisory summaries.',
  'finding-ecosystem': 'Limit the results to one dependency ecosystem.',
  'finding-severity': 'Limit the results to a CVSS severity band or to unscored findings.',
  'finding-detail': 'Expand the advisory summary, fixed versions, actions and matching rules.',
  'col-package': 'This shows the affected package, its ecosystem and the installed version.',
  'col-advisory': 'This identifies the advisory and its CVE when available. The ID opens the public advisory record.',
  'col-cvss': 'CVSS scores the severity of the underlying flaw on a scale from 0 to 10.',
  'finding-kev': 'CISA lists this CVE as used in real attacks. The agent blocks deployment and asks for an urgent review.',
  'finding-exploit': 'Exploit-DB has public code that attacks this CVE.',
  'col-epss': 'EPSS estimates the probability of exploitation in the next 30 days.',
  'col-policy': 'This is the primary action selected for the advisory. The expanded row shows all matching actions.',
  'repair-card': 'This shows the latest repair attempts, budget signals, cool-down and pull request state.',
  'repair-attempt': 'Each entry records a model outcome, request time and diagnostic when available.',
  'repair-cap': 'A daily-cap signal means the UTC request limit was reached. The API does not supply a running daily count.',
  'repair-cooldown': 'A cool-down delays further repair requests after unsuccessful attempts.',
  'repair-pr': 'This shows the latest recorded patch review or pull request state.',
  pipeline: 'Follow the checks from the triggering alert or scan through the final release decision.',
  'pipeline-step': 'This is one release step. Its badge shows the result recorded by the agent.',
  'release-status': 'This is the last release decision. Check the pipeline for the evidence behind it.',
  checks: 'These checks show whether the scan had enough coverage to inform a release decision.',
  changes: 'Compare the dependency versions and advisory counts before and after staging.',
  'skipped-updates': 'The agent could not update these packages. The other fixes went ahead without them.',
  'release-advisories': 'Open the list of advisories cleared or remaining in the candidate.',
  alert: 'This shows the latest pushed advisory and the installed versions it matched.',
  timeline: 'The timeline lists decisions from newest to oldest.',
  'timeline-item': 'This records the trigger, time and outcome of one agent decision.',
  'timeline-rules': 'These rules matched the recorded evidence.',
  'timeline-actions': 'These are the actions selected by policy for this decision.',
  'timeline-suppressed': 'These reasons explain what was skipped or why an action was blocked.',
  'filter-source': 'Choose which trigger type appears in the timeline.',
  'filter-project': 'Limit the timeline to one observed project.',
  'agent-more': 'Load older decisions that match the current filters.',
  workers: 'These projects have at least one decision in the current agent log.',
  'source-review': 'This is the latest C/C++ source review evidence available to the dashboard.',
  'source-model': 'This identifies the model and shows the workflow origin when recorded.',
  'source-count': 'This counts the source lines flagged for review.',
  'source-commit': 'Use the commit hash to identify the source revision that was reviewed.',
  'source-files': 'Open the list of C/C++ files covered by this review.',
  'source-function': 'This shows the function location, model score and evidence for further review.',
  'source-truncated': 'The model reviewed a shortened version of this function.',
  'source-flag': 'The model score met the threshold for a closer look.',
  'source-corroboration': 'Corroborated means the model and a static analyzer both flagged this function. Checker only means the model score was low, so a person decides.',
  'source-probability': 'This model probability helps prioritize functions for human review.',
  'source-lines': 'These are the lines ranked as suspicious by the model, with source text when available.',
  'source-analyzers': 'These static analyzer results can corroborate the model signal.',
  'expand-text': 'Expand this field to read the complete recorded value.',
  shop: 'Open the public demo shop served by the active release.',
});

function markExplanation(node, id, focusable = false) {
  node.dataset.explain = id;
  if (focusable) node.tabIndex = 0;
  return node;
}

function showConnection(hasScan, hasFailure, detail) {
  const pill = document.getElementById('connection');
  const live = hasScan && !hasFailure;
  const label = live ? 'Live' : 'Stale';
  if (pill.textContent !== label) pill.textContent = label;
  pill.dataset.tone = live ? 'good' : 'warn';
  pill.title = hasFailure ? 'One or more dashboard data sources are unavailable'
    : !hasScan ? 'No scan report is available' : detail || 'Scan evidence is available';
}

const menuButton = document.getElementById('menu');
const navigation = document.getElementById('navigation');

function menuOpen(open) {
  menuButton.setAttribute('aria-expanded', String(open));
  navigation.classList.toggle('open', open);
}

menuButton.addEventListener('click', () => menuOpen(menuButton.getAttribute('aria-expanded') !== 'true'));
navigation.addEventListener('click', event => {
  const link = event.target.closest('a');
  if (!link || menuButton.getAttribute('aria-expanded') !== 'true') return;
  menuOpen(false);
  if (link.getAttribute('aria-current') === 'page') document.querySelector('main h1').focus();
});
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  document.getElementById('main-content').focus();
});

const toggle = document.getElementById('focus-toggle');
const explanationBox = document.createElement('div');
explanationBox.id = 'focus-explanation';
explanationBox.className = 'focus-explanation';
explanationBox.setAttribute('role', 'tooltip');
const svgNS = 'http://www.w3.org/2000/svg';
const overlay = document.createElementNS(svgNS, 'svg');
overlay.classList.add('focus-overlay');
overlay.setAttribute('aria-hidden', 'true');
const line = document.createElementNS(svgNS, 'line');
overlay.append(line);
document.body.append(overlay, explanationBox);

let enabled = false;
let target = null;
let focused = null;
let hovered = null;
let frame = 0;

const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
const explainable = node => node instanceof Element ? node.closest('[data-explain]') : null;

function placeExplanation() {
  frame = 0;
  if (!target || !target.isConnected) {
    explanationBox.hidden = overlay.hidden = true;
    return;
  }
  const rect = target.getBoundingClientRect();
  const viewportWidth = document.documentElement.clientWidth;
  const viewportHeight = document.documentElement.clientHeight;
  if (!rect.width || !rect.height || rect.bottom <= 0 || rect.top >= viewportHeight ||
      rect.right <= 0 || rect.left >= viewportWidth) {
    explanationBox.hidden = overlay.hidden = true;
    return;
  }
  explanationBox.hidden = overlay.hidden = false;
  const {width, height} = explanationBox.getBoundingClientRect();
  const gap = 14;
  const middleX = clamp((rect.left + rect.right) / 2, 0, viewportWidth);
  const middleY = clamp((rect.top + rect.bottom) / 2, 0, viewportHeight);
  const options = [
    [viewportWidth - rect.right - width - gap, rect.right + gap, middleY - height / 2],
    [rect.left - width - gap, rect.left - width - gap, middleY - height / 2],
    [viewportHeight - rect.bottom - height - gap, middleX - width / 2, rect.bottom + gap],
    [rect.top - height - gap, middleX - width / 2, rect.top - height - gap],
  ];
  const [, idealLeft, idealTop] = options.find(([space]) => space >= gap) ||
    options.reduce((best, option) => option[0] > best[0] ? option : best);
  const left = clamp(idealLeft, gap, viewportWidth - width - gap);
  const top = clamp(idealTop, gap, viewportHeight - height - gap);
  explanationBox.style.left = left + 'px';
  explanationBox.style.top = top + 'px';

  const boxX = left + width / 2;
  const boxY = top + height / 2;
  let fromX = clamp(clamp(boxX, rect.left, rect.right), 0, viewportWidth);
  let fromY = clamp(clamp(boxY, rect.top, rect.bottom), 0, viewportHeight);
  if (fromX >= left && fromX <= left + width && fromY >= top && fromY <= top + height) {
    // A large panel can surround the box. Connect it to the nearest exposed edge.
    const edges = [
      [Math.max(4, rect.left), fromY], [Math.min(viewportWidth - 4, rect.right), fromY],
      [fromX, Math.max(4, rect.top)], [fromX, Math.min(viewportHeight - 4, rect.bottom)],
    ];
    const distance = ([x, y]) => Math.hypot(x - boxX, y - boxY);
    const exposed = edges.filter(([x, y]) => x < left || x > left + width || y < top || y > top + height);
    if (exposed.length) [fromX, fromY] = exposed.reduce((best, edge) => distance(edge) < distance(best) ? edge : best);
  }
  line.setAttribute('x1', fromX);
  line.setAttribute('y1', fromY);
  line.setAttribute('x2', clamp(fromX, left, left + width));
  line.setAttribute('y2', clamp(fromY, top, top + height));
}

function reposition() {
  if (target && !frame) frame = requestAnimationFrame(placeExplanation);
}

function showExplanation(next) {
  if (next === target) return;
  if (target) {
    const ids = (target.getAttribute('aria-describedby') || '').split(/\s+/)
      .filter(id => id && id !== explanationBox.id);
    if (ids.length) target.setAttribute('aria-describedby', ids.join(' '));
    else target.removeAttribute('aria-describedby');
  }
  target = next && Object.hasOwn(explanations, next.dataset.explain) ? next : null;
  if (target) {
    explanationBox.textContent = explanations[target.dataset.explain];
    target.setAttribute('aria-describedby',
      [target.getAttribute('aria-describedby'), explanationBox.id].filter(Boolean).join(' '));
  }
  if (frame) cancelAnimationFrame(frame);
  placeExplanation();
}

function displayFocus(on) {
  enabled = on;
  toggle.setAttribute('aria-pressed', String(on));
  focused = explainable(document.activeElement);
  hovered = null;
  showExplanation(on ? focused : null);
}

function setFocus(on) {
  displayFocus(on);
  try { localStorage.setItem('sgra-focus', String(on)); } catch { /* Use the current page setting. */ }
}

try { displayFocus(localStorage.getItem('sgra-focus') === 'true'); } catch { displayFocus(false); }
explanationBox.hidden = overlay.hidden = true;

toggle.addEventListener('click', () => setFocus(!enabled));
document.addEventListener('pointerover', event => {
  if (!enabled || event.pointerType === 'touch') return;
  hovered = explainable(event.target);
  showExplanation(hovered || focused);
});
document.addEventListener('pointerout', event => {
  if (!enabled || event.pointerType === 'touch') return;
  hovered = explainable(event.relatedTarget);
  showExplanation(hovered || focused);
});
document.addEventListener('focusin', event => {
  focused = explainable(event.target);
  if (enabled) showExplanation(focused);
});
document.addEventListener('focusout', event => {
  focused = explainable(event.relatedTarget);
  if (enabled) showExplanation(focused || hovered);
});
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  if (enabled) setFocus(false);
  if (menuButton.getAttribute('aria-expanded') === 'true') {
    menuOpen(false);
    menuButton.focus();
  }
});
window.addEventListener('scroll', reposition, {capture: true, passive: true});
window.addEventListener('resize', reposition);

if (document.body.classList.contains('docs-page')) {
  fetch('/api/report', {cache: 'no-store', signal: AbortSignal.timeout(7000)})
    .then(response => {
      if (!response.ok) throw new Error('Scan report unavailable');
      return response.json();
    })
    .then(report => showConnection(Boolean(report), false))
    .catch(() => showConnection(false, true));

  for (const figure of document.querySelectorAll('[data-shot]')) {
    const url = '/assets/docs/' + figure.dataset.shot + '.json';
    fetch(url).then(response => {
      if (!response.ok) throw new Error('Screenshot labels unavailable');
      return response.json();
    }).then(labels => {
      const key = figure.querySelector('ol');
      const frame = figure.querySelector('.screenshot');
      for (const [index, {id, x, y, width, height}] of labels.entries()) {
        const number = index + 1;
        const box = document.createElement('span');
        box.className = 'screenshot-box';
        box.setAttribute('aria-hidden', 'true');
        Object.assign(box.style, {left: x + '%', top: y + '%', width: width + '%', height: height + '%'});
        const marker = document.createElement('span');
        marker.className = 'screenshot-number';
        marker.textContent = number;
        box.append(marker);
        frame.append(box);
        const label = document.createElement('li');
        label.textContent = explanations[id];
        key.append(label);
      }
    }).catch(() => {
      const label = document.createElement('p');
      label.className = 'secondary';
      label.textContent = 'Screenshot labels could not be loaded.';
      figure.querySelector('figcaption').append(label);
    });
  }
}
