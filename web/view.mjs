import { displayText, findingSourceUrl, formatBytes, putText } from './core.mjs';

const ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
function node(document, tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) putText(element, text);
  return element;
}
function sourcePath(document, source, path, line) {
  const url = findingSourceUrl(source, path, line);
  const element = node(document, url ? 'a' : 'span', '', `${path}${line ? `:${line}` : ''}`);
  if (url) {
    element.href = url;
    element.target = '_blank';
    element.rel = 'noopener noreferrer';
  }
  return element;
}

export function renderFindings(container, report, document = globalThis.document) {
  container.replaceChildren();
  if (!report.findings.length) {
    const empty = node(document, 'div', 'empty-state');
    empty.append(node(document, 'h3', '', 'No baseline rule matches.'));
    empty.append(node(document, 'p', '', report.gaps.length
      ? 'Coverage is incomplete. Review the gaps before making an installation decision. Missing evidence cannot clear a payload.'
      : 'All inventoried files were inspected by the native rules. This does not establish intent, complete dataflow, or safety. Review the source and its provenance.'));
    container.append(empty);
    return;
  }
  const sorted = [...report.findings].sort((left, right) => (ORDER[left.severity] ?? 4) - (ORDER[right.severity] ?? 4));
  for (const finding of sorted) {
    const severity = Object.hasOwn(ORDER, finding.severity) ? finding.severity : 'info';
    const article = node(document, 'article', 'finding-card');
    const heading = node(document, 'div', 'finding-heading');
    heading.append(node(document, 'span', `severity ${severity}`, severity));
    heading.append(node(document, 'h3', '', finding.title));
    const location = node(document, 'p', 'finding-location');
    location.append(node(document, 'span', '', `${finding.rule_id} · `));
    location.append(sourcePath(document, report.source, finding.path, finding.line));
    article.append(heading, location);
    if (finding.description) article.append(node(document, 'p', 'finding-description', finding.description));
    const evidence = node(document, 'pre', 'evidence');
    evidence.append(node(document, 'code', '', finding.excerpt));
    article.append(evidence);
    const remediation = node(document, 'p', 'remediation');
    remediation.append(node(document, 'strong', '', 'NEXT CHECK  '));
    remediation.append(node(document, 'span', '', finding.remediation));
    article.append(remediation);
    container.append(article);
  }
}

export function renderGaps(container, report, document = globalThis.document) {
  container.replaceChildren();
  if (!report.gaps.length) {
    const empty = node(document, 'div', 'empty-state');
    empty.append(node(document, 'h3', '', 'No acquisition or text-coverage gaps recorded.'));
    empty.append(node(document, 'p', '', 'Coverage applies to the selected source and the native text rules. External dependencies, runtime behavior, and full-engine analysis remain outside this browser preview.'));
    container.append(empty);
    return;
  }
  for (const gap of report.gaps) {
    const article = node(document, 'article', 'gap-card');
    article.append(node(document, 'h3', '', gap.code));
    if (gap.path) article.append(node(document, 'p', 'gap-path', gap.path));
    article.append(node(document, 'p', '', gap.message));
    container.append(article);
  }
}

export function renderInventory(body, report, { query = '', status = 'all' } = {}, document = globalThis.document) {
  body.replaceChildren();
  const filter = query.toLowerCase();
  const entries = report.inventory.filter((entry) => entry.path.toLowerCase().includes(filter) && (status === 'all' || entry.status === status));
  for (const entry of entries) {
    const row = node(document, 'tr');
    const path = node(document, 'td');
    path.append(sourcePath(document, report.source, entry.path));
    const coverage = node(document, 'td');
    const inspected = entry.status === 'inspected';
    coverage.append(node(document, 'span', `inventory-status ${inspected ? 'inspected' : 'uninspected'}`, inspected ? 'Inspected' : 'Uninspected'));
    if (entry.reason) coverage.append(node(document, 'span', 'inventory-reason', entry.reason));
    row.append(path, node(document, 'td', '', entry.kind), node(document, 'td', '', formatBytes(entry.size)), coverage);
    body.append(row);
  }
  if (!entries.length) {
    const row = node(document, 'tr');
    const empty = node(document, 'td', '', 'No inventoried paths match this filter.');
    empty.colSpan = 4;
    row.append(empty);
    body.append(row);
  }
  return entries.length;
}

export function summaryText(report) {
  const summary = report.summary;
  const lines = [
    'Skill Sentry | native browser baseline',
    `Result: ${report.verdict}; coverage: ${report.status}${report.cancelled ? ' (cancelled)' : ''}.`,
    `Source: ${report.source.repository || report.source.name || report.source.url || 'unresolved'}`,
  ];
  if (report.source.commit) lines.push(`Commit: ${report.source.commit}`);
  if (report.source.subpath) lines.push(`Scope: ${report.source.subpath}`);
  lines.push(`${summary.findings} finding(s); ${summary.inspected_files}/${summary.discovered_files} inventoried files inspected; ${report.gaps.length} coverage gap(s).`);
  lines.push(`Rules: ${report.engine.rules_version || 'unavailable'}.`);
  lines.push('This is not an installation approval. Cisco and NVIDIA engines were not run.');
  return lines.map((line) => displayText(line, 4096)).join('\n');
}
