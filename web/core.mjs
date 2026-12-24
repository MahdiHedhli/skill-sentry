// Native browser baseline. Target bytes are data, never instructions or code.
export const ENGINE_VERSION = '0.1.0';
export const DEFAULT_LIMITS = Object.freeze({
  max_files: 500,
  max_file_bytes: 1024 * 1024,
  max_total_bytes: 20 * 1024 * 1024,
  max_requests: 50,
  max_response_bytes: 8 * 1024 * 1024,
  max_transfer_bytes: 40 * 1024 * 1024,
  max_findings: 500,
  max_findings_per_file: 100,
  max_ref_candidates: 12,
  max_depth: 64,
  max_scan_ms: 120000,
  request_timeout_ms: 20000,
});

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const SHA = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const ARCHIVE_EXT = /\.(?:zip|tar|tgz|gz|gzip|bz2|xz|7z|rar|jar|war|whl|egg|docx|xlsx|pptx|odt|ods|odp|zst|br|deb|rpm|apk|nupkg|gem)$/i;
const BINARY_EXT = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|pdf|woff2?|ttf|otf|eot|mp[34]|mov|avi|wav|ogg|flac|exe|dll|so|dylib|bin|wasm|pyc|pyo|class|dex|sqlite3?|db|dmg|iso)$/i;

export class ScanError extends Error {
  constructor(code, message, path = '') {
    super(message);
    this.name = 'ScanError';
    this.code = code;
    this.path = path;
  }
}

export function isObjectId(value) {
  return typeof value === 'string' && SHA.test(value);
}

export function parseGitHubUrl(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new ScanError('invalid_url', 'Enter a public GitHub repository, folder, or file URL.');
  }
  const text = input.trim();
  if (text.length > 2048 || /[\\\u0000-\u0020\u007f]/u.test(text)) {
    throw new ScanError('invalid_url', 'The URL contains unsupported characters or is too long.');
  }
  let url;
  try { url = new URL(text); } catch {
    throw new ScanError('invalid_url', 'Use a complete HTTPS GitHub URL.');
  }
  if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.port || url.username || url.password) {
    throw new ScanError('invalid_url', 'Only https://github.com URLs without credentials are accepted.');
  }
  if (text.includes('?') || text.includes('#')) {
    throw new ScanError('invalid_url', 'Remove query parameters and fragments from the GitHub URL.');
  }
  // Check the original path before URL normalization can erase dot segments.
  const originalPath = text.replace(/^https:\/\/[^/]+/i, '').replace(/\/$/, '');
  const encoded = originalPath.split('/').slice(1);
  const parts = encoded.map((part) => {
    let decoded;
    try { decoded = decodeURIComponent(part); } catch {
      throw new ScanError('invalid_url', 'The URL contains invalid percent encoding.');
    }
    if (!decoded || decoded === '.' || decoded === '..' || /[\/\\\u0000-\u001f\u007f\ud800-\udfff]/u.test(decoded)) {
      throw new ScanError('invalid_url', 'The URL contains an unsupported path segment.');
    }
    return decoded;
  });
  if (parts.length < 2 || !/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(parts[0])) {
    throw new ScanError('invalid_url', 'Include a GitHub owner and repository name.');
  }
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(repo) || repo === '.' || repo === '..') {
    throw new ScanError('invalid_url', 'The repository name is not supported.');
  }
  const mode = parts[2] || 'repository';
  if (parts.length > 2 && mode !== 'tree' && mode !== 'blob') {
    throw new ScanError('invalid_url', 'Use a repository URL or its /tree/ or /blob/ view.');
  }
  if (mode !== 'repository' && parts.length < 4) {
    throw new ScanError('invalid_url', 'The folder or file URL needs a branch, tag, or commit.');
  }
  if (mode === 'blob' && parts.length < 5) {
    throw new ScanError('invalid_url', 'The file URL needs a path after the reference.');
  }
  return {
    kind: 'github', owner, repo, mode,
    refAndPath: parts.slice(3),
    repository: `${owner}/${repo}`,
    url: `https://github.com/${owner}/${repo}${mode === 'repository' ? '' : `/${mode}/${parts.slice(3).map(encodeURIComponent).join('/')}`}`,
  };
}

export function validRelativePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
    !/[\\\u0000-\u001f\u007f\ud800-\udfff]/u.test(path) &&
    path.split('/').every((part) => part && part !== '.' && part !== '..');
}

export function displayText(value, maxLength = 1200) {
  const text = String(value ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu,
    (character) => `[U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
  return text.length > maxLength ? `${text.slice(0, maxLength)}…` : text;
}

// This is the only helper used to place target-derived strings into the DOM.
export function putText(element, value, maxLength) {
  element.textContent = displayText(value, maxLength);
  return element;
}

export function findingSourceUrl(source, path, line) {
  if (source?.kind !== 'github' || !isObjectId(source.commit) || !validRelativePath(path)) return null;
  let parsed;
  try { parsed = parseGitHubUrl(`https://github.com/${source.repository}`); } catch { return null; }
  const base = `https://github.com/${parsed.owner}/${parsed.repo}/blob/${source.commit}/${path.split('/').map(encodeURIComponent).join('/')}`;
  return Number.isSafeInteger(line) && line > 0 ? `${base}#L${line}` : base;
}

export function createReport(source, limits = DEFAULT_LIMITS) {
  return {
    schema_version: 1,
    engine: { id: 'skill-sentry-browser', version: ENGINE_VERSION, kind: 'native-baseline', rules_version: null },
    source: { ...source },
    status: 'incomplete',
    verdict: 'review',
    started_at: new Date().toISOString(),
    finished_at: null,
    discovery_complete: false,
    limits: { ...DEFAULT_LIMITS, ...limits },
    inventory: [], findings: [], gaps: [],
    summary: { discovered_files: 0, inspected_files: 0, uninspected_files: 0, inspected_bytes: 0, findings: 0 },
    scope_notes: [
      'Native baseline rules only. Cisco and NVIDIA engines are not running in this page.',
      'A completed baseline scan is not proof that a skill is safe. No code is executed.',
      'External dependencies, generated files, and runtime downloads are not acquired or evaluated.',
    ],
  };
}

export function addGap(report, code, path, message) {
  if (!report.gaps.some((gap) => gap.code === code && gap.path === path)) {
    report.gaps.push({ code, path: path || '', message });
  }
  report.status = 'incomplete';
  report.verdict = report.findings.some((finding) => ['critical', 'high'].includes(finding.severity)) ? 'block' : 'review';
}

export function summarize(report) {
  const inventory = Array.isArray(report.inventory) ? report.inventory : [];
  const inspected = inventory.filter((entry) => entry.status === 'inspected');
  return {
    discovered_files: inventory.length,
    inspected_files: inspected.length,
    uninspected_files: inventory.length - inspected.length,
    inspected_bytes: inspected.reduce((sum, entry) => sum + (Number.isSafeInteger(entry.size) ? entry.size : 0), 0),
    findings: Array.isArray(report.findings) ? report.findings.length : 0,
  };
}

export function deriveVerdict(report) {
  if (!report || !Array.isArray(report.inventory) || !Array.isArray(report.findings) || !Array.isArray(report.gaps)) return 'review';
  if (report.findings.some((finding) => ['critical', 'high'].includes(finding?.severity))) return 'block';
  if (report.schema_version !== 1 || report.engine?.kind !== 'native-baseline' || !report.engine?.rules_version ||
    report.status !== 'complete' || report.discovery_complete !== true || report.gaps.length ||
    report.inventory.length === 0 || report.inventory.some((entry) => entry.status !== 'inspected') || report.findings.length) return 'review';
  return 'no-baseline-findings';
}

export function validReportShape(report) {
  const kinds = new Set(['text', 'binary', 'archive', 'symlink', 'submodule', 'other']);
  return Boolean(report && report.schema_version === 1 && report.engine?.id === 'skill-sentry-browser' &&
    report.engine.kind === 'native-baseline' && report.source && typeof report.source === 'object' &&
    ['complete', 'incomplete'].includes(report.status) && Array.isArray(report.inventory) &&
    report.inventory.length <= DEFAULT_LIMITS.max_files && report.inventory.every((entry) =>
      entry && validRelativePath(entry.path) && kinds.has(entry.kind) && ['inspected', 'uninspected'].includes(entry.status) &&
      (entry.size === null || Number.isSafeInteger(entry.size) && entry.size >= 0)) &&
    Array.isArray(report.findings) && report.findings.length <= DEFAULT_LIMITS.max_findings && report.findings.every((finding) =>
      finding && SEVERITIES.has(finding.severity) && typeof finding.rule_id === 'string' &&
      typeof finding.title === 'string' && validRelativePath(finding.path) && typeof finding.excerpt === 'string') &&
    Array.isArray(report.gaps) && report.gaps.length <= DEFAULT_LIMITS.max_files * 3 + 100 && report.gaps.every((gap) =>
      gap && typeof gap.code === 'string' && typeof gap.path === 'string' && typeof gap.message === 'string'));
}

export function finalizeReport(report, cancelled = false) {
  for (const entry of report.inventory) {
    if (entry.status !== 'inspected') {
      entry.status = 'uninspected';
      entry.reason ||= cancelled ? 'cancelled' : 'not_inspected';
    }
  }
  if (!report.inventory.length) addGap(report, 'empty_scope', '', 'No payload files were inventoried. The scan cannot establish coverage.');
  if (!report.discovery_complete && !report.gaps.some((gap) => gap.code === 'discovery_incomplete')) {
    addGap(report, 'discovery_incomplete', '', 'The complete file inventory could not be established for this selection.');
  }
  if (report.inventory.some((entry) => entry.status !== 'inspected') && !report.gaps.length) {
    addGap(report, 'uninspected_files', '', 'One or more inventoried files were not inspected.');
  }
  if (cancelled) addGap(report, 'cancelled', '', 'The scan was cancelled. Pending files were not inspected.');
  report.summary = summarize(report);
  report.cancelled = cancelled;
  report.status = cancelled || report.gaps.length || report.summary.uninspected_files || !report.discovery_complete ? 'incomplete' : 'complete';
  report.verdict = deriveVerdict(report);
  report.finished_at = new Date().toISOString();
  return report;
}

export function compileRules(document) {
  if (!document || document.schema_version !== 1 || typeof document.rules_version !== 'string' ||
    !Array.isArray(document.rules) || document.rules.length === 0 || document.rules.length > 200) {
    throw new ScanError('rules_invalid', 'The baseline rules document is missing or invalid. No clean result can be issued.');
  }
  const seen = new Set();
  const rules = document.rules.map((rule) => {
    if (!rule || typeof rule.id !== 'string' || !/^[A-Za-z0-9._-]{1,80}$/.test(rule.id) || seen.has(rule.id) ||
      typeof rule.title !== 'string' || !rule.title || typeof rule.pattern !== 'string' || !rule.pattern || rule.pattern.length > 4096 ||
      !SEVERITIES.has(rule.severity) || (rule.flags != null && (typeof rule.flags !== 'string' || !/^[ims]*$/.test(rule.flags))) ||
      (rule.extensions != null && (!Array.isArray(rule.extensions) || rule.extensions.some((item) => typeof item !== 'string')))) {
      throw new ScanError('rules_invalid', 'A baseline rule failed validation. No clean result can be issued.');
    }
    seen.add(rule.id);
    let regex;
    try { regex = new RegExp(rule.pattern, [...new Set(`${rule.flags || ''}g`)].join('')); } catch {
      throw new ScanError('rules_invalid', `Baseline rule ${rule.id} is not supported in this browser.`);
    }
    return { ...rule, regex };
  });
  return { version: document.rules_version, rules };
}

function starts(bytes, signature) {
  return signature.every((byte, index) => bytes[index] === byte);
}

export function classifyBytes(path, bytes) {
  const archiveMagic = starts(bytes, [0x50, 0x4b, 0x03, 0x04]) || starts(bytes, [0x50, 0x4b, 0x05, 0x06]) ||
    starts(bytes, [0x1f, 0x8b]) || starts(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) ||
    starts(bytes, [0x52, 0x61, 0x72, 0x21]) || starts(bytes, [0x42, 0x5a, 0x68]) ||
    starts(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) || starts(bytes, [0x28, 0xb5, 0x2f, 0xfd]) ||
    (bytes.length > 262 && String.fromCharCode(...bytes.subarray(257, 262)) === 'ustar');
  if (ARCHIVE_EXT.test(path) || archiveMagic) return { kind: 'archive', reason: 'archive_unexpanded' };
  if (BINARY_EXT.test(path) || bytes.includes(0) || starts(bytes, [0x7f, 0x45, 0x4c, 0x46]) || starts(bytes, [0x4d, 0x5a]) ||
    starts(bytes, [0x89, 0x50, 0x4e, 0x47]) || starts(bytes, [0xff, 0xd8, 0xff]) || starts(bytes, [0x25, 0x50, 0x44, 0x46])) {
    return { kind: 'binary', reason: 'binary_unsupported' };
  }
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch {
    return { kind: 'other', reason: 'encoding_unsupported' };
  }
  const controls = [...text.slice(0, 8192)].filter((character) => /[\u0001-\u0008\u000b\u000e-\u001f]/u.test(character)).length;
  if (controls > 8) return { kind: 'binary', reason: 'binary_unsupported' };
  if (/^version https:\/\/git-lfs\.github\.com\/spec\/v1\r?\n/m.test(text)) {
    return { kind: 'other', reason: 'lfs_pointer' };
  }
  return { kind: 'text', text };
}

export const GAP_MESSAGES = Object.freeze({
  archive_unexpanded: 'Archive contents were not expanded or inspected. Extract in an isolated workflow and scan the complete contents.',
  binary_unsupported: 'Binary content is outside the native text baseline. Its behavior was not inspected.',
  encoding_unsupported: 'This file is not valid UTF-8. The native baseline did not inspect its contents.',
  lfs_pointer: 'This is a Git LFS pointer. The referenced object was not downloaded or inspected.',
  symlink: 'A symbolic link was inventoried. Its target was not followed or inspected.',
  submodule: 'A Git submodule was inventoried. The referenced repository was not acquired or inspected.',
  file_size_limit: 'This file exceeds the per-file byte limit and was not inspected.',
  total_size_limit: 'The scan reached its total content byte limit. This file was not inspected.',
});

export function inspectText(path, text, compiled, limits, remainingFindings) {
  const findings = [];
  const maximum = Math.min(limits.max_findings_per_file, remainingFindings);
  if (maximum <= 0) return { findings, limited: true };
  for (const rule of compiled.rules) {
    if (rule.extensions?.length && !rule.extensions.some((extension) => path.toLowerCase().endsWith(extension.toLowerCase()))) continue;
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      if (findings.length >= maximum) return { findings, limited: true };
      const before = text.slice(0, match.index);
      const line = 1 + (before.match(/\n/g) || []).length;
      const column = match.index - before.lastIndexOf('\n');
      const lineStart = before.lastIndexOf('\n') + 1;
      const lineEnd = text.indexOf('\n', match.index);
      const excerpt = text.slice(Math.max(lineStart, match.index - 80), Math.min(lineEnd < 0 ? text.length : lineEnd, match.index + 180));
      findings.push({
        rule_id: rule.id, severity: rule.severity, title: rule.title,
        category: rule.category || 'Baseline', description: rule.description || '',
        path, line, column, excerpt,
        remediation: rule.remediation || 'Review this behavior and its provenance before installation.',
      });
      if (match[0].length === 0) rule.regex.lastIndex += 1;
    }
  }
  return { findings, limited: false };
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return 'unknown';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}
