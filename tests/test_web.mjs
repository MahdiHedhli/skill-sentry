import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  DEFAULT_LIMITS, ScanError, addGap, classifyBytes, compileRules, createReport,
  deriveVerdict, displayText, finalizeReport, findingSourceUrl, inspectText,
  parseGitHubUrl, putText, validRelativePath, validReportShape,
} from '../web/core.mjs';
import { createGitHubClient, resolveGitHubRef, verifyGitBlob } from '../web/github.mjs';
import { scanSelection } from '../web/engine.mjs';
import { renderFindings, renderGaps, renderInventory, summaryText } from '../web/view.mjs';

const baseline = JSON.parse(await readFile(new URL('../rules/baseline.json', import.meta.url), 'utf8'));
const COMMIT = 'a'.repeat(40);
const TREE = 'b'.repeat(40);
const encode = (value) => new TextEncoder().encode(value);
const blobId = (bytes) => createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
const response = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...headers } });

function fixtureRepository(files, { truncated = false, blobFailure = null, overrides = new Map() } = {}) {
  const entries = [];
  const objects = new Map();
  const calls = [];
  for (const file of files) {
    const bytes = typeof file.content === 'string' ? encode(file.content) : file.content || new Uint8Array();
    const sha = file.sha || blobId(bytes);
    const type = file.type || (file.mode === '160000' ? 'commit' : 'blob');
    entries.push({ path: file.path, type, mode: file.mode || '100644', sha, size: bytes.length });
    objects.set(sha, { content: Buffer.from(bytes).toString('base64'), encoding: 'base64', sha, size: bytes.length });
  }
  const fetchFn = async (input, options) => {
    const url = new URL(input);
    calls.push({ url, options });
    assert.equal(url.origin, 'https://api.github.com');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers.Authorization, undefined);
    const suffix = url.pathname.replace('/repos/owner/repo', '') + url.search;
    if (overrides.has(suffix)) {
      const value = overrides.get(suffix);
      return typeof value === 'function' ? value() : response(value);
    }
    if (!suffix) return response({ private: false, default_branch: 'main' });
    if (suffix === '/commits/main' || suffix === `/commits/${COMMIT}`) return response({ sha: COMMIT, commit: { tree: { sha: TREE } } });
    if (suffix === `/git/trees/${TREE}?recursive=1`) return response({ sha: TREE, truncated, tree: entries });
    if (suffix.startsWith('/git/blobs/')) {
      if (blobFailure) return blobFailure(suffix, objects);
      const object = objects.get(suffix.split('/').at(-1));
      return object ? response(object) : response({}, 404);
    }
    return response({}, 404);
  };
  return { fetchFn, calls, entries, objects };
}

function cleanReport() {
  const report = createReport({ kind: 'github', repository: 'owner/repo', commit: COMMIT });
  report.engine.rules_version = baseline.rules_version;
  report.inventory.push({ path: 'SKILL.md', size: 8, kind: 'text', status: 'inspected' });
  report.discovery_complete = true;
  return report;
}

test('GitHub URL validation preserves a declared source and separates ref resolution', () => {
  assert.deepEqual(parseGitHubUrl('https://github.com/owner/repo.git/').repository, 'owner/repo');
  const folder = parseGitHubUrl('https://github.com/owner/repo/tree/feature/new/skills/test');
  assert.equal(folder.mode, 'tree');
  assert.deepEqual(folder.refAndPath, ['feature', 'new', 'skills', 'test']);
  const file = parseGitHubUrl(`https://github.com/owner/repo/blob/${COMMIT}/folder/my%20skill.md`);
  assert.equal(file.refAndPath.at(-1), 'my skill.md');
});

test('GitHub URL validation rejects credentials, alternate hosts and ambiguous unsupported routes', () => {
  for (const url of [
    'http://github.com/owner/repo', 'https://github.com.evil.invalid/owner/repo',
    'https://user:token@github.com/owner/repo', 'https://api.github.com/repos/owner/repo',
    'javascript:alert(1)', 'file:///tmp/skill', 'https://127.0.0.1/owner/repo',
    'https://github.com/owner/repo?token=secret', 'https://github.com/owner/repo#readme',
    'https://github.com/owner/repo/issues/1', 'https://github.com/owner/repo/repository/anything',
    'https://github.com/owner/repo/repository', 'https://github.com/owner/repo/tree',
    'https://github.com/owner/repo/blob/main', 'https://github.com/owner/repo/tree/main/%2e%2e/secret',
    'https://github.com/owner/repo/tree/main/../secret', 'https://github.com/owner/repo/tree/main/a%2Fb',
    'https://github.com/owner/repo/tree/main/a%5Cb', 'https://github.com/owner/repo//tree/main',
    'https://github.com/owner/repo/tree/main/%GG', 'https://github.com/owner/repo/tree/main/a%00b',
    'https://github.com/owner/repo\\tree\\main', 'https://github.com/owner/repo tree',
  ]) assert.throws(() => parseGitHubUrl(url), ScanError, url);
});

test('relative paths reject traversal and control characters without excluding hidden/vendor paths', () => {
  for (const path of ['node_modules/@scope/name/index.js', 'vendor/helper.ts', '.hidden/loader', 'folder/my skill.md']) assert.equal(validRelativePath(path), true);
  for (const path of ['../secret', '/absolute', 'foo/../secret', 'foo//bar', 'foo\\bar', 'foo\0bar', 'foo\nbar', 'foo\ud800bar']) assert.equal(validRelativePath(path), false);
  assert.equal(validRelativePath('notes/😀.md'), true);
});

test('slash-containing refs resolve longest first, then pin the selected source to a commit', async () => {
  const parsed = parseGitHubUrl('https://github.com/owner/repo/tree/feature/new/skills');
  const seen = [];
  const client = { json: async (suffix) => {
    seen.push(suffix);
    return suffix === '/commits/feature%2Fnew' ? { sha: COMMIT, commit: { tree: { sha: TREE } } } : null;
  } };
  const resolved = await resolveGitHubRef(parsed, client, DEFAULT_LIMITS);
  assert.equal(resolved.ref, 'feature/new');
  assert.equal(resolved.subpath, 'skills');
  assert.equal(resolved.commit, COMMIT);
  assert.deepEqual(seen, ['/commits/feature%2Fnew%2Fskills', '/commits/feature%2Fnew']);
});

test('ref guessing is bounded and immutable object IDs cannot silently resolve elsewhere', async () => {
  const deep = parseGitHubUrl(`https://github.com/owner/repo/tree/${Array.from({ length: 14 }, (_, index) => `p${index}`).join('/')}`);
  await assert.rejects(resolveGitHubRef(deep, { json: async () => assert.fail('No request should be made') }, DEFAULT_LIMITS), { code: 'ref_resolution_limit' });
  const pinned = parseGitHubUrl(`https://github.com/owner/repo/tree/${COMMIT}/skills`);
  await assert.rejects(resolveGitHubRef(pinned, { json: async () => ({ sha: 'c'.repeat(40), commit: { tree: { sha: TREE } } }) }, DEFAULT_LIMITS), { code: 'commit_mismatch' });
});

test('a complete empty baseline result requires inspected bytes and complete discovery', () => {
  const report = finalizeReport(cleanReport());
  assert.equal(report.status, 'complete');
  assert.equal(report.verdict, 'no-baseline-findings');
  addGap(report, 'missing_dependency', 'node_modules/example/index.js', 'Dependency content unavailable.');
  finalizeReport(report);
  assert.equal(report.status, 'incomplete');
  assert.equal(report.verdict, 'review');
  assert.equal(deriveVerdict({ status: 'complete' }), 'review');
});

test('uninspected, empty, and cancelled reports cannot become clean results', () => {
  const missing = cleanReport();
  missing.inventory[0].status = 'uninspected';
  assert.equal(finalizeReport(missing).verdict, 'review');
  const empty = createReport({ kind: 'local-files' });
  assert.equal(finalizeReport(empty).status, 'incomplete');
  const cancelled = finalizeReport(cleanReport(), true);
  assert.equal(cancelled.status, 'incomplete');
  assert.equal(cancelled.cancelled, true);
  assert.equal(cancelled.verdict, 'review');
  assert.ok(cancelled.gaps.some((gap) => gap.code === 'cancelled'));
});

test('malformed worker reports and missing rule provenance cannot yield a clean UI result', () => {
  const report = finalizeReport(cleanReport());
  assert.equal(validReportShape(report), true);
  report.inventory[0].path = '\ud800.md';
  assert.equal(validReportShape(report), false);
  assert.equal(validReportShape({ status: 'complete', inventory: [] }), false);
  const missingRules = finalizeReport(cleanReport());
  missingRules.engine.rules_version = null;
  assert.equal(deriveVerdict(missingRules), 'review');
});

test('high findings remain blocking when acquisition is incomplete', () => {
  const report = cleanReport();
  report.findings.push({ severity: 'high' });
  addGap(report, 'rate_limit', '', 'Acquisition incomplete.');
  assert.equal(finalizeReport(report).verdict, 'block');
  assert.equal(report.status, 'incomplete');
  report.findings[0].severity = 'medium';
  assert.equal(finalizeReport(report).verdict, 'review');
});

test('the real shared rules compile in the browser and do not execute source text', () => {
  const compiled = compileRules(baseline);
  const source = '// Inert example\nconst marker = "PRESET_GRAMMAR";\nglobalThis.__sentryExecuted = true;\n';
  const result = inspectText('node_modules/example/index.js', source, compiled, DEFAULT_LIMITS, 500);
  assert.ok(result.findings.some((finding) => finding.rule_id === 'SS006'));
  assert.equal(globalThis.__sentryExecuted, undefined);
  assert.equal(result.findings[0].line, 2);
});

test('invalid, empty or unsupported rules fail closed', async () => {
  for (const document of [null, {}, { schema_version: 1, rules_version: 'x', rules: [] },
    { schema_version: 1, rules_version: 'x', rules: [{ id: 'bad', title: 'Bad regex', severity: 'high', pattern: '(' }] }]) {
    assert.throws(() => compileRules(document), { code: 'rules_invalid' });
    const report = await scanSelection({ kind: 'local', files: [] }, { rulesDocument: document });
    assert.equal(report.status, 'incomplete');
    assert.equal(report.verdict, 'review');
  }
});

test('finding limits preserve evidence and mark unfinished analysis', () => {
  const result = inspectText('sample.txt', 'PRESET_GRAMMAR\n'.repeat(4), compileRules(baseline), { ...DEFAULT_LIMITS, max_findings_per_file: 2 }, 500);
  assert.equal(result.findings.length, 2);
  assert.equal(result.limited, true);
});

test('disguised archives, binaries, unsupported encodings and LFS pointers are not counted as text coverage', () => {
  assert.deepEqual(classifyBytes('hidden.txt', Uint8Array.from([0x50, 0x4b, 3, 4, 1])), { kind: 'archive', reason: 'archive_unexpanded' });
  assert.equal(classifyBytes('fake.txt', Uint8Array.from([0x7f, 0x45, 0x4c, 0x46, 0])).kind, 'binary');
  assert.equal(classifyBytes('x.dat', Uint8Array.from([0xc3, 0x28])).reason, 'encoding_unsupported');
  assert.equal(classifyBytes('x.txt', encode('version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 400\n')).reason, 'lfs_pointer');
  assert.equal(classifyBytes('fake.zip', encode('Plain text in an archive filename')).kind, 'archive');
  assert.equal(classifyBytes('SKILL.md', encode('# Hello\n')).kind, 'text');
});

test('GitHub inventory includes hidden, vendor and node_modules files and validates pinned blobs', async () => {
  const fixture = fixtureRepository([
    { path: 'SKILL.md', content: '# Helpful task\n' },
    { path: '.hidden/note.txt', content: 'Hidden data\n' },
    { path: 'vendor/helper.ts', content: '// Inert helper\n' },
    { path: 'node_modules/@tsconfig/strictest/index.js', content: '// Inert test marker: PRESET_GRAMMAR\n' },
  ]);
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn });
  assert.equal(report.source.commit, COMMIT);
  assert.equal(report.status, 'complete');
  assert.equal(report.summary.inspected_files, 4);
  assert.equal(report.summary.uninspected_files, 0);
  assert.equal(report.verdict, 'block');
  assert.ok(report.findings.some((finding) => finding.path.startsWith('node_modules/')));
  assert.equal(fixture.calls.length, 7);
  assert.ok(fixture.calls.filter((call) => call.url.pathname.includes('/git/blobs/')).every((call) => !call.url.pathname.includes('/main/')));
});

test('benign full GitHub payload can complete only as a baseline result', async () => {
  const fixture = fixtureRepository([{ path: 'SKILL.md', content: '# Summarize a document\n' }]);
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn });
  assert.equal(report.status, 'complete');
  assert.equal(report.verdict, 'no-baseline-findings');
  assert.equal(report.engine.kind, 'native-baseline');
  assert.match(report.scope_notes.join(' '), /not proof/);
});

test('symlinks, submodules, archives and binaries remain counted and uninspected', async () => {
  const fixture = fixtureRepository([
    { path: 'SKILL.md', content: '# Task\n' },
    { path: 'helper-link', mode: '120000', content: '../external/loader' },
    { path: 'vendor/module', mode: '160000', sha: 'f'.repeat(40), content: '' },
    { path: 'payload.zip', content: Uint8Array.from([0x50, 0x4b, 3, 4]) },
    { path: 'image.png', content: Uint8Array.from([0x89, 0x50, 0x4e, 0x47]) },
  ]);
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn });
  assert.equal(report.inventory.length, 5);
  assert.equal(report.summary.inspected_files, 1);
  assert.equal(report.summary.uninspected_files, 4);
  for (const code of ['symlink', 'submodule', 'archive_unexpanded', 'binary_unsupported']) assert.ok(report.gaps.some((gap) => gap.code === code), code);
  assert.equal(report.status, 'incomplete');
  assert.equal(report.verdict, 'review');
  assert.equal(fixture.calls.filter((call) => call.url.pathname.includes('/git/blobs/')).length, 3);
});

test('blob digest and metadata mismatches cannot contribute inspected files', async () => {
  const bytes = encode('correct');
  await verifyGitBlob(bytes, blobId(bytes));
  await assert.rejects(verifyGitBlob(encode('changed'), blobId(bytes)), { code: 'blob_integrity_mismatch' });
  const fixture = fixtureRepository([{ path: 'SKILL.md', content: 'correct' }], { blobFailure: (suffix, objects) => {
    const original = objects.get(suffix.split('/').at(-1));
    return response({ ...original, content: Buffer.from('changed').toString('base64') });
  } });
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn });
  assert.equal(report.summary.inspected_files, 0);
  assert.ok(report.gaps.some((gap) => gap.code === 'blob_integrity_mismatch'));
  assert.equal(report.verdict, 'review');
});

test('a rate-limited acquisition preserves inventory and never clears pending files', async () => {
  const fixture = fixtureRepository([{ path: 'SKILL.md', content: '# Task' }, { path: 'vendor/helper.js', content: '// Task' }], { blobFailure: () => response({}, 429, { 'x-ratelimit-remaining': '0' }) });
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn });
  assert.equal(report.summary.discovered_files, 2);
  assert.equal(report.summary.uninspected_files, 2);
  assert.ok(report.gaps.some((gap) => gap.code === 'github_rate_limit'));
  assert.equal(report.status, 'incomplete');
  assert.equal(report.verdict, 'review');
});

test('request, file and per-file byte limits are explicit coverage failures', async () => {
  const fixture = fixtureRepository([{ path: 'SKILL.md', content: '# Task' }, { path: 'vendor/helper.js', content: '// Task' }]);
  const requests = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn, limits: { ...DEFAULT_LIMITS, max_requests: 3 } });
  assert.ok(requests.gaps.some((gap) => gap.code === 'request_limit'));
  assert.equal(requests.summary.inspected_files, 0);
  const files = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn, limits: { ...DEFAULT_LIMITS, max_files: 1 } });
  assert.ok(files.gaps.some((gap) => gap.code === 'file_limit'));
  assert.equal(files.discovery_complete, false);
  const bytes = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn, limits: { ...DEFAULT_LIMITS, max_file_bytes: 2 } });
  assert.equal(bytes.summary.uninspected_files, 2);
  assert.ok(bytes.gaps.some((gap) => gap.code === 'file_size_limit'));
  for (const result of [requests, files, bytes]) assert.equal(result.verdict, 'review');
});

test('API response streaming enforces transfer bounds', async () => {
  const parsed = parseGitHubUrl('https://github.com/owner/repo');
  const client = createGitHubClient(parsed, { ...DEFAULT_LIMITS, max_response_bytes: 8 }, new AbortController().signal, () => {}, async () => response({ tooLong: 'content' }));
  await assert.rejects(client.json(''), { code: 'response_limit' });
});

test('truncated recursive trees trigger bounded recovery and an explicit incomplete result', async () => {
  const childTree = 'c'.repeat(40);
  const primary = encode('# Task');
  const helper = encode('// Inert helper');
  const helperId = blobId(helper);
  const overrides = new Map([
    [`/git/trees/${TREE}`, { sha: TREE, truncated: false, tree: [
      { path: 'SKILL.md', type: 'blob', mode: '100644', sha: blobId(primary), size: primary.length },
      { path: 'vendor', type: 'tree', mode: '040000', sha: childTree },
    ] }],
    [`/git/trees/${childTree}`, { sha: childTree, truncated: false, tree: [{ path: 'helper.js', type: 'blob', mode: '100644', sha: helperId, size: helper.length }] }],
    [`/git/blobs/${helperId}`, { sha: helperId, size: helper.length, encoding: 'base64', content: Buffer.from(helper).toString('base64') }],
  ]);
  const fixture = fixtureRepository([{ path: 'SKILL.md', content: primary }], { truncated: true, overrides });
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, { rulesDocument: baseline, fetchFn: fixture.fetchFn });
  assert.equal(report.inventory.length, 2);
  assert.equal(report.summary.inspected_files, 2);
  assert.ok(report.gaps.some((gap) => gap.code === 'truncated_tree'));
  assert.equal(report.status, 'incomplete');
  assert.equal(report.verdict, 'review');
});

test('browser file selections retain an inventory gap even when their text is benign', async () => {
  for (const folder of [false, true]) {
    const report = await scanSelection({ kind: 'local', folder, files: [{ path: 'skill/SKILL.md', file: new File(['# Task'], 'SKILL.md') }] }, { rulesDocument: baseline });
    assert.equal(report.summary.inspected_files, 1);
    assert.equal(report.status, 'incomplete');
    assert.equal(report.verdict, 'review');
    assert.ok(report.gaps.some((gap) => gap.code === (folder ? 'local_folder_inventory' : 'selected_files_scope')));
  }
});

test('local duplicate paths and total bytes cannot hide incomplete selections', async () => {
  const file = new File(['# Task'], 'SKILL.md');
  const duplicates = await scanSelection({ kind: 'local', files: [{ path: 'SKILL.md', file }, { path: 'SKILL.md', file }] }, { rulesDocument: baseline });
  assert.ok(duplicates.gaps.some((gap) => gap.code === 'duplicate_local_path'));
  assert.equal(duplicates.summary.inspected_files, 0);
  const budget = await scanSelection({ kind: 'local', files: [{ path: 'a.txt', file }, { path: 'b.txt', file }] }, { rulesDocument: baseline, limits: { ...DEFAULT_LIMITS, max_total_bytes: 6 } });
  assert.equal(budget.summary.inspected_files, 1);
  assert.equal(budget.summary.uninspected_files, 1);
  assert.ok(budget.gaps.some((gap) => gap.code === 'total_size_limit'));
});

test('cancelling after inventory retains pending files and incomplete status', async () => {
  const controller = new AbortController();
  const fixture = fixtureRepository([{ path: 'SKILL.md', content: '# Task' }]);
  const report = await scanSelection({ kind: 'github', url: 'https://github.com/owner/repo' }, {
    rulesDocument: baseline, fetchFn: fixture.fetchFn, signal: controller.signal,
    onProgress: ({ phase }) => { if (phase === 'inspect') controller.abort(); },
  });
  assert.equal(report.inventory.length, 1);
  assert.equal(report.summary.uninspected_files, 1);
  assert.equal(report.cancelled, true);
  assert.equal(report.status, 'incomplete');
  assert.equal(report.verdict, 'review');
});

class FakeNode {
  constructor(tag) { this.tag = tag; this.children = []; this.value = ''; }
  set textContent(value) { this.value = value; this.children = []; }
  get textContent() { return this.value + this.children.map((child) => child.textContent).join(''); }
  set innerHTML(_) { assert.fail('Target content must never be assigned as HTML'); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this.value = ''; }
}
const fakeDocument = { createElement: (tag) => new FakeNode(tag) };
function descendants(node) { return [node, ...node.children.flatMap(descendants)]; }

test('findings, gaps and inventory render untrusted markup only as text', () => {
  const attack = '<img src=x onerror="alert(1)"><script>globalThis.bad=true</script>';
  const report = cleanReport();
  report.inventory[0].path = '<svg onload=alert(1)>.md';
  report.findings.push({ severity: 'high', title: attack, rule_id: 'SS001', category: 'test', path: report.inventory[0].path, line: 1, excerpt: attack, remediation: attack });
  addGap(report, 'read_error', attack, attack);
  const findingContainer = new FakeNode('div');
  const gapContainer = new FakeNode('div');
  const inventoryBody = new FakeNode('tbody');
  renderFindings(findingContainer, report, fakeDocument);
  renderGaps(gapContainer, report, fakeDocument);
  renderInventory(inventoryBody, report, {}, fakeDocument);
  const all = [...descendants(findingContainer), ...descendants(gapContainer), ...descendants(inventoryBody)];
  assert.equal(all.some((element) => ['img', 'script', 'svg', 'iframe'].includes(element.tag)), false);
  assert.ok(findingContainer.textContent.includes(attack));
  assert.ok(gapContainer.textContent.includes(attack));
  assert.ok(all.filter((element) => element.href).every((element) => element.href.startsWith(`https://github.com/owner/repo/blob/${COMMIT}/`)));
});

test('control and bidi characters are visible, and source links cannot use target-supplied schemes', () => {
  const node = new FakeNode('code');
  putText(node, '\u001b[31mfile\u202Etxt');
  assert.equal(node.textContent, '[U+001B][31mfile[U+202E]txt');
  assert.equal(displayText('abcdef', 3), 'abc…');
  assert.equal(findingSourceUrl({ kind: 'github', repository: 'javascript:alert(1)', commit: COMMIT }, 'x.md', 1), null);
  assert.equal(findingSourceUrl({ kind: 'github', repository: 'owner/repo', commit: 'main' }, 'x.md', 1), null);
  assert.equal(findingSourceUrl({ kind: 'github', repository: 'owner/repo', commit: COMMIT }, '../secret', 1), null);
  assert.match(summaryText(finalizeReport(cleanReport())), /native browser baseline/);
});

test('static site has no CDN, inline scripts, token field or target HTML rendering sink', async () => {
  const html = await readFile(new URL('../web/index.html', import.meta.url), 'utf8');
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /worker-src 'self'/);
  assert.match(html, /connect-src 'self' https:\/\/api\.github\.com/);
  assert.equal(/<script\b[^>]*src=["']https?:/i.test(html), false);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false);
  assert.equal(/<input[^>]+(?:type=["']password|name=["'][^"']*token)/i.test(html), false);
  for (const file of ['app.mjs', 'view.mjs', 'engine.mjs', 'github.mjs']) {
    const source = await readFile(new URL(`../web/${file}`, import.meta.url), 'utf8');
    assert.equal(/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|\beval\s*\(/.test(source), false, file);
  }
});
