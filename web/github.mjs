import { ScanError, addGap, isObjectId, validRelativePath } from './core.mjs';

function abortError(signal) {
  if (signal?.aborted) throw new ScanError('cancelled', 'The scan was cancelled.');
}

export function createGitHubClient(parsed, limits, signal, onRequest = () => {}, fetchFn = globalThis.fetch) {
  const started = Date.now();
  const stats = { requests: 0, transferred_bytes: 0, remaining: null, reset_at: null };
  const base = `https://api.github.com/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}`;
  function check() {
    abortError(signal);
    if (Date.now() - started > limits.max_scan_ms) throw new ScanError('scan_timeout', 'The scan reached its time limit.');
  }
  async function json(suffix, { allowNotFound = false } = {}) {
    check();
    if (!suffix.startsWith('/') && suffix !== '') throw new ScanError('internal_error', 'Invalid API request path.');
    if (stats.requests >= limits.max_requests) throw new ScanError('request_limit', `The browser request budget of ${limits.max_requests} was reached. Remaining files were not acquired.`);
    if (stats.remaining === 0) throw new ScanError('github_rate_limit', 'GitHub reports no remaining unauthenticated API requests. Try later or use a complete local scan.');
    stats.requests += 1;
    onRequest(stats);
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), Math.min(limits.request_timeout_ms, Math.max(1, limits.max_scan_ms - (Date.now() - started))));
    try {
      const response = await fetchFn(`${base}${suffix}`, {
        method: 'GET', mode: 'cors', credentials: 'omit', redirect: 'error', cache: 'no-store',
        headers: { Accept: 'application/vnd.github+json' }, signal: controller.signal,
      });
      const remaining = response.headers.get('x-ratelimit-remaining');
      if (remaining !== null && /^\d+$/.test(remaining)) stats.remaining = Number(remaining);
      const reset = response.headers.get('x-ratelimit-reset');
      if (reset !== null && /^\d+$/.test(reset)) stats.reset_at = new Date(Number(reset) * 1000).toISOString();
      onRequest(stats);
      if (response.status === 404 && allowNotFound) {
        await response.body?.cancel();
        return null;
      }
      if (!response.ok) {
        await response.body?.cancel();
        if (response.status === 403 || response.status === 429) {
          throw new ScanError('github_rate_limit', `GitHub denied or rate limited this request (HTTP ${response.status}). Coverage is incomplete. No token is requested by this page.`);
        }
        if (response.status === 404) throw new ScanError('github_not_found', 'GitHub did not return this public repository or object. Private repositories are not supported here.');
        throw new ScanError('github_http_error', `GitHub returned HTTP ${response.status}. Coverage is incomplete.`);
      }
      const declared = response.headers.get('content-length');
      if (declared !== null && Number(declared) > limits.max_response_bytes) {
        await response.body?.cancel();
        throw new ScanError('response_limit', 'The API response exceeds the browser response byte limit.');
      }
      if (!response.body?.getReader) throw new ScanError('streaming_unavailable', 'This browser cannot enforce the response size limit.');
      const reader = response.body.getReader();
      const chunks = [];
      let length = 0;
      try {
        while (true) {
          check();
          const { done, value } = await reader.read();
          if (done) break;
          length += value.byteLength;
          stats.transferred_bytes += value.byteLength;
          if (length > limits.max_response_bytes || stats.transferred_bytes > limits.max_transfer_bytes) {
            await reader.cancel();
            throw new ScanError('response_limit', 'The scan reached its API response or transfer byte limit.');
          }
          chunks.push(value);
        }
      } finally { reader.releaseLock(); }
      const bytes = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch {
        throw new ScanError('github_invalid_json', 'GitHub returned a response that could not be validated as JSON.');
      }
    } catch (error) {
      if (error instanceof ScanError) throw error;
      abortError(signal);
      if (controller.signal.aborted) throw new ScanError('request_timeout', 'A GitHub request exceeded its time limit.');
      throw new ScanError('github_network_error', 'The browser could not complete a GitHub API request. CORS, connectivity, or a repository redirect may be involved.');
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    }
  }
  return { json, check, stats };
}

function validateCommit(data) {
  if (!data || !isObjectId(data.sha) || !isObjectId(data.commit?.tree?.sha)) {
    throw new ScanError('commit_invalid', 'GitHub did not provide a valid immutable commit and tree.');
  }
  return { commit: data.sha.toLowerCase(), tree: data.commit.tree.sha.toLowerCase() };
}

export async function resolveGitHubRef(parsed, client, limits) {
  if (parsed.mode === 'repository') {
    const metadata = await client.json('');
    if (!metadata || metadata.private !== false || typeof metadata.default_branch !== 'string' || !metadata.default_branch) {
      throw new ScanError('repository_invalid', 'A public repository with a default branch is required.');
    }
    const resolved = validateCommit(await client.json(`/commits/${encodeURIComponent(metadata.default_branch)}`));
    return { ...resolved, ref: metadata.default_branch, subpath: '' };
  }
  const segments = parsed.refAndPath;
  // A full object ID is unambiguous. Named refs may themselves contain slashes.
  if (isObjectId(segments[0])) {
    const resolved = validateCommit(await client.json(`/commits/${segments[0]}`));
    if (resolved.commit !== segments[0].toLowerCase()) throw new ScanError('commit_mismatch', 'The resolved commit did not match the requested object ID.');
    return { ...resolved, ref: segments[0], subpath: segments.slice(1).join('/') };
  }
  const count = parsed.mode === 'blob' ? segments.length - 1 : segments.length;
  if (count > limits.max_ref_candidates) {
    throw new ScanError('ref_resolution_limit', 'The URL has too many ambiguous ref/path segments. Use a GitHub permalink containing the full commit ID.');
  }
  for (let length = count; length >= 1; length -= 1) {
    const ref = segments.slice(0, length).join('/');
    const result = await client.json(`/commits/${encodeURIComponent(ref)}`, { allowNotFound: true });
    if (result) return { ...validateCommit(result), ref, subpath: segments.slice(length).join('/') };
  }
  throw new ScanError('ref_not_found', 'No branch, tag, or commit could be resolved from this URL.');
}

function entryKind(entry) {
  if (entry.mode === '120000') return 'symlink';
  if (entry.type === 'commit' || entry.mode === '160000') return 'submodule';
  if (entry.type === 'blob' && ['100644', '100755'].includes(entry.mode)) return 'other';
  return 'other';
}

export async function inventoryGitHub(parsed, report, client, progress = () => {}) {
  progress('resolve', 'Resolving the repository reference to a commit.');
  const resolved = await resolveGitHubRef(parsed, client, report.limits);
  report.source = {
    kind: 'github', url: parsed.url, repository: parsed.repository,
    ref: resolved.ref, commit: resolved.commit, subpath: resolved.subpath,
    scope: parsed.mode === 'blob' ? 'selected-file' : resolved.subpath ? 'selected-subtree' : 'repository',
  };
  const trees = new Map();
  const byPath = new Map();
  let inventoryLimited = false;
  let discoveryFailed = false;
  async function tree(sha, recursive = false) {
    const key = `${sha}:${recursive}`;
    if (trees.has(key)) return trees.get(key);
    const data = await client.json(`/git/trees/${sha}${recursive ? '?recursive=1' : ''}`);
    if (!data || !Array.isArray(data.tree) || typeof data.truncated !== 'boolean' || data.sha?.toLowerCase() !== sha.toLowerCase()) {
      throw new ScanError('tree_invalid', 'GitHub returned an invalid or mismatched tree object.');
    }
    trees.set(key, data);
    return data;
  }
  function register(entry, path, allowRepeat = false) {
    if (!validRelativePath(path) || !isObjectId(entry?.sha)) {
      addGap(report, 'tree_entry_invalid', validRelativePath(path) ? path : '', 'A tree entry has an invalid path or object ID and could not be inventoried.');
      discoveryFailed = true;
      return true;
    }
    if (byPath.has(path)) {
      const previous = byPath.get(path);
      if (!allowRepeat || previous.object_id !== entry.sha || previous.mode !== entry.mode) {
        addGap(report, 'tree_duplicate_path', path, 'The tree contains duplicate or inconsistent entries for this path.');
        discoveryFailed = true;
      }
      return true;
    }
    if (report.inventory.length >= report.limits.max_files) {
      addGap(report, 'file_limit', '', `File inventory stopped at ${report.limits.max_files} entries. Additional payload files may exist.`);
      inventoryLimited = true;
      return false;
    }
    const row = {
      path, size: Number.isSafeInteger(entry.size) && entry.size >= 0 ? entry.size : null,
      kind: entryKind(entry), mode: entry.mode, object_id: entry.sha,
      status: 'uninspected', reason: 'pending',
    };
    if (row.kind === 'symlink' || row.kind === 'submodule') {
      row.reason = row.kind;
      addGap(report, row.kind, path, row.kind === 'symlink'
        ? 'A symbolic link was inventoried. Its target was not followed or inspected.'
        : 'A Git submodule was inventoried. The referenced repository was not acquired or inspected.');
    } else if (entry.type !== 'blob' || !['100644', '100755'].includes(entry.mode)) {
      row.reason = 'unsupported_git_entry';
      addGap(report, row.reason, path, 'This Git entry type or mode is outside the browser baseline.');
    }
    report.inventory.push(row);
    byPath.set(path, row);
    return true;
  }
  let selected = { type: 'tree', mode: '040000', sha: resolved.tree };
  const pathParts = resolved.subpath ? resolved.subpath.split('/') : [];
  let traversed = '';
  for (const part of pathParts) {
    if (selected.type !== 'tree' || selected.mode !== '040000') {
      if (traversed) register(selected, traversed);
      throw new ScanError('path_not_directory', 'The selected path traverses a non-directory, symlink, or submodule.', traversed);
    }
    const data = await tree(selected.sha);
    if (data.truncated) {
      addGap(report, 'truncated_tree', traversed, 'GitHub truncated a tree needed to resolve the selected path. Coverage cannot be established.');
      discoveryFailed = true;
    }
    const matches = data.tree.filter((entry) => entry.path === part);
    if (matches.length !== 1 || !isObjectId(matches[0]?.sha)) throw new ScanError('path_not_found', 'The selected path could not be resolved uniquely at the pinned commit.', resolved.subpath);
    selected = matches[0];
    traversed = traversed ? `${traversed}/${part}` : part;
  }
  if (parsed.mode === 'blob' && selected.type === 'tree') throw new ScanError('path_type_mismatch', 'The file URL resolves to a directory.', traversed);
  if (parsed.mode === 'tree' && (selected.type !== 'tree' || selected.mode !== '040000')) {
    if (traversed) register(selected, traversed);
    throw new ScanError('path_type_mismatch', 'The folder URL resolves to a non-directory.', traversed);
  }
  progress('inventory', 'Inventorying all paths, including hidden and dependency folders.');
  if (selected.type !== 'tree') {
    register(selected, traversed);
    report.discovery_complete = !discoveryFailed && !inventoryLimited;
    return;
  }
  const recursive = await tree(selected.sha, true);
  for (const entry of recursive.tree) {
    client.check();
    if (!entry || !validRelativePath(entry.path) || !isObjectId(entry.sha)) {
      addGap(report, 'tree_entry_invalid', '', 'A tree entry has an invalid path or object ID and could not be inventoried.');
      discoveryFailed = true;
      continue;
    }
    if (entry.type === 'tree' && entry.mode === '040000') continue;
    const path = traversed ? `${traversed}/${entry.path}` : entry.path;
    if (!register(entry, path)) break;
  }
  if (recursive.truncated) {
    addGap(report, 'truncated_tree', traversed, 'GitHub returned a truncated recursive tree. Bounded subtree recovery was attempted, but this scan remains incomplete.');
    discoveryFailed = true;
    const pending = [{ sha: selected.sha, path: traversed, depth: 0, ancestors: [] }];
    while (pending.length && !inventoryLimited) {
      client.check();
      const current = pending.shift();
      if (current.depth > report.limits.max_depth || current.ancestors.includes(current.sha)) {
        addGap(report, 'tree_depth_limit', current.path, 'A tree exceeded the supported depth or repeated an ancestor. Descendants were not inventoried.');
        continue;
      }
      const data = await tree(current.sha);
      if (data.truncated) addGap(report, 'truncated_tree', current.path, 'GitHub also truncated a non-recursive tree. Some descendants may be missing.');
      for (const entry of data.tree) {
        if (!entry || typeof entry.path !== 'string' || entry.path.includes('/') || !validRelativePath(entry.path) || !isObjectId(entry.sha)) {
          addGap(report, 'tree_entry_invalid', current.path, 'A subtree entry is invalid. Some descendants may be missing.');
          continue;
        }
        const path = current.path ? `${current.path}/${entry.path}` : entry.path;
        if (entry.type === 'tree' && entry.mode === '040000') {
          pending.push({ sha: entry.sha, path, depth: current.depth + 1, ancestors: [...current.ancestors, current.sha] });
        } else if (!register(entry, path, true)) break;
      }
      progress('inventory', 'Recovering paths from a truncated tree. Coverage remains incomplete.');
    }
  }
  report.discovery_complete = !discoveryFailed && !inventoryLimited;
}

export async function verifyGitBlob(bytes, objectId, cryptoProvider = globalThis.crypto) {
  if (!cryptoProvider?.subtle || !isObjectId(objectId)) throw new ScanError('integrity_unavailable', 'This browser cannot verify the pinned Git object.');
  const prefix = new TextEncoder().encode(`blob ${bytes.length}\0`);
  const data = new Uint8Array(prefix.length + bytes.length);
  data.set(prefix);
  data.set(bytes, prefix.length);
  const digest = await cryptoProvider.subtle.digest(objectId.length === 40 ? 'SHA-1' : 'SHA-256', data);
  const actual = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  if (actual !== objectId.toLowerCase()) throw new ScanError('blob_integrity_mismatch', 'The downloaded content does not match its pinned Git object ID.');
}

export async function readGitHubBlob(entry, client, limits) {
  client.check();
  const data = await client.json(`/git/blobs/${entry.object_id}`);
  if (!data || data.encoding !== 'base64' || typeof data.content !== 'string' || data.sha?.toLowerCase() !== entry.object_id.toLowerCase() ||
    !Number.isSafeInteger(data.size) || data.size < 0 || (entry.size !== null && data.size !== entry.size)) {
    throw new ScanError('blob_invalid', 'GitHub returned invalid, truncated, or mismatched blob metadata.', entry.path);
  }
  if (data.size > limits.max_file_bytes) throw new ScanError('file_size_limit', 'The file exceeds the per-file byte limit.', entry.path);
  if (data.content.length > Math.ceil(limits.max_file_bytes * 1.5) + 1024) throw new ScanError('blob_invalid', 'The encoded blob exceeds the bounded size expected for this file.', entry.path);
  let binary;
  try { binary = atob(data.content.replace(/[\r\n]/g, '')); } catch {
    throw new ScanError('blob_invalid', 'The blob content is not valid Base64.', entry.path);
  }
  if (binary.length !== data.size) throw new ScanError('blob_size_mismatch', 'The decoded blob length does not match its recorded size.', entry.path);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  await verifyGitBlob(bytes, entry.object_id);
  client.check();
  return bytes;
}
