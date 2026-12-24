import {
  DEFAULT_LIMITS, ScanError, addGap, classifyBytes, compileRules, createReport,
  finalizeReport, GAP_MESSAGES, inspectText, parseGitHubUrl, summarize, validRelativePath,
} from './core.mjs';
import { createGitHubClient, inventoryGitHub, readGitHubBlob } from './github.mjs';

const FATAL_ACQUISITION = new Set(['cancelled', 'scan_timeout', 'request_timeout', 'request_limit', 'github_rate_limit', 'response_limit', 'github_network_error']);

export async function scanSelection(request, {
  rulesDocument, signal, onProgress = () => {}, fetchFn = globalThis.fetch,
  limits = DEFAULT_LIMITS,
} = {}) {
  const isGitHub = request.kind === 'github';
  const report = createReport(isGitHub
    ? { kind: 'github', url: request.url, scope: 'unresolved' }
    : { kind: request.folder ? 'local-folder' : 'local-files', scope: 'browser-file-selection', name: request.label || 'Selected files', selected_file_count: request.selectedCount ?? request.files?.length ?? 0 }, limits);
  let cancelled = false;
  let consumedBytes = 0;
  let lastProgress = 0;
  const started = Date.now();
  const localFiles = new Map();
  let client;
  function check() {
    if (signal?.aborted) throw new ScanError('cancelled', 'The scan was cancelled.');
    if (Date.now() - started > report.limits.max_scan_ms) throw new ScanError('scan_timeout', 'The scan reached its time limit.');
  }
  function progress(phase, message, force = false) {
    if (!force && Date.now() - lastProgress < 100) return;
    lastProgress = Date.now();
    report.summary = summarize(report);
    onProgress({ phase, message, report });
  }
  function skip(entry, reason, message) {
    entry.reason = reason;
    entry.status = 'uninspected';
    addGap(report, reason, entry.path, message);
  }
  try {
    check();
    const compiled = compileRules(rulesDocument);
    report.engine.rules_version = compiled.version;
    progress('prepare', 'Loading the native baseline and checking the source.', true);
    if (isGitHub) {
      const parsed = parseGitHubUrl(request.url);
      client = createGitHubClient(parsed, report.limits, signal, (stats) => {
        report.transport = { ...stats, authentication: 'none' };
        progress('acquire', 'Reading public Git objects. No repository code is running.');
      }, fetchFn);
      await inventoryGitHub(parsed, report, client, (phase, message) => progress(phase, message, true));
      if (parsed.mode === 'blob') {
        addGap(report, 'selected_file_scope', report.source.subpath, 'Only one repository file was selected. The rest of the skill payload and its bundled dependencies were not inventoried. Use a skill folder or repository URL for payload review.');
      }
    } else {
      if (request.kind !== 'local' || !Array.isArray(request.files)) throw new ScanError('input_invalid', 'Choose files or a folder to scan.');
      addGap(report, request.folder ? 'local_folder_inventory' : 'selected_files_scope', '', request.folder
        ? 'Browser folder selection does not expose Git modes or prove that symlinks, submodules, hidden entries, and every directory item were supplied. Use the local scanner for a verifiable filesystem inventory.'
        : 'Only the selected files were supplied. The rest of the skill payload and its dependencies were not inventoried.');
      for (const item of request.files) {
        check();
        if (report.inventory.length >= report.limits.max_files) {
          addGap(report, 'file_limit', '', `File inventory stopped at ${report.limits.max_files} entries. Other selected files were not inspected.`);
          break;
        }
        if (!item || !validRelativePath(item.path) || !item.file || typeof item.file.arrayBuffer !== 'function' ||
          !Number.isSafeInteger(item.file.size) || item.file.size < 0) {
          addGap(report, 'local_file_invalid', '', 'A selected file has an unsupported path or could not be read as a regular browser File.');
          continue;
        }
        if (localFiles.has(item.path)) {
          const prior = report.inventory.find((entry) => entry.path === item.path);
          skip(prior, 'duplicate_local_path', 'Two selected files have the same relative path. Their identity is ambiguous.');
          continue;
        }
        localFiles.set(item.path, item.file);
        report.inventory.push({ path: item.path, size: item.file.size, kind: 'other', status: 'uninspected', reason: 'pending' });
      }
      if ((request.selectedCount ?? request.files.length) > report.inventory.length && !report.gaps.some((gap) => gap.code === 'file_limit')) {
        addGap(report, 'selection_incomplete', '', 'Not every selected browser file could be added to the inventory.');
      }
      // The File API supplies bytes, but not the filesystem metadata needed to prove a full payload inventory.
      report.discovery_complete = false;
    }
    progress('inspect', 'Inspecting inventoried text files with the native baseline.', true);
    for (const entry of report.inventory) {
      check();
      if (entry.reason !== 'pending') continue;
      if (entry.size !== null && entry.size > report.limits.max_file_bytes) {
        skip(entry, 'file_size_limit', GAP_MESSAGES.file_size_limit);
        continue;
      }
      if (entry.size !== null && consumedBytes + entry.size > report.limits.max_total_bytes) {
        skip(entry, 'total_size_limit', GAP_MESSAGES.total_size_limit);
        continue;
      }
      if (report.findings.length >= report.limits.max_findings) {
        skip(entry, 'finding_limit', 'The scan reached its finding limit. Remaining rules and files were not fully evaluated.');
        continue;
      }
      try {
        const bytes = isGitHub
          ? await readGitHubBlob(entry, client, report.limits)
          : new Uint8Array(await localFiles.get(entry.path).arrayBuffer());
        check();
        if (entry.size !== null && bytes.byteLength !== entry.size) throw new ScanError('file_size_mismatch', 'The file bytes did not match the inventoried size.', entry.path);
        entry.size = bytes.byteLength;
        if (entry.size > report.limits.max_file_bytes) {
          skip(entry, 'file_size_limit', GAP_MESSAGES.file_size_limit);
          continue;
        }
        if (consumedBytes + entry.size > report.limits.max_total_bytes) {
          skip(entry, 'total_size_limit', GAP_MESSAGES.total_size_limit);
          continue;
        }
        consumedBytes += entry.size;
        const classified = classifyBytes(entry.path, bytes);
        entry.kind = classified.kind;
        if (classified.kind !== 'text') {
          skip(entry, classified.reason, GAP_MESSAGES[classified.reason]);
          continue;
        }
        const result = inspectText(entry.path, classified.text, compiled, report.limits, report.limits.max_findings - report.findings.length);
        report.findings.push(...result.findings);
        if (result.limited) {
          skip(entry, 'finding_limit', 'The finding limit was reached before all rule matches could be recorded. This file is not counted as fully inspected.');
        } else {
          entry.status = 'inspected';
          delete entry.reason;
        }
      } catch (error) {
        const known = error instanceof ScanError;
        skip(entry, known ? error.code : 'file_read_error', known ? error.message : 'The file could not be read or analyzed.');
        if (FATAL_ACQUISITION.has(error.code)) throw error;
      }
      progress('inspect', `Inspected ${summarize(report).inspected_files} of ${report.inventory.length} inventoried files.`);
      // Let cancellation messages run between files, even when the input is local.
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  } catch (error) {
    cancelled = error?.code === 'cancelled' || signal?.aborted === true;
    addGap(report, error instanceof ScanError ? error.code : 'scan_error', error?.path || '', error instanceof ScanError ? error.message : 'The scan could not finish. Pending files remain uninspected.');
  }
  report.content_bytes_read = consumedBytes;
  if (client) report.transport = { ...client.stats, authentication: 'none' };
  finalizeReport(report, cancelled);
  progress('finished', cancelled ? 'Scan cancelled. Coverage is incomplete.' : 'Scan finished. Review the findings and coverage.', true);
  return report;
}
