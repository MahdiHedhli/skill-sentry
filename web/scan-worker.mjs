import { scanSelection } from './engine.mjs';
import { addGap, createReport, finalizeReport, ScanError } from './core.mjs';

let active = null;

async function loadRules(signal) {
  const response = await fetch(new URL('../rules/baseline.json', import.meta.url), {
    credentials: 'omit', redirect: 'error', cache: 'no-cache', signal,
  });
  if (!response.ok) throw new ScanError('rules_unavailable', 'The baseline rules could not be loaded. The scanner cannot issue a complete result.');
  if (!response.body?.getReader) throw new ScanError('rules_unavailable', 'The browser could not enforce the rules file size limit.');
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let bytes = 0;
  let text = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 512 * 1024) {
        await reader.cancel();
        throw new ScanError('rules_invalid', 'The baseline rules exceed the supported size limit.');
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return JSON.parse(text);
  } catch (error) {
    if (error instanceof ScanError) throw error;
    throw new ScanError('rules_invalid', 'The baseline rules could not be parsed. No clean result can be issued.');
  } finally { reader.releaseLock(); }
}

self.addEventListener('message', async (event) => {
  const message = event.data;
  if (message?.type === 'cancel') {
    active?.controller.abort();
    return;
  }
  if (message?.type !== 'scan' || active) return;
  const controller = new AbortController();
  active = { id: message.id, controller };
  try {
    const rulesDocument = await loadRules(controller.signal);
    const report = await scanSelection(message.request, {
      rulesDocument, signal: controller.signal,
      onProgress: (progress) => self.postMessage({ type: 'progress', id: message.id, ...progress }),
    });
    self.postMessage({ type: 'result', id: message.id, report });
  } catch (error) {
    const report = createReport({ kind: message.request?.kind || 'unknown', url: message.request?.url || '' });
    const cancelled = controller.signal.aborted;
    addGap(report, cancelled ? 'cancelled' : error instanceof ScanError ? error.code : 'worker_error', '', cancelled ? 'The scan was cancelled.' : error instanceof ScanError ? error.message : 'The browser worker could not complete the scan.');
    self.postMessage({ type: 'result', id: message.id, report: finalizeReport(report, cancelled) });
  } finally { active = null; }
});
