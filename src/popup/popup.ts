import { $, esc } from '../shared/dom';
import { sendBg } from '../shared/messages';
import type { TabStatus } from '../shared/types';

const app = $('#app');
const LABEL: Record<string, [string, string, string]> = {
  safe: ['Safe', '✓', 'ok'], allowed: ['Allowed by you', '✓', 'ok'], checking: ['Checking…', '…', ''],
  suspicious: ['Suspicious', '!', 'warn'], malicious: ['Blocked', '✕', 'bad'],
};
let tab: chrome.tabs.Tab | undefined;
let explanation = '';
let reported = '';

async function render() {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab?.url ?? '';
  if (!tab?.id || !/^https?:/.test(url)) {
    app.innerHTML = `<div class="head"><div class="shield safe">✓</div><div><h1>Gatekeeper is on</h1><div class="muted">Nothing to check on this page.</div></div></div>${footer()}`;
    wire();
    return;
  }
  const st = (await sendBg<TabStatus | null>({ type: 'get-tab-status', tabId: tab.id })) ?? null;
  const state = st?.state ?? 'checking';
  const [label, glyph, tone] = LABEL[state] ?? LABEL.checking;
  const v = st?.verdict;
  const host = new URL(url).hostname;
  app.innerHTML = `
    <div class="head">
      <div class="shield ${state}" aria-hidden="true">${glyph}</div>
      <div><h1>${esc(host)}</h1>
      <div class="row"><span class="chip ${tone}">${label}</span>
      ${v ? `<span class="chip" title="Where the analysis ran">${v.source === 'on-device' ? 'On-device' : v.source === 'cloud' ? 'Cloud' : 'Rules'}</span>` : ''}</div></div>
    </div>
    <div>${esc(v?.reason ?? (state === 'checking' ? 'Gatekeeper is looking at this page.' : 'No problems found.'))}</div>
    <div class="stats" role="group" aria-label="This tab">
      <div><b>${st?.stats.seen ?? 0}</b><span class="muted">requests</span></div>
      <div><b>${st?.stats.flagged ?? 0}</b><span class="muted">flagged</span></div>
      <div><b>${st?.stats.blocked ?? 0}</b><span class="muted">blocked</span></div>
    </div>
    ${explanation ? `<div class="explain" role="status">${esc(explanation)}</div>` : ''}
    <div class="actions">
      ${state !== 'allowed' ? `<button id="allow-once">Allow once</button><button id="allow-always">Always allow</button>` : `<button id="unallow">Remove allow</button>`}
      ${v ? `<button id="why">Why?</button>` : ''}
      <button id="report-fa" ${reported ? 'disabled' : ''}>${reported || 'Report false alarm'}</button>
      <button id="report-mp" ${reported ? 'disabled' : ''}>Report missed phish</button>
    </div>
    ${footer()}`;
  wire(host);
  if (state === 'checking') setTimeout(render, 900);
}

const footer = () => `<footer><button class="link" id="dash">Open dashboard</button><span class="muted">Analysis stays on your device.</span></footer>`;

function wire(host = '') {
  $('#dash').onclick = () => { chrome.tabs.create({ url: chrome.runtime.getURL('src/dashboard/dashboard.html') }); window.close(); };
  const on = (id: string, fn: () => void) => { const el = document.getElementById(id); if (el) el.onclick = fn; };
  on('allow-once', async () => { await sendBg({ type: 'allow-site', domain: host, mode: 'once', tabId: tab?.id }); render(); });
  on('allow-always', async () => { await sendBg({ type: 'allow-site', domain: host, mode: 'always', tabId: tab?.id }); render(); });
  on('unallow', async () => { await sendBg({ type: 'remove-allow', domain: host }); await chrome.tabs.reload(tab!.id!); window.close(); });
  on('why', async () => {
    explanation = 'Asking the model…'; render();
    const r = await sendBg<{ explanation?: string; error?: string }>({ type: 'explain', domain: host });
    explanation = r.explanation ?? 'Explanation unavailable right now.'; render();
  });
  const report = (kind: 'false_alarm' | 'missed_phish') => async () => {
    reported = 'Sending…'; render();
    const r = await sendBg<{ error?: string }>({ type: 'report', domain: host, kind });
    reported = r?.error ? 'Report failed' : 'Thanks, reported'; render();
  };
  on('report-fa', report('false_alarm'));
  on('report-mp', report('missed_phish'));
}

void render();
