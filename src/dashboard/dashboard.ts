import { $, $$, esc, fmtTime } from '../shared/dom';
import { sendBg } from '../shared/messages';
import { describeRule } from '../shared/prompts';
import {
  getAllowlist, getBlockedLog, getCustomRules, getRemoteConfig, getSettings, setSettings,
} from '../shared/storage';
import type { BlockedEntry, CustomRuleSpec, RequestRecord, Sensitivity } from '../shared/types';

const view = $('#view');
let tab = (location.hash.slice(1) || 'stats') as string;
let seedText = '';

function toast(msg: string) {
  const t = document.createElement('div'); t.className = 'toast'; t.setAttribute('role', 'status'); t.textContent = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), 2500);
}

function show(name: string) {
  tab = name; location.hash = name;
  $$('nav button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  ({ stats: renderStats, blocked: renderBlocked, requests: renderRequests, rules: renderRules, settings: renderSettings } as Record<string, () => void>)[name]?.();
}
$$('nav button').forEach((b) => { b.onclick = () => show(b.dataset.tab!); });

const sevTone = { high: 'bad', medium: 'warn', low: '' } as const;
const srcLabel = (s: string) => (s === 'on-device' ? 'On-device' : s === 'cloud' ? 'Cloud' : 'Rules');

// ---------------- Statistics ----------------
type Daily = Record<string, { seen: number; flagged: number; blocked: number }>;
let statsDays = 7;
const dayStr = (t: number) => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
const nf = (n: number) => n.toLocaleString();

function barRows(title: string, rows: Array<[string, number]>, tone: string, wide = false): string {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return `<section class="card"><h3>${esc(title)}</h3>${rows.length ? rows.map(([k, n]) => `<div class="hbar${wide ? ' wide' : ''}"><span class="hl">${esc(k)}</span><span class="ht" aria-hidden="true"><i class="${tone}" style="width:${Math.max(3, (n / max) * 100)}%"></i></span><b>${nf(n)}</b></div>`).join('') : '<div class="muted">No data yet.</div>'}</section>`;
}

function dayChart(days: Array<{ date: string; flagged: number; blocked: number }>): string {
  const W = 680, H = 230, L = 40, R = 10, T = 12, B = 30;
  const max = Math.max(4, ...days.map((d) => d.flagged + d.blocked));
  const nice = max <= 8 ? max : Math.ceil(max / 4) * 4;
  const bw = (W - L - R) / days.length;
  const y = (v: number) => T + (H - T - B) * (1 - v / nice);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => Math.round(nice * f));
  const every = Math.ceil(days.length / 8);
  const bars = days.map((d, i) => {
    const x = L + i * bw + bw * 0.15, w = bw * 0.7;
    const hb = (H - T - B) * (d.blocked / nice), hf = (H - T - B) * (d.flagged / nice);
    const label = `${d.date}: ${d.blocked} blocked, ${d.flagged} flagged`;
    return `<g><title>${esc(label)}</title>
      ${d.blocked ? `<rect x="${x}" y="${y(0) - hb}" width="${w}" height="${hb}" fill="var(--bad)" rx="2"/>` : ''}
      ${d.flagged ? `<rect x="${x}" y="${y(0) - hb - hf}" width="${w}" height="${hf}" fill="url(#hatch)" stroke="var(--warn)" stroke-width="1" rx="2"/>` : ''}
      ${i % every === 0 ? `<text x="${x + w / 2}" y="${H - 10}" text-anchor="middle" class="axis">${esc(d.date.slice(5))}</text>` : ''}</g>`;
  }).join('');
  const total = days.reduce((a, d) => a + d.flagged + d.blocked, 0);
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Bar chart of flagged and blocked items per day, ${total} in total" class="chart">
    <defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="var(--warnbg)"/><line x1="0" y1="0" x2="0" y2="6" stroke="var(--warn)" stroke-width="2"/></pattern></defs>
    ${ticks.map((t) => `<line x1="${L}" x2="${W - R}" y1="${y(t)}" y2="${y(t)}" stroke="var(--line)"/><text x="${L - 6}" y="${y(t) + 4}" text-anchor="end" class="axis">${t}</text>`).join('')}
    ${bars}</svg>
    <div class="legend"><span><i class="sw" style="background:var(--bad)"></i> Blocked</span><span><i class="sw hatch"></i> Flagged</span></div>`;
}

async function renderStats() {
  const [dailyRaw, log] = await Promise.all([sendBg<Daily | { error: string } | null>({ type: 'get-stats' }).catch(() => null), getBlockedLog()]);
  const stale = !dailyRaw || 'error' in dailyRaw;
  const daily: Daily = stale ? {} : (dailyRaw as Daily);
  const draw = () => {
    const from = Date.now() - statsDays * 86400_000;
    // The log is a lower bound for flagged/blocked per day, so activity from before the counters
    // existed still shows up. Requests inspected can only come from the counters.
    const fromLog: Record<string, { flagged: number; blocked: number }> = {};
    for (const e of log) {
      if (e.action === 'allowed') continue;
      const k = dayStr(e.time);
      const d = (fromLog[k] ??= { flagged: 0, blocked: 0 });
      if (e.action === 'blocked') d.blocked++; else d.flagged++;
    }
    const days = Array.from({ length: statsDays }, (_, i) => {
      const date = dayStr(Date.now() - (statsDays - 1 - i) * 86400_000);
      const d = daily?.[date];
      const l = fromLog[date];
      return { date, seen: d?.seen ?? 0, flagged: Math.max(d?.flagged ?? 0, l?.flagged ?? 0), blocked: Math.max(d?.blocked ?? 0, l?.blocked ?? 0) };
    });
    const sum = (k: 'seen' | 'flagged' | 'blocked') => days.reduce((a, d) => a + d[k], 0);
    const seen = sum('seen'), flagged = sum('flagged'), blocked = sum('blocked');
    const rate = seen ? ((flagged + blocked) / seen) * 100 : 0;
    const items = log.filter((e) => e.time >= from && e.action !== 'allowed');
    const count = <K extends string>(f: (e: BlockedEntry) => K) => {
      const m = new Map<K, number>(); for (const e of items) m.set(f(e), (m.get(f(e)) ?? 0) + 1);
      return [...m.entries()].sort((a, b) => b[1] - a[1]);
    };
    const doms = new Map<string, { n: number; sev: number; last: number }>();
    const sevN = { low: 1, medium: 2, high: 3 } as const;
    for (const e of items) { const d = doms.get(e.domain) ?? { n: 0, sev: 0, last: 0 }; d.n++; d.sev = Math.max(d.sev, sevN[e.severity]); d.last = Math.max(d.last, e.time); doms.set(e.domain, d); }
    const topDomains = [...doms.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 8);
    const reasons = count((e) => e.reason.replace(/"[^"]*"/g, '"…"').slice(0, 90)).slice(0, 6);
    const since = Object.keys(daily ?? {}).sort()[0];
    const sevName = ['', 'low', 'medium', 'high'];
    $('#sbody').innerHTML = `
      ${stale ? '<div class="card" role="alert"><b>Counters unavailable.</b> Reload Gatekeeper on chrome://extensions so the background service worker picks up the new version. Totals below come from the log only.</div>' : ''}
      <div class="kpis">
        <div class="card kpi"><span class="muted">Requests inspected</span><b>${nf(seen)}</b></div>
        <div class="card kpi"><span class="muted">Flagged</span><b class="t-warn">${nf(flagged)}</b></div>
        <div class="card kpi"><span class="muted">Blocked</span><b class="t-bad">${nf(blocked)}</b></div>
        <div class="card kpi"><span class="muted">Flagged or blocked</span><b>${rate < 0.01 && rate > 0 ? '<0.01' : rate.toFixed(2)}%</b><span class="muted">of requests</span></div>
      </div>
      <section class="card"><h3>Flagged and blocked per day</h3>${dayChart(days)}
        <details><summary class="muted">Show as table</summary><table><thead><tr><th>Day</th><th>Requests</th><th>Flagged</th><th>Blocked</th></tr></thead><tbody>${[...days].reverse().map((d) => `<tr><td>${d.date}</td><td>${nf(d.seen)}</td><td>${d.flagged}</td><td>${d.blocked}</td></tr>`).join('')}</tbody></table></details></section>
      <div class="grid three">
        ${barRows('By type', count((e) => e.type), 'b-acc')}
        ${barRows('By severity', count((e) => e.severity), 'b-warn')}
        ${barRows('By where it was judged', count((e) => (e.source === 'on-device' ? 'On-device' : e.source === 'cloud' ? 'Cloud' : 'Rules')), 'b-ok')}
      </div>
      <div class="grid two">
        <section class="card"><h3>Top domains</h3>${topDomains.length ? `<table><thead><tr><th>Domain</th><th>Items</th><th>Worst severity</th><th>Last seen</th></tr></thead><tbody>${topDomains.map(([d, v]) => `<tr><td class="mono">${esc(d)}</td><td>${v.n}</td><td><span class="chip ${['', '', 'warn', 'bad'][v.sev]}">${sevName[v.sev]}</span></td><td>${fmtTime(v.last)}</td></tr>`).join('')}</tbody></table>` : '<div class="muted">Nothing blocked or flagged in this period.</div>'}</section>
        ${barRows('Top reasons', reasons.map(([k, n]) => [k, n] as [string, number]), 'b-bad', true)}
      </div>
      <p class="muted">Request counts start when this version was installed (${since ?? 'today'}). Flagged and blocked totals never go below what the log holds, and the log keeps 30 days.</p>`;
  };
  view.innerHTML = `<div class="filters"><label class="row">Period <select id="per" aria-label="Period"><option value="7">Last 7 days</option><option value="14">Last 14 days</option><option value="30">Last 30 days</option></select></label><button id="sref">Refresh</button></div><div id="sbody"></div>`;
  const per = $('#per') as HTMLSelectElement;
  per.value = String(statsDays);
  per.onchange = () => { statsDays = Number(per.value); draw(); };
  $('#sref').onclick = () => renderStats();
  draw();
}

// ---------------- Blocked and flagged (F7) ----------------
async function renderBlocked() {
  const all = await getBlockedLog();
  view.innerHTML = `
    <div class="filters">
      <input type="search" id="q" placeholder="Search domain or reason" aria-label="Search">
      <select id="ftype" aria-label="Type"><option value="">All types</option><option>page</option><option>request</option><option>download</option></select>
      <select id="fsev" aria-label="Severity"><option value="">All severities</option><option>high</option><option>medium</option><option>low</option></select>
      <select id="fsrc" aria-label="Verdict source"><option value="">All sources</option><option value="on-device">On-device</option><option value="cloud">Cloud</option><option value="rules">Rules</option></select>
      <button id="clear">Clear log</button></div>
    <div id="tbl"></div>`;
  const draw = () => {
    const q = ($('#q') as HTMLInputElement).value.toLowerCase();
    const t = ($('#ftype') as HTMLSelectElement).value, sv = ($('#fsev') as HTMLSelectElement).value, sr = ($('#fsrc') as HTMLSelectElement).value;
    const rows = all.filter((e) => (!t || e.type === t) && (!sv || e.severity === sv) && (!sr || e.source === sr) && (!q || (e.domain + e.reason).toLowerCase().includes(q)));
    $('#tbl').innerHTML = rows.length ? `<table><thead><tr><th>Time</th><th>Type</th><th>Domain</th><th>Reason</th><th>Severity</th><th>Source</th><th>Action</th></tr></thead><tbody>${rows.map(row).join('')}</tbody></table>`
      : '<div class="card empty"><b>Nothing blocked or flagged yet.</b><div class="muted">Gatekeeper stays quiet on safe pages.</div></div>';
    $$('[data-act]').forEach((b) => { b.onclick = () => act(b.dataset.act!, b.dataset.id!, all); });
  };
  const row = (e: BlockedEntry) => `<tr class="${e.severity === 'high' ? 'hi' : e.action === 'flagged' ? 'flag' : ''}">
    <td>${fmtTime(e.time)}</td><td>${e.type}</td><td class="mono">${esc(e.domain)}</td>
    <td>${esc(e.reason)}${e.rule ? `<div class="muted">Rule: ${esc(e.rule)}</div>` : ''}${e.detail ? `<details><summary class="muted">Technical detail</summary><div class="mono">${esc(e.detail)}<br>${esc(e.url)}</div></details>` : ''}</td>
    <td><span class="chip ${sevTone[e.severity]}">${e.severity}</span></td><td>${srcLabel(e.source)}</td>
    <td class="row"><span class="chip">${e.action}</span>
      <button data-act="allow" data-id="${e.id}">Allow</button>
      <button data-act="report" data-id="${e.id}" ${e.reported ? 'disabled' : ''}>${e.reported ? 'Reported' : 'Report'}</button>
      <button data-act="rule" data-id="${e.id}">Block things like this</button></td></tr>`;
  ['q', 'ftype', 'fsev', 'fsrc'].forEach((id) => { $('#' + id).addEventListener('input', draw); });
  $('#clear').onclick = async () => { await sendBg({ type: 'clear-log' }); renderBlocked(); };
  draw();
}

async function act(kind: string, id: string, all: BlockedEntry[]) {
  const e = all.find((x) => x.id === id);
  if (!e) return;
  if (kind === 'allow') { await sendBg({ type: 'allow-site', domain: e.domain, mode: 'always' }); toast(`${e.domain} allowed`); }
  if (kind === 'report') { const r = await sendBg<{ error?: string }>({ type: 'report', domain: e.domain, kind: 'false_alarm', entryId: e.id }); toast(r?.error ? 'Report failed (is Firebase configured?)' : 'Report sent'); renderBlocked(); }
  if (kind === 'rule') { seedText = `${e.type} ${e.domain} ${e.detail ?? ''}`; show('rules'); }
}

// ---------------- Request log (power user, F16 export) ----------------
async function renderRequests() {
  const tabs = (await chrome.tabs.query({})).filter((t) => t.id != null && /^https?:/.test(t.url ?? ''));
  view.innerHTML = `<div class="filters">
    <select id="tabsel" aria-label="Tab">${tabs.map((t) => `<option value="${t.id}">${esc((t.title ?? t.url ?? '').slice(0, 60))}</option>`).join('')}</select>
    <input type="search" id="q" placeholder="Filter by domain or URL" aria-label="Filter"><select id="ft" aria-label="Type"><option value="">All types</option>${['main_frame', 'sub_frame', 'script', 'xmlhttprequest', 'image', 'stylesheet', 'font', 'media', 'other'].map((x) => `<option>${x}</option>`).join('')}</select>
    <label class="row"><input type="checkbox" id="only"> Flagged only</label>
    <button id="ej">Export JSON</button><button id="ec">Export CSV</button></div><div id="tbl"></div>`;
  let rows: RequestRecord[] = [];
  const load = async () => { rows = (await sendBg<RequestRecord[]>({ type: 'get-requests', tabId: Number(($('#tabsel') as HTMLSelectElement).value) })) ?? []; draw(); };
  const filtered = () => {
    const q = ($('#q') as HTMLInputElement).value.toLowerCase(), t = ($('#ft') as HTMLSelectElement).value, only = ($('#only') as HTMLInputElement).checked;
    return rows.filter((r) => (!t || r.type === t) && (!q || r.url.toLowerCase().includes(q)) && (!only || r.flags.length || r.blocked)).slice(-1000).reverse();
  };
  const draw = () => {
    const f = filtered();
    $('#tbl').innerHTML = f.length ? `<table><thead><tr><th>Method</th><th>Status</th><th>Type</th><th>Domain</th><th>Size</th><th>Flags</th></tr></thead><tbody>${f.map((r) => `<tr class="${r.flags.length || r.blocked ? 'flag' : ''}"><td>${r.method}</td><td>${r.blocked ? 'blocked' : r.status ?? '…'}</td><td>${r.type}</td><td class="mono" title="${esc(r.url)}">${esc(r.domain)}</td><td>${r.size ?? ''}</td><td>${r.flags.map((x) => `<span class="chip warn">${esc(x)}</span>`).join(' ')}</td></tr>`).join('')}</tbody></table>` : '<div class="card empty">No requests recorded for this tab.</div>';
  };
  const dl = (name: string, mime: string, body: string) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([body], { type: mime })); a.download = name; a.click(); };
  $('#ej').onclick = () => dl('gatekeeper-requests.json', 'application/json', JSON.stringify(rows, null, 2));
  $('#ec').onclick = () => dl('gatekeeper-requests.csv', 'text/csv', 'time,method,status,type,domain,url,flags\n' + rows.map((r) => [new Date(r.time).toISOString(), r.method, r.status ?? '', r.type, r.domain, JSON.stringify(r.url), r.flags.join('|')].join(',')).join('\n'));
  ['q', 'ft', 'only'].forEach((id) => $('#' + id).addEventListener('input', draw));
  $('#tabsel').addEventListener('change', load);
  void load();
}

// ---------------- My rules (F19) ----------------
interface Preview { spec?: CustomRuleSpec; summary?: string; warning?: string | null; matches?: number; clarification?: string; source?: string; error?: string }
async function renderRules() {
  const rules = await getCustomRules();
  view.innerHTML = `<div class="grid two">
    <section class="card"><h2>Describe what to block</h2>
      <p class="muted">Write it in your own words, for example "Never let me download .exe or .apk files". Gatekeeper turns it into a rule you can review first. Rules apply to <b>every</b> site, including trusted and allowed ones.</p>
      <label class="sr" for="rt">Rule description</label><textarea id="rt" placeholder="Block zip downloads except from github.com">${esc(seedText ? '' : '')}</textarea>
      <div class="row"><button class="primary" id="go">Preview rule</button><span id="busy" class="muted"></span></div>
      <div id="pv" aria-live="polite"></div></section>
    <section class="card"><h2>Your rules</h2>${rules.length ? rules.map((r) => `<div class="rule"><label class="row"><input type="checkbox" data-t="${r.id}" ${r.enabled ? 'checked' : ''} aria-label="Enabled"></label><div class="grow"><b>${esc(r.original || r.spec.description)}</b><div class="muted">${esc(describeRule(r.spec))}</div></div><button data-d="${r.id}">Delete</button></div>`).join('') : '<div class="muted">No custom rules yet. Built-in protections always stay on.</div>'}</section></div>`;
  const ta = $('#rt') as HTMLTextAreaElement;
  if (seedText) { ta.value = ''; ta.placeholder = 'Describe what to block about: ' + seedText.slice(0, 80); }
  const seed = seedText; seedText = '';
  $('#go').onclick = async () => {
    $('#busy').textContent = 'Thinking…'; $('#pv').innerHTML = '';
    const p = await sendBg<Preview>({ type: 'translate-rule', text: ta.value, seedRequest: seed || undefined });
    $('#busy').textContent = '';
    showPreview(p, ta.value);
  };
  $$('[data-t]').forEach((c) => { (c as HTMLInputElement).onchange = async () => { await sendBg({ type: 'toggle-rule', id: c.dataset.t!, enabled: (c as HTMLInputElement).checked }); }; });
  $$('[data-d]').forEach((b) => { b.onclick = async () => { await sendBg({ type: 'delete-rule', id: b.dataset.d! }); renderRules(); }; });
}
function showPreview(p: Preview, original: string) {
  const el = $('#pv');
  if (p.error) { el.innerHTML = `<p class="chip bad">${esc(p.error)}</p>`; return; }
  if (p.clarification) { el.innerHTML = `<div class="card"><b>One question first</b><p>${esc(p.clarification)}</p><p class="muted">Add the answer to your description and preview again.</p></div>`; return; }
  el.innerHTML = `<div class="card"><h3>Preview</h3><p>${esc(p.summary)}</p>
    <p class="muted">Would have matched <b>${p.matches ?? 0}</b> items in the last 7 days. Understood ${p.source === 'on-device' ? 'on your device' : p.source === 'cloud' ? 'with a cloud model' : 'by built-in rules'}.</p>
    ${p.warning ? `<p class="chip warn" role="alert">⚠ ${esc(p.warning)}</p>` : ''}
    <div class="row"><button class="primary" id="ok">Confirm rule</button><button id="edit">Edit</button></div></div>`;
  $('#ok').onclick = async () => { const r = await sendBg<{ error?: string }>({ type: 'confirm-rule', spec: p.spec!, original }); if (r?.error) toast(r.error); else { toast('Rule added'); renderRules(); } };
  $('#edit').onclick = () => { el.innerHTML = ''; ($('#rt') as HTMLTextAreaElement).focus(); };
}

// ---------------- Settings ----------------
async function renderSettings() {
  const [s, allow, rc] = await Promise.all([getSettings(), getAllowlist(), getRemoteConfig()]);
  const hasDebugger = await chrome.permissions.contains({ permissions: ['debugger'] });
  view.innerHTML = `<div class="grid two">
    <section class="card"><h2>Protection level</h2>
      ${(['relaxed', 'balanced', 'strict'] as Sensitivity[]).map((m) => `<label class="row"><input type="radio" name="sens" value="${m}" ${s.sensitivity === m ? 'checked' : ''}> <b>${m[0].toUpperCase() + m.slice(1)}</b> <span class="muted">${{ relaxed: 'fewer warnings', balanced: 'recommended', strict: 'warns earlier' }[m]}</span></label>`).join('')}
      <h2 style="margin-top:16px">Deep scan</h2>
      <label class="row"><input type="checkbox" id="deep" ${s.deepScan && hasDebugger ? 'checked' : ''}> Allow "Deep scan this tab"</label>
      <p class="muted">Uses Chrome's debugging access to read page responses for one tab at a time. Chrome shows a "debugging" banner while it runs.</p>
      <div class="row"><button id="scan">Deep scan the current tab</button><span id="scanout" class="muted"></span></div></section>
    <section class="card"><h2>Privacy: what stays where</h2>
      <ul><li><b>Stays on this device:</b> your browsing, request logs, page text, verdicts, allow list.</li>
      <li><b>Sent to the cloud only when the on-device model is unavailable or unsure:</b> a short summary of one page (domain, title, field types, up to 2,000 characters of text). Never cookies, form values or full URLs.</li>
      <li><b>Reports you send:</b> the domain, verdict and reason, tied to an anonymous ID.</li></ul>
      <h2>AI status</h2><div id="ai" class="muted">Checking…</div>
      <div class="row"><button id="test">Test AI</button><button id="testc">Test cloud</button><button id="rcb">Refresh Remote Config</button></div><pre id="aiout" class="mono"></pre></section>
    <section class="card"><h2>Allowed sites</h2>${Object.keys(allow).length ? Object.entries(allow).map(([d, e]) => `<div class="rule"><div class="grow mono">${esc(d)} <span class="chip">${e.mode}</span></div><button data-rm="${esc(d)}">Remove</button></div>`).join('') : '<div class="muted">No allowed sites.</div>'}</section>
    <section class="card"><h2>Performance</h2><p class="muted">Measured on this device. Targets: Tier 1 under 1 ms per request, on-device verdict under 2 s.</p>
      <div id="perf" class="mono">Loading…</div><button id="perfr">Refresh</button></section>
    <section class="card"><h2>Live tuning</h2><p class="muted">Delivered by Firebase Remote Config.</p>
      <div class="mono">confidence_threshold = ${rc.confidence_threshold}<br>block_threshold = ${rc.block_threshold}<br>cloud_model = ${esc(rc.cloud_model)}<br>emergency_blocklist = ${rc.emergency_blocklist.length} domains<br>protected_brands = ${rc.protected_brands.length}</div></section></div>`;
  $$('input[name=sens]').forEach((r) => { (r as HTMLInputElement).onchange = async () => { await setSettings({ ...(await getSettings()), sensitivity: (r as HTMLInputElement).value as Sensitivity }); await sendBg({ type: 'settings-changed' }); toast('Saved'); }; });
  ($('#deep') as HTMLInputElement).onchange = async (e) => {
    const on = (e.target as HTMLInputElement).checked;
    if (on) { const ok = await chrome.permissions.request({ permissions: ['debugger'] }); (e.target as HTMLInputElement).checked = ok; await setSettings({ ...(await getSettings()), deepScan: ok }); }
    else { await chrome.permissions.remove({ permissions: ['debugger'] }); await setSettings({ ...(await getSettings()), deepScan: false }); }
  };
  $('#scan').onclick = async () => {
    const [t] = await chrome.tabs.query({ active: true, lastFocusedWindow: true, url: ['http://*/*', 'https://*/*'] });
    if (!t?.id) { $('#scanout').textContent = 'Open a website tab first.'; return; }
    $('#scanout').textContent = 'Scanning for about 6 seconds…';
    const r = await sendBg<{ ok: boolean; summary?: string; error?: string }>({ type: 'enable-deep-scan', tabId: t.id });
    $('#scanout').textContent = r.ok ? r.summary ?? '' : r.error === 'permission-needed' ? 'Turn on Deep scan above first.' : `Failed: ${r.error}`;
  };
  $$('[data-rm]').forEach((b) => { b.onclick = async () => { await sendBg({ type: 'remove-allow', domain: b.dataset.rm! }); renderSettings(); }; });
  $('#rcb').onclick = async () => { const ok = await sendBg<boolean>({ type: 'refresh-config' }); toast(ok ? 'Remote Config updated' : 'Using defaults (Firebase not reachable or not configured)'); renderSettings(); };
  const runTest = (cloud: boolean) => async () => { $('#aiout').textContent = 'Running…'; const r = await sendBg<unknown>({ type: 'ai-test', cloud }); $('#aiout').textContent = JSON.stringify(r, null, 2); };
  $('#test').onclick = runTest(false);
  $('#testc').onclick = runTest(true);
  const loadPerf = async () => {
    const p = await sendBg<{ tier1: { samples: number; medianMs: number | null; p95Ms: number | null }; verdict: { samples: number; medianMs: number | null; p95Ms: number | null; onDeviceMedianMs: number | null; cloudMedianMs: number | null; rulesMedianMs: number | null }; onDeviceShare: number | null }>({ type: 'get-perf' });
    const ms = (n: number | null, d = 2) => (n == null ? 'n/a' : n.toFixed(d) + ' ms');
    const share = p.onDeviceShare == null ? 'n/a' : Math.round(p.onDeviceShare * 100) + '%';
    $('#perf').innerHTML = `Tier 1 per request: median <b>${ms(p.tier1.medianMs, 3)}</b>, p95 ${ms(p.tier1.p95Ms, 3)} (${p.tier1.samples} samples)<br>
      Time to verdict: median <b>${ms(p.verdict.medianMs, 0)}</b>, p95 ${ms(p.verdict.p95Ms, 0)} (${p.verdict.samples} pages)<br>
      On-device median ${ms(p.verdict.onDeviceMedianMs, 0)} · cloud median ${ms(p.verdict.cloudMedianMs, 0)} · rules-only ${ms(p.verdict.rulesMedianMs, 0)}<br>
      AI verdicts on-device: <b>${share}</b>`;
  };
  $('#perfr').onclick = loadPerf;
  void loadPerf();
  void sendBg<{ configured: boolean; nano: string }>({ type: 'ai-status' }).then((st) => {
    $('#ai').innerHTML = `Firebase: <b>${st.configured ? 'configured' : 'not configured (copy .env.example to .env)'}</b><br>Gemini Nano: <b>${esc(st.nano)}</b>`;
  });
}

show(['stats', 'blocked', 'requests', 'rules', 'settings'].includes(tab) ? tab : 'stats');
