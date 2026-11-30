import { registrableDomain, hostnameOf } from '../shared/domain';
import type { BgMessage } from '../shared/messages';
import {
  getBlockedLog, getCustomRules, getSettings, getVerdict, pruneVerdicts, putVerdict, updateBlocked, setBlockedLog,
} from '../shared/storage';
import { TOP_SITES } from '../shared/config';
import { matchRequest } from '../shared/rulematch';
import { checkDomain } from '../shared/tier1';
import type { PageSignals, Verdict } from '../shared/types';
import { callOffscreen, ensureOffscreen } from './ai';
import { getConfig, invalidateConfig, refreshRemoteConfig } from './config';
import { blockDomain, syncCustomRules, unblockDomain } from './dnr';
import { decideDownload, getHeld, startDownloadGatekeeper } from './downloads';
import { refreshMonitorCache, startMonitor } from './monitor';
import { confirmRule, deleteRule, previewFor, toggleRule, translateRule } from './rules';
import {
  allowSite, handleSignals, helloReply, interstitialUrl, isAllowed, logEntry, pushState, removeAllow,
} from './router';
import { bump, dropTab, getTab, hasTab, resetTab, restoreTabs, toStatus } from './state';
import { getDailyStats } from './stats';
import { getPerf } from './perf';
import { setBadge } from './ui';

void restoreTabs();
startMonitor();
startDownloadGatekeeper();
void refreshMonitorCache();

// ---- Keep Gemini Nano loaded: a cold load (~8 s) is slower than the whole AI budget ----
let lastNav = 0;
let warmInFlight: Promise<void> | null = null;
function warmNano(): Promise<void> {
  warmInFlight ??= (async () => {
    try {
      const cfg = await getConfig();
      await callOffscreen({ type: 'warmup', cfg: { cloud_model: cfg.cloud_model } }, 60000);
    } catch { /* Nano unavailable or Firebase not ready; the cloud path still works */ }
  })().finally(() => { warmInFlight = null; });
  return warmInFlight;
}
void warmNano();
chrome.alarms.create('warm', { periodInMinutes: 3 });

chrome.runtime.onInstalled.addListener(async (d) => {
  await syncCustomRules();
  void ensureOffscreen().then(refreshRemoteConfig).catch(() => {});
  chrome.alarms.create('rc-refresh', { periodInMinutes: 60 });
  chrome.alarms.create('log-prune', { periodInMinutes: 360 });
  chrome.alarms.create('warm', { periodInMinutes: 3 });
  void warmNano();
  if (d.reason === 'install') chrome.tabs.create({ url: chrome.runtime.getURL('src/onboarding/onboarding.html') });
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create('rc-refresh', { periodInMinutes: 60 });
  void refreshRemoteConfig().then(refreshMonitorCache);
});
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name === 'rc-refresh') { await refreshRemoteConfig(); await refreshMonitorCache(); await applyEmergencyBlocklist(); }
  if (a.name === 'log-prune') { await setBlockedLog(await getBlockedLog()); await pruneVerdicts(); }
  if (a.name === 'warm') {
    // Only keep the model warm while the user is actually browsing (last navigation within 10 minutes).
    if (!lastNav) lastNav = Number((await chrome.storage.session.get('lastNav')).lastNav ?? 0);
    if (Date.now() - lastNav < 10 * 60_000) await warmNano();
  }
});

/** Emergency blocklist (Remote Config) becomes dynamic DNR rules for sub-resources. */
async function applyEmergencyBlocklist() {
  const cfg = await getConfig();
  for (const d of cfg.emergency_blocklist) await blockDomain(d);
}

// ---- Custom-rule navigation gate: runs before any trusted-site shortcut ----
const bypass = new Map<string, number>();
const bypassKey = (tabId: number, url: string) => `${tabId}:${url}`;

async function gateCustomRules(tabId: number, url: string, host: string): Promise<boolean> {
  const until = bypass.get(bypassKey(tabId, url));
  if (until && until > Date.now()) { bypass.delete(bypassKey(tabId, url)); return false; }
  const rules = (await getCustomRules()).filter((r) => r.enabled && r.spec.target === 'request' && r.spec.action !== 'warn');
  for (const r of rules) {
    const m = r.spec.match;
    if (m.resourceTypes.length && !m.resourceTypes.includes('main_frame')) continue;
    if (!matchRequest(r.spec, { url, domain: host, initiatorDomain: '', method: 'GET', type: 'main_frame' })) continue;
    const blocked = r.spec.action === 'block';
    if (blocked) bump(getTab(tabId), 'blocked'); else bump(getTab(tabId), 'flagged');
    await logEntry('request', url, host, `${blocked ? 'Blocked' : 'Asked about'} by your rule: ${r.spec.description}`, 'medium', 'rules', blocked ? 'blocked' : 'flagged', undefined, r.spec.description);
    const q = new URLSearchParams({ tab: String(tabId), u: url, rule: r.spec.description, mode: blocked ? 'block' : 'ask' });
    await chrome.tabs.update(tabId, { url: chrome.runtime.getURL('src/interstitial/interstitial.html') + '?' + q.toString() }).catch(() => {});
    return true;
  }
  return false;
}

// ---- Navigation gate: block known-bad domains before they render ----
chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || !/^https?:/.test(d.url)) return;
  const host = hostnameOf(d.url);
  const reg = registrableDomain(host);
  const t = resetTab(d.tabId, d.url, host);
  // Custom rules apply to EVERY site, including top, allowlisted and verified ones: check them first.
  if (await gateCustomRules(d.tabId, d.url, host)) return;
  if (Date.now() - lastNav > 30_000) void chrome.storage.session.set({ lastNav: Date.now() }).catch(() => {});
  lastNav = Date.now();
  // Fast paths first: top sites and allowed sites never wait on anything.
  if (TOP_SITES.has(reg)) { void pushState(d.tabId, 'safe', { verdict: 'safe', spoof: false, brand: '', confidence: 1, reason: 'Well-known site.', source: 'rules' }); return; }
  void setBadge(d.tabId, 'checking', 0);
  if (await isAllowed(host)) { void pushState(d.tabId, 'allowed'); return; }
  const cfg = await getConfig();
  const v = await getVerdict(reg);
  const emergency = cfg.emergency_blocklist.some((x) => reg === registrableDomain(x));
  if (emergency || (v && v.verdict === 'malicious' && v.confidence >= cfg.effectiveBlock)) {
    const verdict: Verdict = v ?? { verdict: 'malicious', spoof: false, brand: '', confidence: 1, reason: 'This website is on Gatekeeper\'s emergency block list.', source: 'rules' };
    bump(t, 'blocked');
    await chrome.tabs.update(d.tabId, { url: interstitialUrl(d.tabId, d.url, verdict) });
    return;
  }
  const dom = checkDomain(host, cfg.protected_brands);
  if (dom) { t.tier1Flags.push(dom.code); if (dom.severity === 'high') t.strongTier1 = true; }
});

chrome.tabs.onRemoved.addListener((id) => dropTab(id));

// ---- Message router ----
chrome.runtime.onMessage.addListener((msg: BgMessage & { target?: string }, sender, sendResponse) => {
  if (msg?.target === 'offscreen') return false;
  handle(msg, sender).then(sendResponse, (e) => sendResponse({ error: String(e?.message ?? e) }));
  return true;
});

async function handle(msg: BgMessage, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const tabId = sender.tab?.id;
  switch (msg.type) {
    case 'page-hello': return tabId != null ? helloReply(tabId, msg.url) : null;
    case 'page-signals':
      if (tabId != null && sender.tab?.url) {
        const s: PageSignals = { ...msg.signals, tier1Flags: getTab(tabId).tier1Flags };
        void handleSignals(tabId, sender.tab.url, s);
      }
      return true;
    case 'page-rule-hit': {
      const r = (await getCustomRules()).find((x) => x.id === msg.ruleId);
      if (r && tabId != null) {
        bump(getTab(tabId), 'flagged');
        await logEntry('page', msg.url, hostnameOf(msg.url), `Matched your rule: ${r.spec.description}`, 'medium', 'rules', r.spec.action === 'block' ? 'blocked' : 'flagged', undefined, r.spec.description);
      }
      return true;
    }
    case 'get-tab-status': {
      if (!hasTab(msg.tabId)) return null;
      return toStatus(getTab(msg.tabId));
    }
    case 'get-requests': return hasTab(msg.tabId) ? getTab(msg.tabId).requests : [];
    case 'allow-site': {
      await allowSite(msg.domain, msg.mode);
      await unblockDomain(msg.domain);
      if (msg.tabId != null) await pushState(msg.tabId, 'allowed');
      return true;
    }
    case 'remove-allow': await removeAllow(msg.domain); return true;
    case 'interstitial-proceed': {
      const host = hostnameOf(msg.url);
      await allowSite(host, 'once');
      await unblockDomain(host);
      await chrome.tabs.update(msg.tabId, { url: msg.url });
      return true;
    }
    case 'rule-proceed': {
      bypass.set(bypassKey(msg.tabId, msg.url), Date.now() + 60_000);
      await chrome.tabs.update(msg.tabId, { url: msg.url });
      return true;
    }
    case 'interstitial-newtab': await chrome.tabs.update(msg.tabId, { url: 'chrome://newtab' }); return true;
    case 'interstitial-back': {
      try {
        const hist = await chrome.tabs.goBack(msg.tabId).then(() => true).catch(() => false);
        if (!hist) await chrome.tabs.update(msg.tabId, { url: 'chrome://newtab' });
      } catch { await chrome.tabs.remove(msg.tabId).catch(() => {}); }
      return true;
    }
    case 'download-decision': await decideDownload(msg.downloadId, msg.keep); return true;
    case 'get-download-info': return getHeld(msg.downloadId);
    case 'report': {
      const log = await getBlockedLog();
      const e = log.find((x) => x.id === msg.entryId);
      const v = await getVerdict(registrableDomain(msg.domain));
      await callOffscreen({
        type: 'report', domain: registrableDomain(msg.domain), kind: msg.kind,
        verdict: v?.verdict ?? e?.severity ?? 'unknown', reason: (e?.reason ?? v?.reason ?? '').slice(0, 300),
      }, 15000);
      if (msg.entryId) await updateBlocked(msg.entryId, { reported: true });
      return true;
    }
    case 'explain': {
      const cfg = await getConfig();
      const v = (await getVerdict(registrableDomain(msg.domain)));
      const sig = [...(hasTab(tabId ?? -1) ? [getTab(tabId!).signals] : [])][0];
      if (!v) return { explanation: 'Gatekeeper has no stored verdict for this site yet.', source: 'rules' };
      return callOffscreen({ type: 'explain', verdict: v, signals: sig, cfg: { cloud_model: cfg.cloud_model } }, 15000);
    }
    case 'translate-rule': return translateRule(msg.text, msg.seedRequest);
    case 'preview-rule': return previewFor(msg.spec);
    case 'confirm-rule': return confirmRule(msg.spec, msg.original);
    case 'toggle-rule': await toggleRule(msg.id, msg.enabled); return true;
    case 'delete-rule': await deleteRule(msg.id); return true;
    case 'ai-status': {
      const st = await callOffscreen<{ configured: boolean; nano: string }>({ type: 'status' }, 8000).catch(() => ({ configured: false, nano: 'unknown' }));
      return st;
    }
    case 'ai-test': {
      const cfg = await getConfig();
      const v = await callOffscreen<Verdict>({
        type: 'spoof', deep: Boolean(msg.cloud),
        signals: { domain: 'hdfc-secure-login.example', registrableDomain: 'hdfc-secure-login.example', title: 'HDFC NetBanking Login', brandsFound: ['HDFC Bank'], formTargets: ['hdfc-secure-login.example'], hasPassword: true, hasOtp: false, hasCard: false, fieldTypes: ['password'], domainAgeHint: 'unknown', visibleText: 'Welcome to HDFC Bank NetBanking. Enter your customer ID and password.', tier1Flags: ['lookalike-brand-in-domain'] },
        cfg: { protected_brands: cfg.protected_brands, cloud_model: cfg.cloud_model },
      }, 100000);
      return v;
    }
    case 'ai-diag': {
      const cfg = await getConfig();
      return callOffscreen({ type: 'diag', cfg: { cloud_model: cfg.cloud_model } }, 240000);
    }
    case 'refresh-config': { const ok = await refreshRemoteConfig(); await refreshMonitorCache(); return ok; }
    case 'settings-changed': invalidateConfig(); await refreshMonitorCache(); return getSettings();
    case 'enable-deep-scan': return deepScan(msg.tabId);
    case 'get-perf': return getPerf();
    case 'get-stats': return getDailyStats();
    case 'clear-log': await setBlockedLog([]); return true;
    default: return null;
  }
}

// ---- Deep scan (F14): opt-in chrome.debugger capture for one tab ----
async function deepScan(tabId: number): Promise<{ ok: boolean; summary?: string; error?: string }> {
  const granted = await chrome.permissions.contains({ permissions: ['debugger'] });
  if (!granted) return { ok: false, error: 'permission-needed' };
  const target = { tabId };
  const bodies: string[] = [];
  try {
    await chrome.debugger.attach(target, '1.3');
    await chrome.debugger.sendCommand(target, 'Network.enable');
    const onEvent = async (_s: chrome.debugger.Debuggee, method: string, params?: object) => {
      if (method !== 'Network.responseReceived') return;
      const p = params as { requestId: string; type: string; response: { url: string; mimeType: string } };
      if (!['Script', 'XHR', 'Fetch', 'Document'].includes(p.type)) return;
      try {
        const r = (await chrome.debugger.sendCommand(target, 'Network.getResponseBody', { requestId: p.requestId })) as { body: string };
        bodies.push(`${p.response.url.slice(0, 120)} :: ${r.body.slice(0, 300).replace(/\s+/g, ' ')}`);
      } catch { /* body not available */ }
    };
    chrome.debugger.onEvent.addListener(onEvent);
    await chrome.tabs.reload(tabId);
    await new Promise((r) => setTimeout(r, 6000));
    chrome.debugger.onEvent.removeListener(onEvent);
    await chrome.debugger.detach(target);
    const cfg = await getConfig();
    const t = getTab(tabId);
    const v: Verdict = t.verdict ?? { verdict: 'suspicious', spoof: false, brand: '', confidence: 0.5, reason: bodies.slice(0, 8).join(' | ').slice(0, 900), source: 'rules' };
    const r = await callOffscreen<{ explanation: string }>({ type: 'explain', verdict: { ...v, reason: `Deep scan captured: ${bodies.slice(0, 8).join(' | ').slice(0, 900)}` }, cfg: { cloud_model: cfg.cloud_model } }, 20000);
    return { ok: true, summary: r.explanation };
  } catch (e) {
    try { await chrome.debugger.detach(target); } catch { /* ignore */ }
    return { ok: false, error: String((e as Error).message) };
  }
}

void putVerdict;
