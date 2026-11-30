import { hostnameOf, registrableDomain } from '../shared/domain';
import { getCustomRules } from '../shared/storage';
import { matchRequest } from '../shared/rulematch';
import { checkRequest, checkResponse, type RequestInfo, type Tier1Hit } from '../shared/tier1';
import type { RequestRecord, StoredCustomRule } from '../shared/types';
import { callOffscreen } from './ai';
import { getConfig } from './config';
import { blockDomain, isBlocked } from './dnr';
import { recordTier1 } from './perf';
import { logEntry, pushState, uid } from './router';
import { addRequest, bump, getTab, hasTab } from './state';
import type { Verdict } from '../shared/types';

interface Pending { rec: RequestRecord; redirects: number; hosts: string[]; }
const pending = new Map<string, Pending>();
const logged = new Set<string>();
let customRules: StoredCustomRule[] = [];
let brands: import('../shared/types').BrandEntry[] = [];

export async function refreshMonitorCache(): Promise<void> {
  customRules = (await getCustomRules()).filter((r) => r.enabled && r.spec.target === 'request');
  brands = (await getConfig()).protected_brands;
}

const KEY_HEADERS = ['content-type', 'content-disposition', 'content-length', 'location', 'x-frame-options'];

function formKeysOf(body?: chrome.webRequest.OnBeforeRequestDetails['requestBody']): { keys: string[]; raw?: string } {
  if (!body) return { keys: [] };
  if (body.formData) return { keys: Object.keys(body.formData) };
  const first = body.raw?.find((r: { bytes?: ArrayBuffer }) => r.bytes);
  if (first?.bytes) {
    try { return { keys: [], raw: new TextDecoder().decode(first.bytes.slice(0, 512)) }; } catch { /* ignore */ }
  }
  return { keys: [] };
}

function register(tabId: number, hit: Tier1Hit, rec: RequestRecord) {
  const t = getTab(tabId);
  rec.flags.push(hit.code);
  bump(t, 'flagged');
  if (!t.tier1Flags.includes(hit.code)) t.tier1Flags.push(hit.code);
  if (hit.severity === 'high' && (hit.code.startsWith('lookalike') || hit.code === 'credential-cross-domain')) t.strongTier1 = true;
  const key = `${tabId}:${rec.domain}:${hit.code}`;
  if (logged.has(key)) return;
  logged.add(key);
  void logEntry('request', rec.url, rec.domain, hit.reason, hit.severity, 'rules', 'flagged', hit.detail);
  if (hit.code === 'credential-cross-domain') void reviewWithAi(tabId, rec, hit);
}

async function reviewWithAi(tabId: number, rec: RequestRecord, hit: Tier1Hit) {
  const t = getTab(tabId);
  try {
    const cfg = await getConfig();
    const u = new URL(rec.url);
    const v = await callOffscreen<Verdict>({
      type: 'review-request',
      cfg: { cloud_model: cfg.cloud_model },
      payload: { pageDomain: t.domain, requestUrl: u.origin + u.pathname, method: rec.method, type: rec.type, ruleFired: hit.code },
    });
    if (v.verdict === 'malicious' && v.confidence >= cfg.effectiveBlock) {
      bump(t, 'blocked');
      await blockDomain(rec.domain);
      await logEntry('request', rec.url, rec.domain, v.reason || hit.reason, 'high', v.source, 'blocked', `AI review of ${hit.code}`);
      await pushState(tabId, 'suspicious', v);
    } else if (v.verdict !== 'safe') {
      await pushState(tabId, 'suspicious', v);
    }
  } catch { /* Tier 1 flag already logged and fields stay locked */ }
}

export function startMonitor(): void {
  const filter = { urls: ['<all_urls>'] };

  chrome.webRequest.onBeforeRequest.addListener((d) => {
    if (d.tabId < 0) return undefined;
    const t0 = performance.now();
    const host = hostnameOf(d.url);
    const initiator = d.initiator ?? '';
    const rec: RequestRecord = {
      id: d.requestId, time: Date.now(), url: d.url, domain: host, method: d.method, type: d.type,
      initiator: hostnameOf(initiator), flags: [],
    };
    const p: Pending = { rec, redirects: 0, hosts: [host] };
    pending.set(d.requestId, p);
    addRequest(d.tabId, rec);
    const body = d.method === 'POST' ? formKeysOf(d.requestBody) : { keys: [] as string[], raw: undefined };
    const info: RequestInfo = {
      url: d.url, method: d.method, type: d.type, initiator, formKeys: body.keys, rawBodySnippet: body.raw,
      redirectCount: 0, redirectHosts: [],
    };
    for (const h of checkRequest(info, brands)) register(d.tabId, h, rec);
    for (const r of customRules) {
      if (r.spec.action === 'block') continue; // enforced by declarativeNetRequest
      if (matchRequest(r.spec, { url: d.url, domain: host, initiatorDomain: hostnameOf(initiator), method: d.method, type: d.type })) {
        rec.flags.push('custom-rule');
        bump(getTab(d.tabId), 'flagged');
        const k = `${d.tabId}:${host}:${r.id}`;
        if (!logged.has(k)) {
          logged.add(k);
          void logEntry('request', d.url, host, `Matched your rule: ${r.spec.description}`, 'medium', 'rules', 'flagged', undefined, r.spec.description);
        }
      }
    }
    if (pending.size > 3000) { let n = 0; for (const k of pending.keys()) { pending.delete(k); if (++n >= 1000) break; } }
    if (logged.size > 2000) logged.clear();
    recordTier1(performance.now() - t0);
    return undefined;
  }, filter, ['requestBody']);

  chrome.webRequest.onBeforeRedirect.addListener((d) => {
    const p = pending.get(d.requestId);
    if (!p || d.tabId < 0) return;
    p.redirects++;
    p.hosts.push(hostnameOf(d.redirectUrl));
    if (p.redirects === 4) {
      const hits = checkRequest({ url: d.redirectUrl, method: d.method, type: d.type, initiator: d.initiator ?? '', formKeys: [], redirectCount: p.redirects, redirectHosts: p.hosts }, brands);
      for (const h of hits.filter((x) => x.code === 'long-redirect-chain')) register(d.tabId, h, p.rec);
    }
  }, filter);

  chrome.webRequest.onHeadersReceived.addListener((d) => {
    const p = pending.get(d.requestId);
    if (!p || d.tabId < 0) return undefined;
    p.rec.status = d.statusCode;
    const h: Record<string, string> = {};
    for (const x of d.responseHeaders ?? []) {
      const n = x.name.toLowerCase();
      if (KEY_HEADERS.includes(n)) h[n] = x.value ?? '';
    }
    p.rec.headers = h;
    p.rec.contentType = h['content-type'];
    if (h['content-length']) p.rec.size = Number(h['content-length']) || undefined;
    for (const hit of checkResponse({
      url: d.url, type: d.type, contentType: h['content-type'] ?? '', contentDisposition: h['content-disposition'] ?? '', initiator: d.initiator ?? '',
    })) register(d.tabId, hit, p.rec);
    return undefined;
  }, filter, ['responseHeaders']);

  chrome.webRequest.onCompleted.addListener((d) => {
    const p = pending.get(d.requestId);
    if (p) { p.rec.status = d.statusCode; pending.delete(d.requestId); }
  }, filter);

  chrome.webRequest.onErrorOccurred.addListener(async (d) => {
    const p = pending.get(d.requestId);
    pending.delete(d.requestId);
    if (!p || d.tabId < 0 || d.error !== 'net::ERR_BLOCKED_BY_CLIENT' || !hasTab(d.tabId)) return;
    p.rec.blocked = true;
    const t = getTab(d.tabId);
    bump(t, 'blocked');
    const host = p.rec.domain;
    const rule = customRules.find((r) => r.spec.action === 'block' &&
      matchRequest(r.spec, { url: d.url, domain: host, initiatorDomain: p.rec.initiator, method: d.method, type: d.type }));
    const k = `${d.tabId}:${host}:blocked:${rule?.id ?? 'auto'}`;
    if (logged.has(k)) return;
    logged.add(k);
    if (rule) {
      await logEntry('request', d.url, host, `Blocked by your rule: ${rule.spec.description}`, 'medium', 'rules', 'blocked', undefined, rule.spec.description);
    } else if (await isBlocked(registrableDomain(host))) {
      await logEntry('request', d.url, host, 'This website was earlier judged dangerous, so Gatekeeper blocked the request.', 'high', 'rules', 'blocked', 'Dynamic declarativeNetRequest rule');
    }
  }, filter);
}

export { uid };
