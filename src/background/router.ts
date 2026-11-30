import { TOP_SITES } from '../shared/config';
import { registrableDomain } from '../shared/domain';
import type { ContentMessage } from '../shared/messages';
import {
  appendBlocked, getAllowlist, getCustomRules, getVerdict, putVerdict, setAllowlist, type AllowMap,
} from '../shared/storage';
import { checkDomain } from '../shared/tier1';
import { matchPage } from '../shared/rulematch';
import type { BlockedEntry, PageSignals, PageState, Severity, Verdict } from '../shared/types';
import { relevantBrands } from '../shared/prompts';
import { callOffscreen } from './ai';
import { getConfig } from './config';
import { blockDomain } from './dnr';
import { bump, getTab, toStatus } from './state';
import { recordVerdict } from './perf';
import { setBadge } from './ui';

const ONCE_TTL = 30 * 60 * 1000;

export async function isAllowed(domain: string): Promise<boolean> {
  const map = await getAllowlist();
  const e = map[registrableDomain(domain)];
  if (!e) return false;
  if (e.mode === 'once' && Date.now() - e.ts > ONCE_TTL) return false;
  return true;
}

export async function allowSite(domain: string, mode: 'once' | 'always'): Promise<void> {
  const map: AllowMap = await getAllowlist();
  map[registrableDomain(domain)] = { mode, ts: Date.now() };
  await setAllowlist(map);
}

export async function removeAllow(domain: string): Promise<void> {
  const map = await getAllowlist();
  delete map[registrableDomain(domain)];
  await setAllowlist(map);
}

export function uid(): string {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}

const sevFor = (v: Verdict): Severity => (v.verdict === 'malicious' ? 'high' : v.verdict === 'suspicious' ? 'medium' : 'low');

export function interstitialUrl(tabId: number, url: string, v: Verdict, committed = false): string {
  const q = new URLSearchParams({
    tab: String(tabId), u: url, brand: v.brand, real: v.realDomain ?? '', reason: v.reason, src: v.source,
  });
  // c=1: the blocked page had already loaded, so "back" must skip over it (it would just re-trigger the warning).
  if (committed) q.set('c', '1');
  return chrome.runtime.getURL('src/interstitial/interstitial.html') + '?' + q.toString();
}

export async function pushState(tabId: number, state: PageState, verdict?: Verdict): Promise<void> {
  const t = getTab(tabId);
  t.state = state;
  if (verdict) t.verdict = verdict;
  await setBadge(tabId, state, t.stats.blocked);
  const msg: ContentMessage = { type: 'set-state', state, verdict, realDomain: verdict?.realDomain };
  chrome.tabs.sendMessage(tabId, msg).catch(() => { /* content script not ready; it asks via page-hello */ });
}

/** Resolve the best-known brand home domain for an AI-reported brand name. */
async function realDomainFor(brand: string): Promise<string | undefined> {
  const cfg = await getConfig();
  const b = cfg.protected_brands.find((x) => x.name.toLowerCase() === brand.toLowerCase());
  return b?.domains[0];
}

export async function applyVerdict(tabId: number, url: string, domain: string, v: Verdict, sig?: PageSignals): Promise<void> {
  const cfg = await getConfig();
  if (!v.realDomain && v.brand) v.realDomain = await realDomainFor(v.brand);
  const reg = registrableDomain(domain);
  const t = getTab(tabId);
  const strongLock = t.strongTier1 && sig && (sig.hasPassword || sig.hasCard || sig.hasOtp);

  // Prompt-injection defence: a strong Tier 1 hit keeps credential fields locked even if the model says "safe".
  if (v.verdict === 'safe' && strongLock) {
    v = { ...v, verdict: 'suspicious', spoof: true, confidence: Math.max(v.confidence, 0.6), source: v.source,
      reason: v.reason && v.brand ? v.reason : `This address looks like ${t.tier1Flags.join(', ')}; Gatekeeper is keeping password fields locked.` };
  }
  // Small on-device models often hedge with "suspicious" while flagging spoof=true; a confident spoof is malicious.
  if (v.verdict === 'suspicious' && v.spoof && v.brand && v.confidence >= cfg.effectiveBlock) v = { ...v, verdict: 'malicious' };
  await putVerdict(reg, v);

  if (v.verdict === 'malicious' && v.confidence >= cfg.effectiveBlock) {
    bump(t, 'blocked');
    await logEntry('page', url, domain, v.reason || 'Page imitates a known brand.', 'high', v.source, 'blocked', `${v.brand} impersonation, confidence ${v.confidence.toFixed(2)}`);
    await blockDomain(reg);
    await pushState(tabId, 'malicious', v);
    await chrome.tabs.update(tabId, { url: interstitialUrl(tabId, url, v, true) }).catch(() => {});
    return;
  }
  if (v.verdict === 'safe') {
    await pushState(tabId, 'safe', v);
    return;
  }
  bump(t, 'flagged');
  await logEntry('page', url, domain, v.reason || 'Page looks suspicious.', sevFor(v), v.source, 'flagged', `confidence ${v.confidence.toFixed(2)}`);
  await pushState(tabId, 'suspicious', v);
}

export async function logEntry(
  type: BlockedEntry['type'], url: string, domain: string, reason: string, severity: Severity,
  source: BlockedEntry['source'], action: BlockedEntry['action'], detail?: string, rule?: string,
): Promise<void> {
  let safeUrl = url;
  try { const u = new URL(url); safeUrl = u.origin + u.pathname; } catch { /* keep as is */ }
  await appendBlocked({ id: uid(), time: Date.now(), type, domain, url: safeUrl, reason, detail, severity, source, action, rule });
}

export type Gate = { allow: true } | { allow: false };

const inflight = new Map<string, Promise<Verdict | null>>();

async function askAi(s: PageSignals, domBrand: string | undefined, cfg: Awaited<ReturnType<typeof getConfig>>): Promise<Verdict | null> {
  try {
    // A smaller prompt is faster on-device: only the brands that could matter are sent.
    const brands = relevantBrands(s, cfg.protected_brands, domBrand);
    const base = { signals: s, cfg: { protected_brands: brands, cloud_model: cfg.cloud_model } };
    let v = await callOffscreen<Verdict>({ type: 'spoof', deep: false, ...base });
    // Routing rule 2/3: low-confidence on-device results escalate to the cloud model with more context.
    if (v.source === 'on-device' && v.confidence < cfg.effectiveConfidence) {
      try { v = await callOffscreen<Verdict>({ type: 'spoof', deep: true, ...base }, 25000); } catch { /* keep on-device result */ }
    }
    return v;
  } catch {
    return null;
  }
}

/** Entry point for content-script signals: allowlist, top sites, cache, AI, fallback. */
export async function handleSignals(tabId: number, url: string, s: PageSignals): Promise<void> {
  const t0 = performance.now();
  const t = getTab(tabId);
  const seq = t.seq;
  const reg = registrableDomain(s.domain);
  t.signals = s;
  const quickSafe = (reason: string, conf = 0.9) =>
    pushState(tabId, 'safe', { verdict: 'safe', spoof: false, brand: '', confidence: conf, reason, source: 'rules' });

  if (await isAllowed(s.domain)) { await pushState(tabId, 'allowed'); return; }
  if (TOP_SITES.has(reg)) { await quickSafe('Well-known site.', 1); return; }

  const cfg = await getConfig();
  // The brand's own official domains need no AI either.
  if (cfg.protected_brands.some((b) => b.domains.some((d) => registrableDomain(d) === reg))) { await quickSafe('Official site of a protected brand.', 1); return; }

  const dom = checkDomain(s.domain, cfg.protected_brands);
  if (dom) { if (!t.tier1Flags.includes(dom.code)) t.tier1Flags.push(dom.code); if (dom.severity === 'high') t.strongTier1 = true; s.tier1Flags = [...new Set([...s.tier1Flags, dom.code])]; }

  const sensitive = s.hasPassword || s.hasOtp || s.hasCard;
  if (!sensitive && !dom && !s.brandsFound.length) { await quickSafe('No sign-in or payment fields.'); return; }

  const cached = await getVerdict(reg);
  if (cached) { await applyVerdict(tabId, url, s.domain, cached, s); return; }

  // Several tabs (or an SPA re-sending signals) asking about one site share a single AI call.
  let p = inflight.get(reg);
  if (!p) { p = askAi(s, dom?.brand, cfg).finally(() => inflight.delete(reg)); inflight.set(reg, p); }
  let verdict = await p;
  if (getTab(tabId).seq !== seq) return;
  if (!verdict) {
    // Routing rule 4: both failed or timed out; fall back to Tier 1 alone.
    verdict = dom
      ? { verdict: 'suspicious', spoof: true, brand: dom.brand ?? '', confidence: 0.6, reason: dom.reason, source: 'rules', realDomain: dom.realDomain }
      : { verdict: 'safe', spoof: false, brand: '', confidence: 0.5, reason: 'AI unavailable; no rule matched.', source: 'rules' };
  }
  verdict = { ...verdict, ms: Math.round(performance.now() - t0) };
  void recordVerdict(verdict.ms!, verdict.source);
  await applyVerdict(tabId, url, s.domain, verdict, s);
}

/** Initial answer to a content script's hello: should its fields start locked, and which page rules apply. */
export async function helloReply(tabId: number, url: string) {
  const t = getTab(tabId);
  const host = (() => { try { return new URL(url).hostname; } catch { return ''; } })();
  const reg = registrableDomain(host);
  let state = t.state;
  if (await isAllowed(host)) state = 'allowed';
  else if (TOP_SITES.has(reg)) state = 'safe';
  const rules = (await getCustomRules()).filter((r) => r.enabled && r.spec.target === 'page');
  const cfg = await getConfig();
  return { state, verdict: t.verdict, brands: cfg.protected_brands, pageRules: rules.map((r) => ({ id: r.id, spec: r.spec })) };
}

export { toStatus, matchPage };
