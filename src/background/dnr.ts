import { LIMITS } from '../shared/config';
import { registrableDomain, tldOf } from '../shared/domain';
import type { CustomRuleSpec, StoredCustomRule } from '../shared/types';
import { getCustomRules, setCustomRules } from '../shared/storage';

const ALL_TYPES = [
  'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'other',
] as unknown as chrome.declarativeNetRequest.ResourceType[];

/** Auto-block rules (F8) live in ids 1..9999. */
async function autoMap(): Promise<Record<string, number>> {
  return ((await chrome.storage.local.get('dnr:auto'))['dnr:auto'] as Record<string, number>) ?? {};
}

/**
 * Block all later sub-requests to a domain judged malicious. Main-frame loads are excluded on
 * purpose: the navigation gate shows the warning screen instead of a bare Chrome error page.
 */
export async function blockDomain(domain: string): Promise<void> {
  const reg = registrableDomain(domain);
  const map = await autoMap();
  if (map[reg]) return;
  const used = new Set(Object.values(map));
  let id = 1;
  while (used.has(id) && id < LIMITS.dnrAutoIdMax) id++;
  if (id >= LIMITS.dnrAutoIdMax) return;
  map[reg] = id;
  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [{
      id, priority: 1, action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: { requestDomains: [reg], resourceTypes: ALL_TYPES },
    }],
  });
  await chrome.storage.local.set({ 'dnr:auto': map });
}

export async function unblockDomain(domain: string): Promise<void> {
  const reg = registrableDomain(domain);
  const map = await autoMap();
  const id = map[reg];
  if (!id) return;
  delete map[reg];
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [id] });
  await chrome.storage.local.set({ 'dnr:auto': map });
}

export async function isBlocked(domain: string): Promise<boolean> {
  return Boolean((await autoMap())[registrableDomain(domain)]);
}

// ---- Custom rules (F19): request+block rules compile to DNR dynamic rules ----
export function compileCustomDnr(spec: CustomRuleSpec, firstId: number): chrome.declarativeNetRequest.Rule[] {
  if (spec.target !== 'request' || spec.action !== 'block') return [];
  const m = spec.match;
  const cond: chrome.declarativeNetRequest.RuleCondition = {};
  const rules: chrome.declarativeNetRequest.Rule[] = [];
  const types = (m.resourceTypes.length ? m.resourceTypes : ALL_TYPES) as chrome.declarativeNetRequest.ResourceType[];
  // Custom rules may add blocking but never touch main_frame for allowlist/safety reasons unless asked.
  cond.resourceTypes = types;
  if (m.methods.length) cond.requestMethods = m.methods.map((x) => x.toLowerCase()) as chrome.declarativeNetRequest.RequestMethod[];
  if (m.crossDomain) cond.domainType = 'thirdParty' as chrome.declarativeNetRequest.DomainType;
  if (spec.except.domains.length) cond.excludedRequestDomains = spec.except.domains;
  let id = firstId;
  if (m.tlds.length) {
    rules.push({
      id: id++, priority: 2, action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: { ...cond, regexFilter: `^https?://[^/?#]*\\.(${m.tlds.map(escapeRe).join('|')})([:/?#]|$)` },
    });
  }
  if (m.domains.length) {
    rules.push({
      id: id++, priority: 2, action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: { ...cond, requestDomains: m.domains },
    });
  }
  if (!m.tlds.length && !m.domains.length) {
    if (m.extensions.length) {
      rules.push({
        id: id++, priority: 2, action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
        condition: { ...cond, regexFilter: `\\.(${m.extensions.map(escapeRe).join('|')})([?#]|$)` },
      });
    } else if (m.methods.length || m.crossDomain || m.resourceTypes.length) {
      rules.push({ id: id++, priority: 2, action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType }, condition: cond });
    }
  }
  return rules;
}
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export async function nextCustomId(): Promise<number> {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  return Math.max(LIMITS.dnrCustomIdStart, ...existing.map((r) => r.id + 1));
}

export async function installCustomRule(stored: StoredCustomRule): Promise<number[]> {
  const first = await nextCustomId();
  const rules = compileCustomDnr(stored.spec, first);
  if (rules.length) await chrome.declarativeNetRequest.updateDynamicRules({ addRules: rules });
  return rules.map((r) => r.id);
}

export async function removeCustomDnr(ids: number[]): Promise<void> {
  if (ids.length) await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
}

export async function syncCustomRules(): Promise<void> {
  const rules = await getCustomRules();
  let changed = false;
  for (const r of rules) {
    if (!r.enabled && r.dnrIds.length) { await removeCustomDnr(r.dnrIds); r.dnrIds = []; changed = true; }
    if (r.enabled && !r.dnrIds.length) { r.dnrIds = await installCustomRule(r); changed = true; }
  }
  if (changed) await setCustomRules(rules);
}

export { tldOf };
