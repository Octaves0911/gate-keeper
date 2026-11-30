import { DEFAULT_BRANDS, TOP_SITES } from '../shared/config';
import { registrableDomain } from '../shared/domain';
import type { BgMessage, ContentMessage } from '../shared/messages';
import { matchPage } from '../shared/rulematch';
import type { BrandEntry, CustomRuleSpec, PageSignals, PageState, Verdict } from '../shared/types';

type FieldKind = 'password' | 'otp' | 'card' | 'national_id';

const VERDICT_TTL = 24 * 60 * 60 * 1000;
const ONCE_TTL = 30 * 60 * 1000;

if (window.top === window && /^https?:$/.test(location.protocol)) boot();

function boot() {
  const reg = registrableDomain(location.hostname);
  // Top sites need no lock and no round trip at all.
  let state: PageState = TOP_SITES.has(reg) ? 'safe' : 'checking';
  let verdict: Verdict | undefined;
  let brands: BrandEntry[] = DEFAULT_BRANDS;
  let pageRules: Array<{ id: string; spec: CustomRuleSpec }> = [];
  let signalsSent = false;
  let ready = false;
  const ruleHit = new Set<string>();
  // A custom 'block' rule locks sensitive fields regardless of how trusted the site is.
  let ruleBlocked = false;
  const locked = new Map<HTMLInputElement, FieldKind>();

  const send = (m: BgMessage) => { chrome.runtime.sendMessage(m).catch(() => undefined); };

  // ---------- UI layer: built lazily, only when there is something to show ----------
  interface Ui { bar: HTMLElement; msg: HTMLElement; trust: HTMLElement; badges: HTMLElement; host: HTMLElement }
  let ui: Ui | null = null;
  function getUi(): Ui {
    if (ui) return ui;
    const host = document.createElement('div');
    host.setAttribute('data-gatekeeper', '');
    host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none;';
    const root = host.attachShadow({ mode: 'closed' });
    root.innerHTML = `<style>
      .badge{position:absolute;display:flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;font:600 12px/1.4 system-ui,sans-serif;color:#fff;background:#4b5563;pointer-events:auto;box-shadow:0 1px 4px #0005;white-space:nowrap}
      .badge.warn{background:#9a5b00}.badge.bad{background:#b42318}
      .bar{position:fixed;top:0;left:0;right:0;display:none;gap:12px;align-items:center;padding:10px 16px;font:500 14px/1.4 system-ui,sans-serif;color:#1f1300;background:#ffd666;border-bottom:3px solid #9a5b00;pointer-events:auto}
      .bar.bad{background:#ffd9d6;color:#4a0b06;border-color:#b42318}
      .bar button{font:600 13px system-ui;padding:6px 12px;border-radius:6px;border:1px solid currentColor;background:#fff;cursor:pointer;color:inherit}
      .bar span{flex:1}
    </style><div class="bar" role="alert" id="bar"><span id="msg"></span><button id="trust" type="button">I trust this site</button><button id="close" type="button" aria-label="Dismiss">Dismiss</button></div><div id="badges"></div>`;
    const bar = root.getElementById('bar') as HTMLElement;
    (root.getElementById('close') as HTMLElement).onclick = () => { bar.style.display = 'none'; };
    const trust = root.getElementById('trust') as HTMLElement;
    trust.onclick = () => {
      if (!confirm('Only continue if you are sure this website is genuine. Unlock password and card fields?')) return;
      send({ type: 'allow-site', domain: location.hostname, mode: 'once' });
    };
    ui = { bar, msg: root.getElementById('msg') as HTMLElement, trust, badges: root.getElementById('badges') as HTMLElement, host };
    return ui;
  }
  const mount = (u: Ui) => { if (!u.host.isConnected) (document.documentElement || document).appendChild(u.host); };

  function banner(text: string, bad: boolean, trustButton: boolean) {
    const u = getUi(); mount(u);
    u.msg.textContent = text;
    u.bar.className = 'bar' + (bad ? ' bad' : '');
    u.bar.style.display = 'flex';
    u.trust.style.display = trustButton ? '' : 'none';
  }

  // ---------- Field detection and lock ----------
  function classify(el: HTMLInputElement): FieldKind | null {
    if (el.type === 'hidden' || el.disabled) return null;
    if (el.type === 'password') return 'password';
    const attr = `${el.name} ${el.id} ${el.placeholder} ${el.autocomplete} ${el.getAttribute('aria-label') ?? ''}`.toLowerCase();
    if (/cc-number|cc-csc|cc-exp|card.?(number|num|no)|cvv|cvc|ccnum/.test(attr)) return 'card';
    if (/one-time-code|\botp\b|verification.?code|one.?time/.test(attr)) return 'otp';
    if (/aadhaar|aadhar|\bssn\b|national.?id|\bpan\b/.test(attr)) return 'national_id';
    return null;
  }
  const scanIn = (root: ParentNode, into: Map<HTMLInputElement, FieldKind>) => {
    const inputs = root instanceof HTMLInputElement ? [root] : root.querySelectorAll('input');
    inputs.forEach((i) => { const k = classify(i); if (k) into.set(i, k); });
  };
  const scan = () => { const m = new Map<HTMLInputElement, FieldKind>(); scanIn(document, m); return m; };

  const shouldLock = () => ruleBlocked || state === 'checking' || state === 'suspicious' || state === 'malicious';

  const swallow = (e: Event) => { e.preventDefault(); e.stopImmediatePropagation(); };
  const BLOCKED_EVENTS = ['keydown', 'beforeinput', 'paste', 'drop'];
  function lockField(el: HTMLInputElement, kind: FieldKind) {
    if (locked.has(el)) return;
    locked.set(el, kind);
    el.dataset.gkPrevReadonly = el.readOnly ? '1' : '0';
    el.readOnly = true;
    BLOCKED_EVENTS.forEach((ev) => el.addEventListener(ev, swallow, true));
    el.blur();
  }
  function unlockAll() {
    if (!locked.size) return;
    for (const el of locked.keys()) {
      el.readOnly = el.dataset.gkPrevReadonly === '1';
      delete el.dataset.gkPrevReadonly;
      BLOCKED_EVENTS.forEach((ev) => el.removeEventListener(ev, swallow, true));
    }
    locked.clear();
    ui?.badges.replaceChildren();
  }
  document.addEventListener('submit', (e) => {
    if (!locked.size || !shouldLock()) return;
    const f = e.target as HTMLFormElement;
    if ([...locked.keys()].some((i) => f.contains(i))) { e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);

  function render() {
    if (!locked.size || !shouldLock()) { ui?.badges.replaceChildren(); return; }
    const u = getUi(); mount(u);
    const frag = document.createDocumentFragment();
    for (const el of locked.keys()) {
      if (!el.isConnected) { locked.delete(el); continue; }
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height || r.bottom < 0 || r.top > innerHeight) continue;
      const b = document.createElement('div');
      b.className = 'badge' + (state === 'checking' ? '' : state === 'suspicious' ? ' warn' : ' bad');
      b.textContent = ruleBlocked ? 'Gatekeeper: locked by your rule' : state === 'checking' ? 'Gatekeeper: checking this site…' : 'Gatekeeper: locked, this site may be fake';
      b.style.left = Math.max(0, r.left) + 'px';
      b.style.top = Math.max(0, r.top - 22) + 'px';
      frag.appendChild(b);
    }
    u.badges.replaceChildren(frag);
  }
  let raf = 0;
  const schedule = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; render(); }); };
  // Scroll and resize only matter while something is locked.
  addEventListener('scroll', () => { if (locked.size) schedule(); }, { passive: true, capture: true });
  addEventListener('resize', () => { if (locked.size) schedule(); });

  function applyLock(nodes?: ParentNode) {
    if (shouldLock()) {
      const found = new Map<HTMLInputElement, FieldKind>();
      scanIn(nodes ?? document, found);
      for (const [el, k] of found) lockField(el, k);
    } else unlockAll();
    schedule();
  }

  // ---------- Signals ----------
  function extractSignals(): PageSignals {
    const fields = scan();
    const kinds = new Set(fields.values());
    const sensitive = kinds.size > 0;
    // innerText forces layout, so only read it when the page has sign-in or payment fields.
    const text = sensitive ? (document.body?.innerText ?? '').replace(/\s+/g, ' ').trim().slice(0, 2000) : '';
    const h1 = document.querySelector('h1')?.textContent ?? '';
    const hay = `${document.title} ${h1} ${text}`.toLowerCase();
    const brandsFound = brands.filter((b) => [b.name, ...(b.keywords ?? [])].some((k) => hay.includes(k.toLowerCase()))).map((b) => b.name);
    const targets = new Set<string>();
    if (sensitive) document.querySelectorAll('form').forEach((f) => { try { targets.add(new URL(f.action || location.href, location.href).hostname); } catch { /* ignore */ } });
    return {
      domain: location.hostname, registrableDomain: reg, title: document.title,
      brandsFound, formTargets: [...targets], hasPassword: kinds.has('password'), hasOtp: kinds.has('otp'), hasCard: kinds.has('card'),
      fieldTypes: [...kinds], domainAgeHint: 'unavailable', visibleText: text, tier1Flags: [],
    };
  }

  function evaluatePageRules(sig: PageSignals) {
    for (const r of pageRules) {
      if (ruleHit.has(r.id) || !matchPage(r.spec, { domain: location.hostname, fieldTypes: sig.fieldTypes })) continue;
      ruleHit.add(r.id);
      send({ type: 'page-rule-hit', ruleId: r.id, url: location.href });
      banner(`Your rule: ${r.spec.description}`, r.spec.action === 'block', false);
      if (r.spec.action === 'block') { ruleBlocked = true; applyLock(); }
    }
  }

  function sendSignals() {
    if (!ready) return;
    const sig = extractSignals();
    evaluatePageRules(sig);
    if (signalsSent || state === 'allowed') return;
    // A top site with no custom page rule needs no verdict; skip the message entirely.
    if (TOP_SITES.has(reg) && !pageRules.length) { signalsSent = true; return; }
    signalsSent = true;
    send({ type: 'page-signals', signals: sig });
  }

  // ---------- Messaging ----------
  chrome.runtime.onMessage.addListener((m: ContentMessage) => {
    if (m.type === 'set-state') {
      state = m.state; verdict = m.verdict;
      applyLock();
      if (state === 'suspicious' && verdict) banner(`Careful: ${verdict.reason || 'this site may not be genuine.'} Password and card fields are locked.`, false, true);
      else if ((state === 'safe' || state === 'allowed') && ui && !ruleHit.size) ui.bar.style.display = 'none';
    } else if (m.type === 'collect-signals') { signalsSent = false; sendSignals(); }
  });

  // ---------- Boot: one local storage read, no service-worker round trip ----------
  const keys = ['allowlist', `verdict:${reg}`, 'custom_rules', 'remote_config'];
  chrome.storage.local.get(keys).then((r) => {
    const allow = ((r.allowlist ?? {}) as Record<string, { mode: string; ts: number }>)[reg];
    const cached = r[`verdict:${reg}`] as Verdict | undefined;
    const rc = r.remote_config as { protected_brands?: BrandEntry[] } | undefined;
    if (rc?.protected_brands?.length) brands = rc.protected_brands;
    pageRules = ((r.custom_rules ?? []) as Array<{ id: string; enabled: boolean; spec: CustomRuleSpec }>)
      .filter((x) => x.enabled && x.spec.target === 'page').map((x) => ({ id: x.id, spec: x.spec }));
    if (allow && (allow.mode === 'always' || Date.now() - allow.ts < ONCE_TTL)) state = 'allowed';
    else if (cached && Date.now() - (cached.ts ?? 0) < VERDICT_TTL && cached.verdict === 'safe') { state = 'safe'; verdict = cached; }
    ready = true;
    applyLock();
    if (document.readyState !== 'loading') sendSignals();
  }, () => { ready = true; });

  document.addEventListener('DOMContentLoaded', () => { applyLock(); sendSignals(); });

  // Lock fields the moment they are inserted. Only added subtrees are scanned.
  let pending: Node[] = [];
  let idle = 0;
  new MutationObserver((muts) => {
    if (!shouldLock() && signalsSent && !pageRules.length) return;
    for (const m of muts) for (const n of m.addedNodes) if (n.nodeType === 1) pending.push(n);
    if (!pending.length || idle) return;
    idle = window.setTimeout(() => {
      idle = 0;
      const batch = pending; pending = [];
      for (const n of batch) if (n.isConnected) applyLock(n as Element);
      // Fields that appear later (SPAs, step-by-step logins) are checked against page rules too.
      if (pageRules.length) evaluatePageRules(extractSignals());
      if (!signalsSent) sendSignals();
    }, 60);
  }).observe(document.documentElement, { childList: true, subtree: true });
}
