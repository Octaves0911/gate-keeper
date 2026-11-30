import { allExtensions, hostnameOf, registrableDomain, fileExtension } from '../shared/domain';
import { getCustomRules, getVerdict } from '../shared/storage';
import { matchDownload } from '../shared/rulematch';
import { assessDownload, sniffMagic, type DownloadRisk } from '../shared/tier1';
import type { Verdict } from '../shared/types';
import { callOffscreen } from './ai';
import { getConfig } from './config';
import { isAllowed, logEntry } from './router';
import { countStat } from './stats';

export interface HeldDownload {
  id: number;
  filename: string;
  claimed: string;
  actual: string;
  domain: string;
  reason: string;
  detail: string;
  source: Verdict['source'];
  logId?: string;
}
const held = new Map<number, HeldDownload>();
export const getHeld = (id: number) => held.get(id) ?? null;

async function waitForFilename(id: number): Promise<chrome.downloads.DownloadItem | null> {
  for (let i = 0; i < 12; i++) {
    const [item] = await chrome.downloads.search({ id });
    if (!item) return null;
    if (item.filename) return item;
    await new Promise((r) => setTimeout(r, 150));
  }
  const [item] = await chrome.downloads.search({ id });
  return item ?? null;
}

/** Ranged re-fetch of the first bytes to sniff the real file type. */
async function sniff(url: string): Promise<ReturnType<typeof sniffMagic>> {
  if (!/^https?:/i.test(url)) return 'unknown';
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 2500);
    const res = await fetch(url, { headers: { Range: 'bytes=0-15' }, credentials: 'omit', signal: ctl.signal, cache: 'no-store' });
    clearTimeout(timer);
    const buf = new Uint8Array(await res.arrayBuffer()).slice(0, 16);
    ctl.abort();
    return sniffMagic(buf);
  } catch {
    return 'unknown';
  }
}

/** What the file name makes it look like: invoice.pdf.exe pretends to be a PDF document. */
function claimedLabel(name: string): string {
  const exts = allExtensions(name);
  return exts.length >= 2 ? `a .${exts[exts.length - 2]} document` : `.${fileExtension(name) || 'unknown'}`;
}

const actualLabel = (k: string, name: string) =>
  ({ exe: 'a Windows program', elf: 'a Linux program', macho: 'a Mac program', zip: 'a compressed archive', pdf: 'a PDF document', script: 'a script', rar: 'a compressed archive' } as Record<string, string>)[k] ?? `a .${fileExtension(name) || 'unknown'} file`;

export function startDownloadGatekeeper(): void {
  chrome.downloads.onCreated.addListener(async (item) => {
    // F6: pause on start so nothing lands before the decision.
    try { await chrome.downloads.pause(item.id); } catch { /* already finished (tiny file) */ }
    try {
      const full = (await waitForFilename(item.id)) ?? item;
      const url = full.finalUrl || full.url;
      const domain = hostnameOf(url);
      const filename = (full.filename || '').split(/[\\/]/).pop() || decodeURIComponent(new URL(url, 'http://x').pathname.split('/').pop() ?? 'download');
      const referrerHost = hostnameOf(full.referrer || '');
      const pageDomain = referrerHost || domain;
      const cfg = await getConfig();
      const rules = (await getCustomRules()).filter((r) => r.enabled && r.spec.target === 'download');

      // Custom rules (F19) first: deterministic.
      for (const r of rules) {
        if (matchDownload(r.spec, { filename, mime: full.mime || '', domain: pageDomain })) {
          if (r.spec.action === 'block') {
            await chrome.downloads.cancel(item.id).catch(() => {});
            countStat('blocked');
            await logEntry('download', url, domain, `Blocked by your rule: ${r.spec.description}`, 'medium', 'rules', 'blocked', filename, r.spec.description);
            return;
          }
          return hold(item.id, { filename, claimed: `.${fileExtension(filename)}`, actual: 'matched your rule', domain: pageDomain, reason: `This download matches your rule: ${r.spec.description}`, detail: '', source: 'rules' }, 'medium', url, r.spec.description);
        }
      }

      if (await isAllowed(pageDomain)) { await chrome.downloads.resume(item.id).catch(() => {}); return; }

      const sniffed = await sniff(url);
      const pv = pageDomain ? await getVerdict(registrableDomain(pageDomain)) : null;
      const risk: DownloadRisk = assessDownload({
        filename, mime: full.mime || '', sniffed, sourceDomain: pageDomain, pageVerdict: pv?.verdict, riskyExtensions: cfg.risky_extensions,
      });
      if (risk.risk === 'none') { await chrome.downloads.resume(item.id).catch(() => {}); return; }

      let reason = risk.reason;
      let source: Verdict['source'] = 'rules';
      try { // AI judges the context only; it never scans the file (non-goal).
        const v = await callOffscreen<Verdict>({
          type: 'download-context', cfg: { cloud_model: cfg.cloud_model },
          payload: { filename, claimedType: fileExtension(filename), sniffedType: sniffed, mime: full.mime, sourceDomain: pageDomain, pageVerdict: pv?.verdict ?? 'unknown', ruleFired: risk.code },
        }, 3500);
        if (v.reason && v.verdict !== 'safe') { reason = `${risk.reason} ${v.reason}`.trim(); source = v.source; }
      } catch { /* rules-only explanation */ }

      await hold(item.id, {
        filename, claimed: claimedLabel(filename),
        actual: actualLabel(sniffed, filename), domain: pageDomain, reason, detail: risk.detail, source,
      }, risk.risk === 'high' ? 'high' : 'medium', url);
    } catch (e) {
      console.warn('Gatekeeper download check failed', e);
      await chrome.downloads.resume(item.id).catch(() => {});
    }
  });
}

async function hold(id: number, info: Omit<HeldDownload, 'id'>, severity: 'high' | 'medium', url: string, rule?: string) {
  held.set(id, { id, ...info });
  countStat('flagged');
  await logEntry('download', url, info.domain, info.reason, severity, info.source, 'held', info.detail || info.filename, rule);
  await chrome.windows.create({
    url: chrome.runtime.getURL(`src/download/download.html?id=${id}`),
    type: 'popup', width: 480, height: 600, focused: true,
  });
}

export async function decideDownload(id: number, keep: boolean): Promise<void> {
  const h = held.get(id);
  held.delete(id);
  if (keep) {
    await chrome.downloads.resume(id).catch(() => {});
    if (h) await logEntry('download', '', h.domain, `You chose to keep ${h.filename}.`, 'low', 'rules', 'allowed', h.detail);
  } else {
    await chrome.downloads.cancel(id).catch(() => {});
    await chrome.downloads.removeFile(id).catch(() => {});
    await chrome.downloads.erase({ id }).catch(() => {});
    if (h) await logEntry('download', '', h.domain, `You deleted ${h.filename}.`, 'low', 'rules', 'blocked', h.detail);
  }
}
