import { DOCUMENT_EXTENSIONS, EXECUTABLE_MIME, TOP_SITES } from './config';
import {
  allExtensions, findLookalike, fileExtension, hostnameOf, isIpHost, isLocalHost, isSameSite,
  registrableDomain, toUnicodeHost,
} from './domain';
import type { BrandEntry, Severity } from './types';

export interface Tier1Hit {
  code: string;
  severity: Severity;
  /** Plain language, safe to show to users. */
  reason: string;
  /** Technical detail for the dashboard detail view. */
  detail: string;
  brand?: string;
  realDomain?: string;
}

const SENSITIVE_KEY = /(pass(word|wd)?|pwd|otp|cvv|cvc|card(number|num|no)?|ccnum|pin|aadhaar|ssn)/i;

export function isTop(host: string): boolean {
  return TOP_SITES.has(registrableDomain(host));
}

// Memoised per host: the same few hosts are checked for every sub-frame, and Levenshtein over
// every brand is the most expensive thing Tier 1 does.
let memoBrands: BrandEntry[] | null = null;
const memo = new Map<string, Tier1Hit | null>();

/** Lookalike / punycode check on a navigation to `host`. */
export function checkDomain(host: string, brands: BrandEntry[]): Tier1Hit | null {
  if (memoBrands !== brands) { memo.clear(); memoBrands = brands; }
  if (memo.has(host)) return memo.get(host)!;
  const r = checkDomainUncached(host, brands);
  if (memo.size > 2000) memo.clear();
  memo.set(host, r);
  return r;
}

function checkDomainUncached(host: string, brands: BrandEntry[]): Tier1Hit | null {
  if (!host || isLocalHostExact(host)) {
    // *.localhost test hosts are still checked so self-hosted demo pages work.
    if (!host.endsWith('.localhost')) return null;
  }
  const hit = findLookalike(host.replace(/\.localhost$/, '.test'), brands);
  if (!hit) return null;
  if (!hit.brand) {
    return {
      code: 'punycode-domain', severity: 'medium',
      reason: 'This website address uses unusual look-alike characters, which scammers use to copy real sites.',
      detail: `Punycode/IDN host ${host} decodes to ${toUnicodeHost(host)}`,
    };
  }
  return {
    code: `lookalike-${hit.why}`, severity: 'high', brand: hit.brand, realDomain: hit.realDomain,
    reason: `This address looks like ${hit.brand} (${hit.realDomain}) but it is a different website.`,
    detail: `Registrable domain ${registrableDomain(host)} imitates ${hit.realDomain} (${hit.why})`,
  };
}
const isLocalHostExact = (h: string) => isLocalHost(h) || isIpHost(h);

export interface RequestInfo {
  url: string;
  method: string;
  type: string;
  initiator: string;
  formKeys: string[];
  rawBodySnippet?: string;
  redirectCount: number;
  redirectHosts: string[];
}

export function checkRequest(r: RequestInfo, brands: BrandEntry[]): Tier1Hit[] {
  const hits: Tier1Hit[] = [];
  const host = hostnameOf(r.url);
  const initHost = hostnameOf(r.initiator);
  if (!host) return hits;

  if (r.method === 'POST' && initHost && !isSameSite(host, initHost) && !isTop(host)) {
    const keyHit = r.formKeys.some((k) => SENSITIVE_KEY.test(k)) ||
      (r.rawBodySnippet ? /(pass(word)?|pwd|otp|cvv|card)\s*[=":]/i.test(r.rawBodySnippet) : false);
    if (keyHit) {
      hits.push({
        code: 'credential-cross-domain', severity: 'high',
        reason: `A page on ${registrableDomain(initHost)} tried to send a password or card detail to a different website (${registrableDomain(host)}).`,
        detail: `POST ${host} from initiator ${initHost}; sensitive form keys present`,
      });
    }
  }
  if (r.type === 'main_frame' || r.type === 'sub_frame') {
    const d = checkDomain(host, brands);
    if (d) hits.push(d);
  }
  if (r.redirectCount >= 4) {
    hits.push({
      code: 'long-redirect-chain', severity: 'medium',
      reason: 'This link bounced through several websites before arriving here, a common trick to hide where it really goes.',
      detail: `${r.redirectCount} redirects: ${r.redirectHosts.slice(-5).join(' -> ')}`,
    });
  }
  return hits;
}

export interface ResponseInfo {
  url: string;
  type: string;
  contentType: string;
  contentDisposition: string;
  initiator: string;
}

export function checkResponse(r: ResponseInfo): Tier1Hit[] {
  const hits: Tier1Hit[] = [];
  const ct = r.contentType.split(';')[0].trim().toLowerCase();
  const attach = /attachment/i.test(r.contentDisposition);
  if (r.type === 'sub_frame' && attach) {
    hits.push({
      code: 'iframe-download', severity: 'high',
      reason: 'A hidden part of this page tried to start a file download on its own.',
      detail: `Content-Disposition: attachment on sub_frame ${r.url}`,
    });
  }
  const pathExt = fileExtension(safePath(r.url));
  if (EXECUTABLE_MIME.has(ct) && (DOCUMENT_EXTENSIONS.has(pathExt) || r.type === 'sub_frame' || r.type === 'xmlhttprequest')) {
    hits.push({
      code: 'executable-as-document', severity: 'high',
      reason: 'A file that is really a program was being sent as if it were a harmless document.',
      detail: `Content-Type ${ct} served for ${r.url}`,
    });
  }
  if (attach) {
    const m = r.contentDisposition.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
    const name = m?.[1] ? decodeURIComponent(m[1]) : '';
    if (name && isDisguised(name, ['exe', 'msi', 'scr', 'bat', 'apk', 'js', 'vbs', 'iso', 'lnk'])) {
      hits.push({
        code: 'disguised-extension', severity: 'high',
        reason: `The file "${name}" pretends to be a normal document but is actually a program.`,
        detail: `Content-Disposition filename ${name}`,
      });
    }
  }
  return hits;
}

const safePath = (u: string) => { try { return new URL(u).pathname; } catch { return u; } };

/** `invoice.pdf.exe` style: a document extension followed by a risky one. */
export function isDisguised(filename: string, risky: string[]): boolean {
  const exts = allExtensions(filename);
  if (exts.length < 2) return false;
  const last = exts[exts.length - 1];
  const prev = exts.slice(0, -1);
  return risky.includes(last) && prev.some((e) => DOCUMENT_EXTENSIONS.has(e));
}

export interface Sniffed {
  kind: 'exe' | 'elf' | 'macho' | 'zip' | 'pdf' | 'rar' | 'script' | 'png' | 'jpeg' | 'gif' | 'unknown';
}

export function sniffMagic(b: Uint8Array): Sniffed['kind'] {
  const eq = (...x: number[]) => x.every((v, i) => b[i] === v);
  if (eq(0x4d, 0x5a)) return 'exe';
  if (eq(0x7f, 0x45, 0x4c, 0x46)) return 'elf';
  if (eq(0xca, 0xfe, 0xba, 0xbe) || eq(0xcf, 0xfa, 0xed, 0xfe) || eq(0xfe, 0xed, 0xfa, 0xcf)) return 'macho';
  if (eq(0x50, 0x4b, 0x03, 0x04)) return 'zip';
  if (eq(0x25, 0x50, 0x44, 0x46)) return 'pdf';
  if (eq(0x52, 0x61, 0x72, 0x21)) return 'rar';
  if (eq(0x23, 0x21)) return 'script';
  if (eq(0x89, 0x50, 0x4e, 0x47)) return 'png';
  if (eq(0xff, 0xd8, 0xff)) return 'jpeg';
  if (eq(0x47, 0x49, 0x46, 0x38)) return 'gif';
  return 'unknown';
}

export type DownloadRisk = { risk: 'none' | 'ask' | 'high'; reason: string; detail: string; code: string };

export interface DownloadInfo {
  filename: string;
  mime: string;
  sniffed: Sniffed['kind'];
  sourceDomain: string;
  pageVerdict?: 'safe' | 'suspicious' | 'malicious';
  riskyExtensions: string[];
}

export function assessDownload(d: DownloadInfo): DownloadRisk {
  const ext = fileExtension(d.filename);
  const risky = d.riskyExtensions.includes(ext);
  const isProgram = d.sniffed === 'exe' || d.sniffed === 'elf' || d.sniffed === 'macho';
  const shown = d.filename.split(/[\\/]/).pop() ?? d.filename;
  if (isDisguised(d.filename, d.riskyExtensions)) {
    return { risk: 'high', code: 'disguised-extension', reason: `"${shown}" looks like a document but it is really a program that could harm your computer.`, detail: `Double extension ${allExtensions(shown).join('.')}` };
  }
  if (isProgram && !risky) {
    return { risk: 'high', code: 'type-mismatch', reason: `"${shown}" says it is a .${ext || 'plain'} file, but its contents are a program.`, detail: `Magic bytes indicate ${d.sniffed}; extension .${ext}` };
  }
  if (EXECUTABLE_MIME.has(d.mime.toLowerCase()) && DOCUMENT_EXTENSIONS.has(ext)) {
    return { risk: 'high', code: 'mime-mismatch', reason: `"${shown}" is labelled as a document but the website sent it as a program.`, detail: `Content-Type ${d.mime}; extension .${ext}` };
  }
  if (risky && (d.pageVerdict === 'malicious' || d.pageVerdict === 'suspicious')) {
    return { risk: 'high', code: 'executable-from-flagged-page', reason: `"${shown}" is a program offered by a website Gatekeeper considers suspicious.`, detail: `${ext} from ${d.sourceDomain} with page verdict ${d.pageVerdict}` };
  }
  if (risky) {
    return { risk: 'ask', code: 'risky-type', reason: `"${shown}" is a program file (.${ext}). Only keep it if you trust where it came from.`, detail: `Risky extension .${ext} from ${d.sourceDomain}` };
  }
  return { risk: 'none', code: 'ok', reason: '', detail: '' };
}
