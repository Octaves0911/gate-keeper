import { fileExtension, isSameSite, registrableDomain, tldOf } from './domain';
import type { CustomRuleSpec } from './types';

export interface RequestCtx {
  url: string;
  domain: string;
  initiatorDomain: string;
  method: string;
  type: string;
}
export interface DownloadCtx {
  filename: string;
  mime: string;
  domain: string;
}
export interface PageCtx {
  domain: string;
  fieldTypes: string[];
}

const domainMatches = (host: string, list: string[]) =>
  list.some((d) => host === d || host.endsWith('.' + d) || registrableDomain(host) === registrableDomain(d));

function excepted(spec: CustomRuleSpec, host: string): boolean {
  return spec.except.domains.length > 0 && domainMatches(host, spec.except.domains);
}

export function matchRequest(spec: CustomRuleSpec, c: RequestCtx): boolean {
  if (spec.target !== 'request') return false;
  const m = spec.match;
  if (excepted(spec, c.domain)) return false;
  if (m.domains.length && !domainMatches(c.domain, m.domains)) return false;
  if (m.tlds.length && !m.tlds.includes(tldOf(c.domain))) return false;
  if (m.resourceTypes.length && !m.resourceTypes.includes(c.type)) return false;
  if (m.methods.length && !m.methods.includes(c.method.toUpperCase())) return false;
  if (m.crossDomain && (!c.initiatorDomain || isSameSite(c.domain, c.initiatorDomain))) return false;
  if (m.extensions.length && !m.extensions.includes(fileExtension(new URL(c.url).pathname))) return false;
  return true;
}

export function matchDownload(spec: CustomRuleSpec, c: DownloadCtx): boolean {
  if (spec.target !== 'download') return false;
  const m = spec.match;
  if (excepted(spec, c.domain)) return false;
  if (m.domains.length && !domainMatches(c.domain, m.domains)) return false;
  if (m.tlds.length && !m.tlds.includes(tldOf(c.domain))) return false;
  const ext = fileExtension(c.filename);
  const extOk = !m.extensions.length || m.extensions.includes(ext);
  const mimeOk = !m.mimeTypes.length || m.mimeTypes.includes(c.mime.toLowerCase());
  if (m.extensions.length && m.mimeTypes.length) return extOk || mimeOk;
  return extOk && mimeOk;
}

export function matchPage(spec: CustomRuleSpec, c: PageCtx): boolean {
  if (spec.target !== 'page') return false;
  const m = spec.match;
  if (excepted(spec, c.domain)) return false;
  if (m.domains.length && !domainMatches(c.domain, m.domains)) return false;
  if (m.tlds.length && !m.tlds.includes(tldOf(c.domain))) return false;
  if (m.fieldTypes.length) return m.fieldTypes.some((f) => c.fieldTypes.includes(f));
  return m.domains.length > 0 || m.tlds.length > 0;
}
