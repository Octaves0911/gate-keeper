export type VerdictLabel = 'safe' | 'suspicious' | 'malicious';
export type VerdictSource = 'on-device' | 'cloud' | 'rules';
export type Severity = 'low' | 'medium' | 'high';
export type PageState = 'checking' | 'safe' | 'suspicious' | 'malicious' | 'allowed';

export interface Verdict {
  verdict: VerdictLabel;
  spoof: boolean;
  brand: string;
  confidence: number;
  reason: string;
  source: VerdictSource;
  /** Real domain of the impersonated brand, when known. */
  realDomain?: string;
  ts?: number;
  /** Time from signals received to verdict, in milliseconds. */
  ms?: number;
}

export interface PageSignals {
  domain: string;
  registrableDomain: string;
  title: string;
  brandsFound: string[];
  formTargets: string[];
  hasPassword: boolean;
  hasOtp: boolean;
  hasCard: boolean;
  fieldTypes: string[];
  domainAgeHint: string;
  visibleText: string;
  /** Tier 1 flags already raised for this page. */
  tier1Flags: string[];
}

export type LogType = 'page' | 'request' | 'download';

export interface BlockedEntry {
  id: string;
  time: number;
  type: LogType;
  domain: string;
  url: string;
  reason: string;
  detail?: string;
  severity: Severity;
  source: VerdictSource;
  action: 'blocked' | 'flagged' | 'held' | 'allowed';
  rule?: string;
  reported?: boolean;
}

export interface RequestRecord {
  id: string;
  time: number;
  url: string;
  domain: string;
  method: string;
  type: string;
  status?: number;
  initiator: string;
  size?: number;
  contentType?: string;
  headers?: Record<string, string>;
  flags: string[];
  blocked?: boolean;
}

export type AllowMode = 'once' | 'always';
export type Sensitivity = 'relaxed' | 'balanced' | 'strict';

export interface Settings {
  sensitivity: Sensitivity;
  deepScan: boolean;
  onboardingDone: boolean;
}

export interface BrandEntry {
  name: string;
  domains: string[];
  keywords?: string[];
}

export interface RemoteConfigValues {
  confidence_threshold: number;
  block_threshold: number;
  protected_brands: BrandEntry[];
  emergency_blocklist: string[];
  risky_extensions: string[];
  cloud_model: string;
}

// ---- Custom rules (F19) ----
export type RuleTarget = 'request' | 'download' | 'page';
export type RuleAction = 'block' | 'warn' | 'ask';

export interface RuleMatch {
  domains: string[];
  tlds: string[];
  resourceTypes: string[];
  methods: string[];
  crossDomain: boolean;
  extensions: string[];
  mimeTypes: string[];
  fieldTypes: string[];
}

export interface CustomRuleSpec {
  description: string;
  target: RuleTarget;
  match: RuleMatch;
  except: { domains: string[] };
  action: RuleAction;
  needs_clarification: string | null;
}

export interface StoredCustomRule {
  id: string;
  spec: CustomRuleSpec;
  original: string;
  enabled: boolean;
  dnrIds: number[];
  createdAt: number;
}

export interface TabStats {
  seen: number;
  flagged: number;
  blocked: number;
}

export interface TabStatus {
  tabId: number;
  url: string;
  domain: string;
  state: PageState;
  verdict?: Verdict;
  stats: TabStats;
}
