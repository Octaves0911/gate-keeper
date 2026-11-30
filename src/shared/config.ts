import type { BrandEntry, RemoteConfigValues, Sensitivity, Settings } from './types';

export const DEFAULT_BRANDS: BrandEntry[] = [
  { name: 'HDFC Bank', domains: ['hdfcbank.com', 'hdfc.com'], keywords: ['hdfc'] },
  { name: 'State Bank of India', domains: ['onlinesbi.sbi', 'sbi.co.in', 'sbi.bank.in'], keywords: ['sbi', 'state bank'] },
  { name: 'ICICI Bank', domains: ['icicibank.com'], keywords: ['icici'] },
  { name: 'Axis Bank', domains: ['axisbank.com'], keywords: ['axis bank'] },
  { name: 'Paytm', domains: ['paytm.com'], keywords: ['paytm'] },
  { name: 'PhonePe', domains: ['phonepe.com'], keywords: ['phonepe'] },
  { name: 'PayPal', domains: ['paypal.com'], keywords: ['paypal'] },
  { name: 'Google', domains: ['google.com', 'accounts.google.com', 'gmail.com'], keywords: ['google', 'gmail'] },
  { name: 'Microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'], keywords: ['microsoft', 'outlook', 'office 365'] },
  { name: 'Apple', domains: ['apple.com', 'icloud.com'], keywords: ['apple id', 'icloud'] },
  { name: 'Amazon', domains: ['amazon.com', 'amazon.in'], keywords: ['amazon'] },
  { name: 'Flipkart', domains: ['flipkart.com'], keywords: ['flipkart'] },
  { name: 'Netflix', domains: ['netflix.com'], keywords: ['netflix'] },
  { name: 'Facebook', domains: ['facebook.com', 'fb.com'], keywords: ['facebook'] },
  { name: 'Instagram', domains: ['instagram.com'], keywords: ['instagram'] },
  { name: 'Binance', domains: ['binance.com'], keywords: ['binance'] },
  { name: 'Coinbase', domains: ['coinbase.com'], keywords: ['coinbase'] },
  { name: 'Chase', domains: ['chase.com'], keywords: ['chase'] },
  { name: 'Bank of America', domains: ['bankofamerica.com'], keywords: ['bank of america'] },
  { name: 'Wells Fargo', domains: ['wellsfargo.com'], keywords: ['wells fargo'] },
  { name: 'DHL', domains: ['dhl.com'], keywords: ['dhl'] },
  { name: 'India Post', domains: ['indiapost.gov.in'], keywords: ['india post'] },
];

export const DEFAULT_REMOTE_CONFIG: RemoteConfigValues = {
  confidence_threshold: 0.75,
  block_threshold: 0.85,
  protected_brands: DEFAULT_BRANDS,
  emergency_blocklist: [],
  risky_extensions: ['exe', 'msi', 'scr', 'bat', 'apk', 'js', 'vbs', 'iso', 'lnk'],
  // Verify the current Gemini Flash model id in the Firebase AI Logic models page;
  // Remote Config `cloud_model` overrides this without republishing.
  cloud_model: 'gemini-3-flash-preview',
};

/** Sensitivity maps to threshold offsets applied on top of Remote Config values (F15). */
export const SENSITIVITY_OFFSETS: Record<Sensitivity, { confidence: number; block: number }> = {
  relaxed: { confidence: -0.1, block: 0.07 },
  balanced: { confidence: 0, block: 0 },
  strict: { confidence: 0.1, block: -0.1 },
};

/** Cloud models that never returned for this project (measured with Diagnose cloud); fall back to the default. */
export const UNRESPONSIVE_CLOUD_MODELS = ['gemini-3.6-flash'];

export const DEFAULT_SETTINGS: Settings = {
  sensitivity: 'balanced',
  deepScan: false,
  onboardingDone: false,
};

/** Domains that skip AI entirely (a small built-in stand-in for a top-site list). */
export const TOP_SITES = new Set<string>([
  'google.com', 'youtube.com', 'facebook.com', 'wikipedia.org', 'amazon.com', 'amazon.in', 'apple.com',
  'microsoft.com', 'live.com', 'office.com', 'linkedin.com', 'github.com', 'twitter.com', 'x.com',
  'instagram.com', 'netflix.com', 'reddit.com', 'bing.com', 'yahoo.com', 'paypal.com', 'ebay.com',
  'stackoverflow.com', 'whatsapp.com', 'zoom.us', 'dropbox.com', 'adobe.com', 'cloudflare.com',
  'hdfcbank.com', 'icicibank.com', 'onlinesbi.sbi', 'sbi.co.in', 'axisbank.com', 'flipkart.com',
  'paytm.com', 'phonepe.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'coinbase.com',
  'binance.com', 'mozilla.org', 'medium.com', 'quora.com', 'twitch.tv', 'spotify.com', 'imdb.com',
  'nytimes.com', 'bbc.com', 'cnn.com', 'firebase.google.com', 'googleusercontent.com', 'gstatic.com',
]);

export const LIMITS = {
  requestLogPerTab: 5000,
  blockedLogDays: 30,
  verdictTtlMs: 24 * 60 * 60 * 1000,
  aiTimeoutMs: 5000,
  maxConcurrentAi: 2,
  deepTextChars: 2000,
  shallowTextChars: 500,
  dnrAutoIdMax: 9999,
  dnrCustomIdStart: 10000,
};

export const EXECUTABLE_MIME = new Set([
  'application/x-msdownload', 'application/x-dosexec', 'application/vnd.microsoft.portable-executable',
  'application/x-msdos-program', 'application/x-executable', 'application/x-sh', 'application/x-bat',
  'application/vnd.android.package-archive', 'application/x-msi', 'application/java-archive',
  'application/x-apple-diskimage', 'application/x-iso9660-image',
]);

export const DOCUMENT_EXTENSIONS = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'gif', 'rtf']);
