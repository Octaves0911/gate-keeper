# Gatekeeper

A Chrome (Manifest V3) extension that watches every request a page makes, **warns you before you hand credentials to a spoofed site**, and **stops risky downloads**. AI runs through **Firebase AI Logic hybrid inference**: Gemini Nano on your device first, a cloud Gemini model only when the local model is unavailable or unsure.

Built for #BuildHybridAI 2026 (Web / Chrome). License: Apache 2.0.

## Why hybrid is essential

A tool that sees every request sees your whole browsing history. Keeping analysis on-device is a privacy feature, not just a speed feature. The cloud receives only minimal extracted signals (domain, title, field types, a few hundred characters of text) for borderline cases, never cookies, form values or full URLs.

## How it works

![Gatekeeper architecture](docs/architecture.svg)

```
Tab                     Service worker                      Offscreen document
content script  ──────► Tier 1 rules on every request ─┐     Firebase AI Logic SDK
 signals + field lock    (webRequest, <1 ms each)      │     PREFER_ON_DEVICE (Gemini Nano)
 overlays                verdict router ──────────────►├───► ONLY_IN_CLOUD (deep check)
                         declarativeNetRequest blocks  │     Remote Config, App Check,
                         downloads gatekeeper          │     anonymous Auth + Firestore reports
popup / dashboard /     custom NL rules (F19)  ◄───────┘
interstitial / prompts
```

* **Tier 1 (every request, no AI):** lookalike/punycode domains, credentials POSTed to a different site, long redirect chains, `Content-Disposition: attachment` from iframes, executables served as documents.
* **Tier 2 (AI, page level and suspicious-only):** the content script extracts signals; the router asks Gemini Nano via Firebase AI Logic. Confidence below `confidence_threshold` (Remote Config, default 0.75) escalates to the cloud model with more context. If both fail or exceed 5 s, Tier 1 alone decides and credential fields stay locked on pages Tier 1 marked suspicious.
* **Gating, not pre-approval:** MV3 cannot hold requests for an async verdict, so password, OTP and card fields are locked on unknown domains until a safe verdict arrives. A malicious verdict replaces the page with a warning screen and adds a `declarativeNetRequest` rule for the domain.
* **Downloads:** every download is paused on start. Disguised extensions (`invoice.pdf.exe`), magic-byte mismatches (via a 16-byte ranged re-fetch), MIME mismatches and executables from flagged pages are held for a Keep/Delete decision with a plain-language reason. AI judges *context only*; Gatekeeper does not scan file contents.
* **Custom rules in plain words (F19):** "Never let me download .exe or .apk files" → AI returns a schema-validated rule → preview with a 7-day match count → on confirm it is enforced deterministically (DNR rule, download filter, Tier 1 check or field guard). Vague input gets one clarifying question. Custom rules can add protection but never switch off built-ins. Custom rules apply to **every** site, including top sites, allowlisted sites and protected brands' own domains: no trusted-site shortcut skips them. Blocking rules also stop direct navigation to a matching site (a "Blocked by your rule" screen), not just sub-requests.

### Firebase services used

| Service | Use |
|---|---|
| **Firebase AI Logic** | Hybrid on-device/cloud structured-output verdicts, explanations and rule translation (`src/offscreen/ai.ts`) |
| **Remote Config** | Thresholds, protected-brand list, emergency blocklist, risky extensions, cloud model name (`src/offscreen/cloud.ts`) |
| **App Check** | Enforced on AI Logic (debug token in this build) |
| **Anonymous Auth + Firestore** | Write-only community reports (`firestore.rules`) |

## How Gatekeeper compares

Gatekeeper is a first-visit, on-device layer that **complements** Chrome Safe Browsing and similar services. It does not replace them.

![Where Gatekeeper fits](docs/comparison.png)

| | Blocklists and reputation (Safe Browsing, SmartScreen) | Cloud ML scanning (Chrome Enhanced Protection) | Password managers | **Gatekeeper** |
|---|---|---|---|---|
| Core method | Known-bad lists and reputation lookups | Server-side analysis of suspicious pages | Won't autofill on a different domain | Rules on every request, AI reads the page |
| Brand-new fake, first visit | Caught once it is reported or indexed | Can be flagged by ML; more data is shared | Only helps if you notice nothing autofilled | AI judges the page on the first visit |
| Your browsing data | Checked against Google or Microsoft servers | Shares more activity with Google | Stays in the manager | Stays on device; the cloud sees one page's signals only if needed |
| Typing a password | Warning when you navigate to a known-bad site | Warning when you navigate | Passive: no warning if you type by hand | Locks password, OTP and card fields until a verdict |
| Risky downloads | File and URL reputation | File and URL reputation | Not covered | Disguised names, real file type, context (not antivirus) |
| Explanation and control | Generic warning page | Generic warning page | Not covered | Plain-language reason, log, allow, report, your own rules |

Keep Safe Browsing on. The threat model, hardening choices, what leaves the device, honest limits and sources are in [docs/security-and-comparison.md](docs/security-and-comparison.md).

## Setup

Requirements: Node 20+, Chrome 138+ on desktop.

```bash
cd gatekeeper
npm install
cp .env.example .env       # fill in your Firebase web app config
npm run build              # output in dist/
```

### 1. Firebase project

1. Create a Firebase project and register a **Web app**; copy its config into `.env`.
2. Provision AI Logic (this enables the Gemini Developer API; client config files alone do **not**):
   ```bash
   npx -y firebase-tools@latest login
   npx -y firebase-tools@latest init ailogic
   ```
3. Enable **Anonymous** sign-in (Authentication → Sign-in method) and create a **Firestore** database.
4. Deploy rules and Remote Config:
   ```bash
   npx -y firebase-tools@latest deploy --only firestore:rules,remoteconfig
   ```
5. Verify the current Gemini Flash model id on the [Firebase AI Logic models page](https://firebase.google.com/docs/ai-logic/models) and set `cloud_model` in Remote Config if it differs from the default in `src/shared/config.ts`.

### 2. App Check (debug token)

App Check is enforced on AI Logic. Because a browser extension has no reCAPTCHA origin, the hackathon build uses an **App Check debug token**:

1. Run the extension once with `VITE_APPCHECK_DEBUG_TOKEN` empty. Open the offscreen document console (`chrome://extensions` → Gatekeeper → *Inspect views: offscreen.html*) and copy the printed `AppCheck debug token`.
2. Register it in Firebase console → App Check → Apps → **Manage debug tokens**.
3. Put the same value in `.env` as `VITE_APPCHECK_DEBUG_TOKEN`, rebuild.

Never commit `.env` or the token (it is git-ignored). Revoke it in the console if it leaks. For a store release, replace the debug provider with a real attestation provider.

### 3. Enable Gemini Nano in Chrome

1. Use desktop Chrome 138+ with at least 22 GB free disk space and a supported GPU/CPU.
2. Open `chrome://flags/#prompt-api-for-gemini-nano` and `chrome://flags/#optimization-guide-on-device-model` → **Enabled** (BypassPerfRequirement if needed). Restart Chrome.
3. Finish the onboarding step "Check on-device AI" to start the model download (user click required).
4. Check `chrome://on-device-internals` for model status. In Gatekeeper → Settings → AI status shows Nano availability and **Test AI** returns a verdict with its `source` (`on-device` or `cloud`).

If Nano is unavailable the SDK falls back to the cloud model automatically, so the product still works; the popup badge shows which path ran.

### 4. Load unpacked

`chrome://extensions` → enable **Developer mode** → **Load unpacked** → select `gatekeeper/dist`.

## Try it with the harmless test pages

```bash
npm run serve:testpages     # http://localhost:8080
```

* 20 crafted spoof login pages (`*.localhost`, no real brand assets, nothing collected): fields lock, an on-device verdict appears in about 1–2 s, the interstitial shows the impersonated brand vs the real domain.
* `legit.localhost` must stay safe; `borderline.localhost` exercises cloud escalation.
* `downloads.localhost` serves harmless renamed files: `invoice.pdf.exe`, a `report.pdf` that is really an MZ header, `setup.exe`, a clean PDF, and a silent iframe download.
* `test-pages/legit-sites.txt` lists 30 popular sites for the false-positive pass.

Offline demo: turn on airplane mode; Tier 1 and on-device detection keep working.

## Permissions (and why)

| Permission | Reason |
|---|---|
| `webRequest` | Observe (never block) every request for the Tier 1 monitor and request log |
| `declarativeNetRequest` | Block domains judged malicious and compile custom blocking rules |
| `webNavigation` | Reset per-page state and gate known-bad domains before they render |
| `downloads` | Pause, inspect, cancel or resume downloads |
| `storage` | Verdicts, logs, allow list, custom rules, settings |
| `offscreen` | Host the Firebase AI Logic SDK (Gemini Nano needs a window context) |
| `scripting`, `tabs` | Field guard overlays, tab status, interstitial navigation |
| `alarms` | Hourly Remote Config refresh and log pruning |
| `<all_urls>` host | The point of the product: inspect pages and requests on any site |
| `debugger` (optional, requested at runtime) | Only for the opt-in "Deep scan this tab" |

No remotely hosted code: the Firebase SDK is bundled with Vite.

## Development

```bash
npm run typecheck
npm test          # unit tests for Tier 1, parsing, rule validation and matching
npm run build
```

Layout: `src/shared` (pure logic, unit-tested), `src/background` (service worker), `src/offscreen` (Firebase), `src/content` (page signals, field guard), `src/popup`, `src/dashboard`, `src/interstitial`, `src/download`, `src/onboarding`.

## Status and known limits

* Built and typechecked; core logic is unit-tested. The full browser flow (Gemini Nano, App Check, Remote Config, Firestore) needs your Firebase project and a Chrome with Nano enabled, so run the test-page checklist above before relying on detection rates.
* Spoof-detection (≥ 90 % of 20) and false-positive (≤ 1 of 30) targets still need measuring against a real model; tune prompts and `confidence_threshold` afterwards.
* Domain age is not available to an extension, so `domainAgeHint` is always `unavailable`.
* Pages with no sign-in/payment fields, no brand mention and no Tier 1 flag are marked safe without an AI call (a performance shortcut); fields that appear later re-trigger a check.
* Android companion (F18), weekly summary (F17) and community-flag aggregation are post-hackathon.

## License

Copyright 2026 Aman Kumar Mallik.

Licensed under the [Apache License, Version 2.0](LICENSE). You may not use this project except in compliance with the License.
