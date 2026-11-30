# Gatekeeper: Devpost submission text (draft)

> Fill every `[FILL: ...]` with a measured value before submitting. Delete this note.

**Platform:** Web (Chrome extension) · **Repo:** https://github.com/Octaves0911/gate-keeper · **License:** Apache 2.0

## Tagline

Phishing pages copy real brands pixel for pixel and disappear before blocklists catch up. Gatekeeper reads the page on your device, warns you before you type a password into a fake, and pauses risky downloads, so your browsing never has to leave your machine.

## The problem

Fresh phishing pages live for hours, so blocklists often index them too late. Malicious downloads hide behind names like `invoice.pdf.exe`, wrong content types and silent iframe downloads. Most people cannot tell a spoofed login from the real one, and they never open the Network tab.

## What it does

- **Warns before you hand over secrets.** Password, OTP and card fields lock on unfamiliar sites until a verdict arrives. A confident spoof replaces the page with a plain-language warning that shows the impersonated brand next to the real domain.
- **Watches every request.** A rule engine runs on every request in under a millisecond: look-alike and punycode domains, credentials POSTed to another site, long redirect chains, hidden iframe downloads, executables served as documents.
- **Pauses risky downloads.** Every download is paused on start. Disguised extensions, content that does not match its name (checked with a 16-byte ranged re-fetch) and programs from suspicious pages are held for a Keep or Delete decision with a plain explanation. Gatekeeper judges context only; it does not claim to be antivirus.
- **One place to see everything.** A dashboard lists everything blocked or flagged with severity and where it was judged, plus a request log, per-day statistics, allow and report actions, and a performance panel.
- **Rules in your own words.** Type "Never let me download .exe or .apk files" or "Block all requests to .xyz websites". The model returns a schema-validated rule, you preview it with a 7-day match count, and on confirm it is enforced deterministically on every site, trusted ones included.

## How we use Firebase AI Logic

Every AI call goes through the Firebase AI Logic SDK in an offscreen document (`src/offscreen/ai.ts`):

- **Hybrid inference.** `getGenerativeModel` with `InferenceMode.PREFER_ON_DEVICE` runs Gemini Nano in Chrome first. A forced-cloud route (`ONLY_IN_CLOUD`) handles low-confidence cases. The `source` shown in the UI comes from the SDK's `inferenceSource`, never from the model.
- **Confidence routing.** On-device results at or above the threshold (0.75 by default) are final. Below it, or when Nano is unavailable, the page goes to the cloud model with a little more context. If both fail within 5 seconds, Tier 1 rules decide alone and credential fields stay locked.
- **Structured output.** Verdicts, explanations and rule translation use JSON schemas on both paths. Responses are validated, and a parse failure defaults to "suspicious", never "safe".
- **Remote Config** tunes confidence and block thresholds, the protected-brand list, an emergency blocklist, risky extensions and the cloud model name without republishing.
- **App Check** guards the AI calls (limited-use tokens, debug token for this build, documented in the README).
- **Anonymous Auth + Firestore** store community reports (domain, verdict, reason only). Security rules are write-only for reports.
- Built with Claude Code and the Firebase agent skills.

## Why hybrid is essential, not bolted on

A tool that sees every request sees your whole browsing history. Running analysis on-device is the privacy feature. The cloud only ever receives extracted signals for one page, and only when the local model is missing or unsure: never cookies, form values, full URLs or browsing history. The cloud path is what keeps the product working on machines without Gemini Nano, and it handles the hard cases.

## Security level and how it compares

Gatekeeper is a **complementary layer**: keep Chrome Safe Browsing on. Blocklist and reputation services (Safe Browsing, SmartScreen) catch pages once they are reported and indexed. Chrome's Enhanced Protection adds cloud machine learning but shares more browsing activity with Google. Gatekeeper judges the page itself on the first visit, on the user's device.

- **Defence in depth:** deterministic Tier 1 rules on every request that work without any model; a gate that locks password, OTP and card fields until a verdict and stays locked if the AI fails on a suspicious page; hybrid AI with confidence routing; dynamic request blocking.
- **The model cannot talk its way past the rules:** page text is untrusted data in every prompt, outputs are schema-validated (parse failure means "suspicious"), and a strong rule hit keeps fields locked even if the model says "safe".
- **Least privilege and integrity:** App Check with limited-use tokens, write-only Firestore rules, no remotely hosted code, optional `debugger` permission only for Deep scan, custom rules that can add protection but never disable built-ins.
- **Honest limits:** not antivirus; the field lock is client-side; pages render before the verdict; the model can be wrong; only the top frame is guarded. Full threat model and comparison table: `docs/security-and-comparison.md`.

## How we built it

Chrome Manifest V3, TypeScript and Vite. Four layers: a content script (signals, field lock), a service worker (Tier 1 rules, verdict router, dynamic `declarativeNetRequest` blocks, download gatekeeper), an offscreen document (Firebase AI Logic) and the extension pages. Page text is treated as untrusted data in every prompt, and Tier 1 rules lock fields independently of the model, so a page crafted to fool the AI still cannot unlock its own password field.

## Challenges

- **MV3 cannot hold a request for an async AI verdict.** So Gatekeeper gates the risky moment instead (credential entry and downloads) rather than delaying every page.
- **Cold-start latency.** The first on-device call took about 8 s while the model loaded. We keep the model warm while the user is browsing and send trimmed prompts. Measured on-device median time to verdict: `[FILL: ms from dashboard Settings → Performance]`.
- **Small models hedge.** Nano often answered "suspicious" with `spoof: true`; a confident spoof with a named brand is now treated as malicious.

## Results

Measured on self-hosted, harmless test pages and 30 popular sites:

- Spoof pages flagged: `[FILL: X of 20]`
- False positives on popular sites: `[FILL: X of 30]`
- AI verdicts judged on-device (when Nano is available): `[FILL: %]`
- Tier 1 cost per request: `[FILL: ms median]`

## What we learned

Hybrid inference changes what you can afford to analyse. On-device inference makes page-level privacy practical, and a confidence threshold keeps the cloud for the cases that need it.

## What's next

Request-log export, a weekly safety summary, an Android companion with Gemini Nano through the same SDK, community-flag aggregation with Cloud Functions, and a Chrome Web Store release.

## Try it

1. Download `gatekeeper-dist.zip` from the repo's Releases, or build from source with the README steps.
2. Chrome 138+ → `chrome://extensions` → Developer mode → **Load unpacked** → choose `dist`.
3. Run `npm run serve:testpages` and open `http://localhost:8080` for the harmless spoof, download and legit-site test pages.

Built with: Firebase AI Logic, Gemini Nano (Chrome Prompt API), Cloud Gemini, Firebase App Check, Remote Config, Authentication, Firestore, TypeScript, Vite, Chrome Extensions MV3.
