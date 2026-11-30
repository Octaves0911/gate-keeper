# Security model and how Gatekeeper compares

![Where Gatekeeper fits](comparison.png)

Gatekeeper is a **complementary layer**, not a replacement for Chrome Safe Browsing. Keep Safe Browsing on. Gatekeeper targets what lists miss: **brand-new spoofed pages on the first visit**, the **moment a user types a secret**, and **disguised downloads**, while keeping analysis on the device.

## 1. Threats it addresses

| Threat | What Gatekeeper does |
|---|---|
| Fresh phishing page copying a real brand | Tier 1 look-alike checks plus an AI verdict from page signals on the first visit; fields locked until the verdict; full-screen warning on a confident spoof |
| Credentials sent to a different site | Tier 1 flags a POST with password, OTP or card keys going to another registrable domain; on-device review; the domain can be blocked |
| Look-alike and punycode domains | Homoglyph folding, typosquat distance and brand-in-domain checks against a Remote Config brand list |
| Disguised downloads (`invoice.pdf.exe`) | Every download is paused; double extensions, magic-byte mismatches (16-byte ranged re-fetch) and MIME mismatches are held for a Keep or Delete decision |
| Silent iframe downloads, executables served as documents | Tier 1 response-header checks on every request |
| Redirect chains hiding the destination | Flags chains of four or more hops |
| User-specific risks | Custom rules in plain words, enforced on every site including trusted ones |

## 2. Defence in depth

1. **Deterministic Tier 1 rules on every request** (under 1 ms) work without any model, so a model failure never removes baseline protection.
2. **Gating at the moment that matters.** MV3 cannot hold a request for an async verdict, so password, OTP and card fields are locked on unfamiliar sites until a safe verdict arrives. This **fails closed** on pages Tier 1 marked suspicious: if the AI times out or errors, the fields stay locked.
3. **Hybrid AI with confidence routing.** On-device first; below the confidence threshold or without Nano the cloud model decides. Both paths return schema-constrained JSON.
4. **Independent override of the model.** A strong Tier 1 hit (for example a look-alike domain with a password field) keeps fields locked even if the model answers "safe", so a page crafted to fool the model cannot unlock itself through the model.
5. **Enforcement:** dynamic `declarativeNetRequest` rules block later sub-requests to domains judged malicious; the navigation gate shows the warning screen before a known-bad page renders.

## 3. Hardening choices

| Area | Measure |
|---|---|
| Prompt injection | Page text is labelled untrusted data in every prompt, length-limited (500 characters, 2,000 on a cloud deep check), and only read on pages with sign-in or payment fields |
| Model output | Validated against a fixed schema; parse failure defaults to "suspicious", never "safe"; `source` comes from the SDK's `inferenceSource`, not from the model |
| Rules from natural language | The model only translates; output is validated, unsupported fields dropped, broad rules warned about, vague input gets one clarifying question; enforcement is deterministic; custom rules can add protection but never disable built-ins |
| Firebase | App Check on AI Logic with limited-use tokens; Firestore rules allow create-only, field-validated reports from anonymous users and no client reads |
| Code supply chain | Firebase SDK bundled with Vite; no remotely hosted code; MV3 extension-page CSP |
| Least privilege | `webRequest` is used to observe only; the `debugger` permission is optional and requested at runtime for Deep scan only |
| UI integrity | Overlays live in a closed shadow root; "Proceed anyway" needs a second confirmation |
| Privacy | Request logs, page text, verdicts and the allow list stay on the device; the blocked log is kept for 30 days |

## 4. What leaves the device, and when

Only when the on-device model is unavailable or below the confidence threshold, a short JSON payload for **one page** goes to the cloud model through Firebase AI Logic:

- domain, registrable domain, page title, brand names found, form-target hostnames, which field types exist, Tier 1 flag names, and up to 500 characters of visible text (2,000 on a deep check);
- for a flagged request: page domain, request origin and path (no query string), method, type, rule name;
- for a held download: file name, claimed and sniffed type, MIME type, source domain;
- for "Why?": the stored verdict and page domain and title; for rules: the sentence you typed.

Never sent: cookies, form values, full URLs with query strings, browsing history. Community reports store the registrable domain, verdict and reason with an anonymous Firebase Auth ID.

## 5. Honest limits

Security claims are only useful with their limits stated:

- **Not antivirus.** Gatekeeper judges context and file type, not file contents.
- **The field lock is client-side.** A hostile page's own script could, in principle, try to undo the lock on its own fields. Mitigations today are Tier 1 and the warning screen on confident spoofs; a stronger re-lock observer is planned.
- **Pages render before the verdict.** MV3 cannot pre-approve requests, so the first second or so of a page is visible; fields are locked during it.
- **The model can be wrong.** Small on-device models hedge. Detection and false-positive rates are measured on a fixed test set (see the README) and are not a guarantee.
- **Coverage gaps:** only the top frame is guarded (not login forms inside iframes), only HTTP(S), the protected-brand list is finite (22 by default, extended by Remote Config and by the model's own brand recognition), and domain age is not available to extensions.
- **Downloads fail open** if the check itself errors, so a broken check never traps a legitimate file.
- **This build uses an App Check debug token**, which the competition accepts. A store release needs a real attestation provider.
- **File names can reach the cloud** on the download-context path when Nano is unavailable. A stricter mode that skips the cloud for downloads is a possible setting.
- **No cross-user telemetry.** Safe Browsing and SmartScreen see far more of the web than any single install can. Community reports are a start, not a substitute.

## 6. How it compares with current technology

| | Blocklists and reputation (Safe Browsing Standard, SmartScreen) | Cloud ML scanning (Chrome Enhanced Protection) | Gatekeeper |
|---|---|---|---|
| Core method | Known-bad lists and reputation lookups against Google or Microsoft services | Server-side analysis of suspicious pages for users who opt in | Rules on every request plus AI that reads the page |
| Brand-new fake page | Caught once reported and indexed | Can be flagged by ML | Judged on the first visit |
| Your browsing data | Checked against vendor servers (Chrome protects URLs with a privacy relay) | Shares more activity with Google | On-device first; cloud sees one page's signals only when needed |
| At the moment of typing | Warning when navigating to a known-bad site | Warning when navigating | Locks password, OTP and card fields until a verdict |
| Downloads | File and URL reputation | File and URL reputation | Disguised names, real file type, context; no content scanning |
| Explanation and control | Generic warning page | Generic warning page | Plain-language reason, log, allow, report, custom rules |
| Needs a model on device | No | No | Optional; cloud fallback keeps it working |

What those services do better: they see telemetry from a very large user base and cover malware by reputation, which a single extension cannot replicate. What Gatekeeper adds: a first-visit judgement of the page itself, performed on the user's machine, plus protection at the point of data entry and a transparent log the user can steer.

Sources used for the comparison (paraphrased, no figures taken from them):
- [Chrome: real-time protection](https://blog.google/products/chrome/google-chrome-safe-browsing-real-time/)
- [How Chrome Safe Browsing keeps your browsing data private](https://support.google.com/chrome/answer/13844634)
- [Choose your Safe Browsing protection level](https://support.google.com/chrome/answer/9890866)
- [Microsoft Edge: Defender SmartScreen](https://learn.microsoft.com/deployedge/microsoft-edge-security-smartscreen)

## 7. Talking points

- "Blocklists can only catch what someone already reported. Gatekeeper reads the page itself, on the first visit."
- "Your browsing never has to leave your machine. The cloud is a fallback, and it only sees one page's signals."
- "If the AI is fooled or unavailable, deterministic rules still keep the password field locked."
- "It complements Safe Browsing. Keep both on."
