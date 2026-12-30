<div align="center">

<img src="docs/icon.svg" alt="bot-signal logo" width="88" height="88">

# bot-signal

**Self-hosted device intelligence and bot protection for JavaScript — an open-source alternative to Fingerprint and a drop-in replacement for CAPTCHAs.**

`bot-signal` can match returning devices to a `visitorId` after cookies are cleared,
decides **allow / challenge / block** per action, and lets real people through with an
invisible proof-of-work instead of a puzzle. Under the hood it scores three
independent detection layers: **instant** browser checks (automation artifacts, native tampering,
cross-realm and GPU contradictions, CDP), **behavioral** analysis of mouse, touch, scroll and
typing, and **server-side** IP reputation, TLS/JA3 fingerprint and timezone validation. Start
with one `isHuman()` call, or read every weighted signal yourself. No API keys, no external
service, no data leaves your infrastructure.

[![npm version](https://img.shields.io/npm/v/bot-signal.svg)](https://www.npmjs.com/package/bot-signal)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/node/v/bot-signal)](https://nodejs.org)
[![CI](https://github.com/okasi/bot-signal/actions/workflows/ci.yml/badge.svg)](https://github.com/okasi/bot-signal/actions/workflows/ci.yml)
[![IP data updates](https://github.com/okasi/bot-signal/actions/workflows/update-ip-data.yml/badge.svg)](https://github.com/okasi/bot-signal/actions/workflows/update-ip-data.yml)

[Quick start](#quick-start) · [Replace your CAPTCHA](#replace-your-captcha-protect--verifytoken) · [Device intelligence](#device-intelligence-identification--smart-signals) · [Detection modes](#detection-modes) · [Signals](#signals) · [API](#api) · [Examples](#examples) · [FAQ](#faq)

</div>

---

## Why bot-signal?

Most bot-detection snippets are copy-pasted checks that rot quickly. The `bot-signal` package gives you a maintained, typed, testable toolkit that covers the full stack:

**[Try the live demo](https://okasi.github.io/bot-signal/)**

- [Cross-browser comparison](https://okasi.github.io/bot-signal/#comparison) runs simulated Chrome and Safari visits through the engine. Toggle font, screen and IP agreement to see the confidence gauge and device IDs update without changing your own visit history.
- [Device ID](https://okasi.github.io/bot-signal/#device) lets you compare a repeat visit, clearing the first-party token, and deleting the visitor. The demo keeps its matching database in localStorage. Clearing all site data removes it too.
- [Protection](https://okasi.github.io/bot-signal/#protect) runs the edge engine in your tab. Try **Low risk**, **Incognito + spoofed canvas**, and **Headless script** on signup to see allow, challenge, and block. Switch to content to compare policies. Simulations use separate in-memory stores.
- **You** uses real browser signals. The static site has no server-side IP reputation lookup. No account is created.

| Layer | Runs where | Catches |
|-------|------------|---------|
| **Device intelligence** | Browser + your server/edge | Returning devices after cookie wipes, multi-accounting, velocity, incognito, VMs, tampering |
| **Protect** | Browser + your server/edge | Bots and abuse at signup, login, checkout, content and API — without a CAPTCHA |
| **Instant** | Browser (sync/async) | Automation artifacts, native tampering, realm/UA/GPU inconsistencies, CDP |
| **Behavioral** | Browser (over time) | Robotic mouse/scroll/typing, synthetic events |
| **Server** | Node 24.x ≥ 24.15.0 or Node ≥ 26.13.0 | Datacenter IPs, AbuseIPDB, TLS fingerprint mismatch, timezone spoofing |

- **No API keys** — GeoIP and IP lists are bundled for offline lookups
- **TypeScript-first** — full types, ESM + CJS, `sideEffects: false`
- **Bundler-safe** — the root import resolves to a browser-only build in browser bundlers; explicit `/browser` and `/server` subpaths when you want to be precise
- **IPv4 + IPv6** — blocklist matching handles IPv6 ranges and IPv4-mapped addresses, all via binary search (~1µs per lookup)
- **Composable** — use one layer or combine all three
- **Explainable** — every flag has a name, weight, and confidence level
- **One dependency** — just the offline GeoIP database

---

## Quick start

```bash
npm install bot-signal
```

### Browser — block automation on page load

```ts
import { isHuman } from "bot-signal";

if (!isHuman(window)) {
  window.location.href = "/blocked";
}
```

### Server — score a request in one call

```ts
import { contextFromHeaders, detectServerClientAsync } from "bot-signal";

const result = await detectServerClientAsync({
  ...contextFromHeaders(req.headers),
  clientIp: req.ip,
  clientTimezone: req.headers["x-timezone"],
  tlsFingerprint: req.headers["x-ja3-hash"],
});

if (!result.isLegitClient) {
  return res.status(403).json({ signals: result.signals });
}
```

### Behavioral — catch scripted interaction

```ts
import { createBehavioralClientDetector } from "bot-signal";

const result = await createBehavioralClientDetector({ context: window }).observe(10_000);

if (!result.isLegitClient) {
  console.warn("Robotic behavior", result.suspicionScore);
}
```

### Entry points

| Import | Contents | Runs in |
|--------|----------|---------|
| `bot-signal` | Everything (browser build in browser bundlers) + `isHuman()` | Browser + Node |
| `bot-signal/browser` | Instant + behavioral + device identification and protection | Browser |
| `bot-signal/server` | Server detection + device intelligence (GeoIP, bundled IP lists) | Node 24.x ≥ 24.15.0 or Node ≥ 26.13.0 |
| `bot-signal/edge` | Device intelligence + portable request scoring, WebCrypto only, no Node built-ins | Cloudflare Workers, Vercel Edge, Deno, Bun, browsers |
| `bot-signal/challenge` | Only the proof-of-work puzzle and visit passes, for both sides. No detection code or IP data | Browser + any WebCrypto runtime |

No bundler? Load the global build from a CDN:

```html
<script src="https://unpkg.com/bot-signal"></script>
<script>
  // The global is `BotSignal` (the package name is `bot-signal`)
  if (!BotSignal.isHuman(window)) {
    location.href = "/blocked";
  }
</script>
```

---

## Detection modes

```mermaid
flowchart LR
  subgraph Browser
    A[Instant] --> B{Pass?}
    B -->|yes| C[Behavioral]
    B -->|no| X[Block]
    C --> D{Pass?}
    D -->|yes| E[Allow]
    D -->|no| X
  end
  subgraph Server
    S[detectServerClientAsync] --> T{Pass?}
    T -->|yes| E
    T -->|no| X
  end
  Browser -->|beacon + headers| Server
```

| Mode | API | Speed | Environment |
|------|-----|-------|-------------|
| **Instant** | `isHuman` (or `detectInstantClient`) | Immediate | Browser |
| **Instant+** | `isHumanAsync` (or `detectInstantClientAsync`) | Usually <500ms | Browser (adds WebGPU, CDP, permissions, high-entropy UA-CH, worker checks) |
| **Behavioral** | `createBehavioralClientDetector` | 5–30s | Browser |
| **Server** | `detectServerClientAsync` | ~1–5ms per IP | Node 24.x ≥ 24.15.0 or Node ≥ 26.13.0 |

### Instant

`bot-signal`'s instant mode runs synchronously against `window` and returns a weighted `suspicionScore`
(`1 - Π(1 - weight)` over triggered signals). Definitive automation markers
weigh 1.0 and block on their own; ambiguous checks that also fire on real
clients (in-app browsers, F11 fullscreen, GPU-less VMs) weigh 0.25–0.45 so they
only block in combination. `isLegitClient` is `suspicionScore < scoreThreshold`
(default 0.5) — tune it to taste. The async variant adds WebGPU `shader-f16`,
CDP serialization, Notification/Permissions consistency, high-entropy Client
Hints, and worker-realm validation.

```ts
if (!isHuman(window)) {
  // block
}

// full result if you need details
const result = detectInstantClient(window);
// result.suspicionScore, result.confidence, result.signals[], result.isLegitClient
// result.automation.kind, .confidence, .evidence, .alternatives

// stricter: block on any single soft signal
const strict = detectInstantClient(window, { scoreThreshold: 0.3 });

const withWebGpu = await isHumanAsync(window); // or detectInstantClientAsync
```

### Behavioral

`bot-signal`'s behavioral mode observes mouse movement, clicks, touch gestures,
scrolling, and keyboard events. Score: `1 - Π(1 - weight)` across triggered signals.

```ts
const detector = createBehavioralClientDetector({
  context: window,
  scoreThreshold: 0.55,
  onUpdate: (r) => console.log(r.suspicionScore),
});
await detector.observe(8_000);
```

### Server

`bot-signal`'s server mode passes `clientIp` to auto-run GeoIP lookup, datacenter range check, AbuseIPDB blocklist, iCloud Private Relay check, TLS validation, and timezone comparison.

```ts
const result = await detectServerClientAsync({
  ...contextFromHeaders(req.headers), // User-Agent, Accept-Language, sec-ch-ua*, sec-fetch-*, isHttps
  clientIp: req.ip,
  clientTimezone: req.headers["x-timezone"],
  tlsFingerprint: req.headers["x-ja3-hash"],
  clientUserAgent: req.body.browser?.userAgent,
  clientLanguage: req.body.browser?.language,
  clientLanguages: req.body.browser?.languages,
  clientPlatform: req.body.browser?.platform,
  // Set only from trusted edge verification, never a client header:
  crawlerVerificationStatus: req.botIdentity?.status,
});
```

`contextFromHeaders` accepts Fetch `Headers` or a plain object such as Node's
`req.headers`. It never reads the client IP, TLS fingerprint or crawler verdict,
because a client can forge those headers. Add them from sources you trust.
It sets `isHttps` from `x-forwarded-proto`. If your proxy does not send that
header, set `isHttps` yourself to enable `missing-client-hints`.

`tlsFingerprint` must come from infrastructure that actually terminated the
TLS connection (for example, trusted reverse-proxy metadata). Strip any
client-supplied fingerprint header at the edge before adding the trusted value;
an arbitrary request header is attacker-controlled and is not JA3/JA4 evidence.
No client-family TLS hashes are bundled because fingerprints vary by TLS stack
and version and do not prove the calling library. Use
`suspiciousTlsFingerprints` for reputation-only JA3/JA4 values, or
`suspiciousTlsFingerprintEntries` with a trusted `families` label when you also
want TLS/User-Agent consistency and attribution corroboration.

Both instant and server results include an `automation` assessment. When
page-realm artifacts are exposed they can identify `playwright`, `puppeteer`,
`selenium`, `phantomjs`, or `nightmare`. A scripting-client User-Agent can
suggest `curl`, `python`, `go`, or `java`; explicit UA products can identify
`lightpanda`, `browser-automation`, `playwright`, `puppeteer`, `selenium`, or
`phantomjs`. Lightpanda's `Lightpanda/<version>` UA also triggers `isHeadless`.
Crawler and generic HTTP-client UAs use `kind: "unknown"` with explicit
evidence to preserve the package's closed attribution union. TLS fingerprints only add risk or
corroborating evidence and never identify a family alone. When fingerprints
overlap, the result uses `browser-automation` plus `alternatives`. Patchright
can appear as an
alternative when a Chromium automation pattern is present, but generic
environment anomalies never identify Patchright on their own.
`automation.isAutomated` records evidence independently of the
configured enforcement threshold; `isLegitClient` remains the policy verdict.
An automation `kind` of `unknown` means no supported client-family kind was
selected, not that the request was proven human; inspect `evidence` and
`signals` for crawler, HTTP-client, or generic bot attribution.
This is intentionally probabilistic: a page cannot prove which Node/Python
package controls a browser after all brand-specific artifacts are removed.
Server reputation/geo signals can make `isLegitClient` false without setting
`automation.isAutomated`; a risky IP is not automatically a browser bot.

Bundled IP data is refreshed three times a week. Run locally: `npm run update:ip-data`.

---

## Replace your CAPTCHA (`protect` + `verifyToken`)

Two calls. The browser identifies the device and gets a single-use token; your
server decides per action whether to **allow**, silently **challenge** with a
signed proof-of-work, or **block**. Real people never see a puzzle.

```ts
// browser
import { protect } from "bot-signal/browser";

const { token } = await protect(window, {
  endpoint: "/api/bot-signal",
  action: "signup",        // signup | login | checkout | content | api | your own
  linkedId: email,         // optional: powers multi-accounting velocity
});
if (!token) throw new Error("Request blocked");
await fetch("/signup", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ email, token }),
});
```

```ts
// server (Node) — or import from "bot-signal/edge" on Workers / Vercel Edge / Deno
import { createDeviceIntelligence, createIdentifyHandler } from "bot-signal/server";

export const intel = createDeviceIntelligence({
  salt: process.env.BOT_SIGNAL_SALT!,
  policies: { signup: { challengeAt: 20 } },   // optional overrides
});
// serves /api/bot-signal, including challenge solutions; use a header your own proxy sets
export const POST = createIdentifyHandler(intel, { trustProxyHeader: "x-forwarded-for" });

// Call this from the separate /signup route with the same engine and store.
export async function signup(request: Request) {
  const body = await request.json();
  const check = await intel.verifyToken(body.token, { action: "signup" });
  if (!check.valid) return new Response(null, { status: 403 });
  // Apply your signup rules here. check.event can be null after erasure.
  return Response.json({ visitorId: check.claims.visitorId, challengePassed: check.claims.challengePassed });
}
```

Use a private, stable deployment salt. Trust `x-forwarded-for` only if your proxy overwrites it. Verify the expected action on the server before doing any work. The token identifies an event and action, not an authenticated user or a verified email.

The Fetch handler limits JSON request bodies to 64 KiB, including streamed requests.

**Flow.** `protect()` posts device signals with the action. The engine
identifies the device and runs `decide(event, policy)`: verified crawlers are
allowed only where `allowVerifiedBots` is set, clear automation is blocked,
the suspect score is compared to `challengeAt` / `blockAt`, and velocity
limits (`maxAccountsPerDevice`, `maxDevicesPerIp`) trigger a challenge. A
challenge is an HMAC-signed, expiring SHA-256 puzzle (16–22 leading zero bits,
harder for riskier visitors) that the browser solves in a Web Worker,
typically in well under a second. If the page cannot start a worker, the
puzzle runs on the main thread in small batches. The worker loads from a
`blob:` URL, so a CSP needs `worker-src blob:` to allow it. Pass
`solve: { worker: false }` to always use the main thread. The solution is
verified once; then a signed `bst1.` token is issued, valid for 5 minutes and
consumable once.

| Action | `challengeAt` | `blockAt` | Verified crawlers | Accounts / device (24 h) | Devices / IP (1 h) |
|---|---|---|---|---|---|
| `signup` | 25 | 70 | blocked | 2 | 15 |
| `login` | 30 | 75 | blocked | 4 | 20 |
| `checkout` | 20 | 60 | blocked | 3 | 20 |
| `content` | 40 | 85 | allowed | 10 | 50 |
| `api` | 35 | 80 | allowed | 10 | 50 |
| other | 35 | 75 | allowed | 5 | 25 |

`decide`, `resolvePolicy` and `DEFAULT_POLICIES` are exported, so you can
unit-test your own policies. Reasons are returned to your server
(`identify().reasons`) and never sent to the visitor.

**The puzzle limits volume. It does not prove a human.** It makes abuse at
volume pay in CPU time and stops naive scripts that never run JavaScript. Any
program can solve it, including a script without a browser, so read
`challengePassed` as "spent some CPU", not "is a person". Stopping a
determined bot is the job of the detection layers, velocity limits and blocking. Use a database `VisitorStore`
with an atomic `consumeOnce` (for example Redis `SET NX` or a unique insert)
when you run several instances, so tokens and challenges stay single-use.

### Puzzle only: `bot-signal/challenge`

Use `createVisitPass` when you want to slow down bulk traffic without
identifying anyone. A visitor solves one puzzle and gets a signed pass that
works until it expires. The pass holds an action and timestamps. It needs no
fingerprint, visitor ID or database.

```ts
// server
import { createVisitPass } from "bot-signal/challenge";

const visits = createVisitPass({ secret: process.env.VISIT_SECRET! }); // at least 32 characters

const challenge = await visits.createChallenge("read");  // send this to the browser
const { pass } = await visits.redeem(solution);          // null if the solution is wrong or reused
const { valid } = await visits.verify(pass, { action: "read" }); // on each request
```

```ts
// browser
import { solveChallenge } from "bot-signal/challenge";

const { nonce } = await solveChallenge(challenge);
const solution = { challenge, nonce }; // post this back, then keep the pass in a cookie
```

| Option | Default | Meaning |
|---|---|---|
| `ttlMs` | 30 minutes | How long a pass works |
| `challengeTtlMs` | 2 minutes | Time allowed to solve and redeem a puzzle |
| `difficulty` | 16 | Leading zero bits, 12 to 24. Each extra bit doubles the work |
| `consumeOnce` | In-process memory | Makes each puzzle buy one pass. Share it across instances |

`visits.issue(action)` hands out a pass without a puzzle. A pass is reusable and
not tied to a device, so anyone who copies it can use it until it expires. Keep
`ttlMs` short and rate-limit by pass or IP if sharing matters.

**Lower-level functions do not stop reuse on their own.** `verifyChallenge`,
`verifyToken` and `redeem` reject a repeated solution or token for you. If you
call these directly, reuse is your responsibility:

- `checkChallengeSolution(secret, solution, now)` accepts the same solution until
  it expires. Pass `consumeOnce` to make it single-use:

  ```ts
  await checkChallengeSolution(secret, solution, Date.now(), {
    // true the first time a key is seen, false after that; must be atomic
    consumeOnce: async (key, expiresAt) =>
      (await redis.set(key, "1", { NX: true, PXAT: expiresAt })) === "OK",
  });
  ```

- `checkToken(secret, token, action, now)` accepts the same token until it
  expires. Record `claims.nonce` until `claims.expiresAt` and reject repeats.

All four of `createChallenge`, `checkChallengeSolution`, `signToken` and
`checkToken` reject secrets shorter than 32 characters.

### Use cases

| Problem | Pattern |
|---|---|
| Signup abuse, multi-accounting, promo farming | `protect(window, { endpoint, action: "signup", linkedId: email })`, then check `velocity.distinctLinkedId` |
| Credential stuffing, account takeover | `identify({ action: "login", linkedId })`; step up when `searchEvents({ linkedId })` has never seen this `visitorId` |
| Checkout and payment fraud | `verifyToken(token, { action: "checkout" })`; route `tampering`, `vpn` or high `suspectScore` to 3-D Secure |
| Scraping and content theft | `bot-signal/edge` middleware with `action: "content"`; verified crawlers pass |
| Free-trial abuse, account sharing | one trial per `visitorId`; count distinct visitors per account |
| API and form spam | send the `protect()` token as a header; verify before doing work |

## Device intelligence (identification + Smart Signals)

A self-hosted alternative to commercial device-identification APIs: a
persistent `visitorId` per device, Smart Signals, velocity and a 0–100 suspect
score, computed on **your** server and stored in **your** database.

```ts
// browser
import { identify } from "bot-signal/browser";
const { visitorId, eventId } = await identify(window, { endpoint: "/api/identify" });
```

```ts
// server: app/api/identify/route.ts (Next.js), Hono, Bun, Deno… any Fetch runtime
import { createDeviceIntelligence, createIdentifyHandler } from "bot-signal/server";

const intel = createDeviceIntelligence({ salt: process.env.BOT_SIGNAL_SALT! });
export const POST = createIdentifyHandler(intel, { trustProxyHeader: "x-forwarded-for" });

// later, in your signup/login/checkout handler: decide on the server, never in the browser
const event = await intel.getEvent(eventIdFromClient);
if (!event || event.smartSignals.suspectScore >= 50) requireStepUp();
```

**How identification works.** The browser collects 18 components (canvas and
audio rendering, WebGL, fonts, math precision, screen, locale, hardware…)
and hashes the high-entropy ones. The server re-keys every component with
your secret `salt` (HMAC-SHA-256) and matches it against known visitors with
weighted similarity. A first-party token (localStorage + cookie) helps match
visits when the components also agree. After token deletion, enough shared
evidence can recover the same `visitorId`. Device changes can reduce confidence.

**Automatic frontend fingerprint**

```ts
import { getFrontendDeviceId } from "bot-signal/browser";
const deviceId = await getFrontendDeviceId(window);
```

The [live demo](https://okasi.github.io/bot-signal/#cross-browser) uses one
frontend `deviceId` derived from the normalized profile. This restores
`fp1_` IDs in place of the browser-dependent `detail1_` values in 2.0.39.
Visitor IDs and the server matching API are unchanged.

The ID hashes the site origin, OS family, time zone, sorted
screen dimensions and touch capability. On macOS it also uses the primary
language, date and number locales, calendar, numbering system, 12/24-hour
preference and a floating-point representation signal associated with CPU
architecture. Secondary languages are ignored on macOS.

On macOS and iOS the ID also includes eight WebGL 2 limits (texture size, vertex attributes,
renderbuffer size, draw buffers, samples, cube map size, uniform block size and
combined texture units) and six WebGPU limits (2D and 3D texture dimensions,
vertex attributes, color attachments, compute workgroup storage and invocations).
Missing, invalid or timed-out GPU readings omit the entire GPU set. Browsers with different GPU access
or limits can therefore disagree. The synchronous profile omits these GPU probes.

On iOS the profile uses a 32 CSS
pixel range for the shorter screen side instead of exact dimensions and
touch capability. iOS also includes the ordered language preferences, date
and number locales, calendar, numbering system and hour cycle. It uses short
date field order and separators, number grouping and decimal separators, and
the existing font availability digest. These inputs change iOS IDs on upgrade
from 2.0.44. Browser-specific font access or regional settings
can change the ID. Phones with identical profiles still share an ID.
Inspect the regional profile with `getFrontendDeviceProfile(window)`. Font and GPU readings are added separately.
Browsers can produce different IDs on one device, and identical configurations
can collide. Avoid using this ID for authentication, unique counts or blocking.

**Comparing scans**

`getFrontendDeviceId` skips the similarity probes. For similarity comparisons,
`collectFrontendFingerprint` accepts `payload.components` as a second argument
to reuse audio, canvas and WebGL readings from the same visit.

```ts
import { collectFrontendFingerprint, compareFrontendFingerprints } from "bot-signal/browser";

const first = await collectFrontendFingerprint(window);
// On a subsequent scan
const second = await collectFrontendFingerprint(window);
if (first && second) {
  const { similarity, comparableFamilies, changed, unavailable } =
    compareFrontendFingerprints(first, second);
}
```

Each scan returns `deviceId`
and per-signal SHA-256 digests scoped to the device profile. A missing base
profile returns `null`. The library sends and stores
nothing for this API. The demo retains the previous scan in memory for
**Identify again**. Offline audio uses no microphone or speaker.

| Family | Readings |
|---|---|
| Graphics | WebGPU vendor and architecture, sorted features, 14 limits, WebGL renderer and capabilities |
| Audio | Rendered compressed oscillator and biquad magnitude and phase at ten frequencies |
| Rendering | Canvas pixels and measured fonts |
| Display | Screen, media queries and touch support |
| Compute | Logical CPUs and memory, math and floating-point representation |
| Regional | Languages, Intl settings, date and number formatting |
| Media | Six audio and six video codec support checks |

The 20 signal digests are for similarity. The iOS and macOS profiles independently read language and regional settings. For matching device IDs,
the comparison averages the fraction of matching shared
readings in each family, giving each comparable family one vote. It ignores
unavailable readings. Similarity is `null` for different IDs or fewer
than three shared families. A score of 1 only means the shared evidence agrees.
Browser updates, privacy settings and different engines can change the result.
Do not use it as proof of identity or as an automatic blocking rule.

**Optional cross-browser grouping**

Enable this on the server that handles requests from all browsers.

```ts
const intel = createDeviceIntelligence({ salt, store, crossBrowserDeviceId: true });
const { event } = await intel.identify({ payload, request });
const { visitorId, deviceId, deviceConfidence } = event;
```

The Fetch handler and browser `identify()` and `protect()` results also include
`deviceId` and `deviceConfidence` when enabled. The default is off. Use the same
secret and shared store across requests. Custom stores must persist the optional
`VisitorRecord.deviceId` and `deviceLinkConfidence` fields and index both
`d1:` and `dn1:` keys.

A returning visitor keeps its group. For a new visitor, the engine looks for
a single group with matching platform, CPU count, screen dimensions, touch,
fonts, time zone and primary language. At least two of five supporting signals
must agree (Intl, language list, WebGL, math and media queries).
When no group qualifies, a weaker match requires a different browser seen
within 15 minutes on the same server-observed IP, with matching OS, platform,
full screen signature, touch, architecture, time zone and base language.
Supply only trusted client IPs. Shared networks increase false matches.
Missing required fields, no match or multiple qualifying groups yield a fresh ID.

`deviceConfidence` is zero for a fresh ID or a returning visitor whose primary
key changed. Otherwise it reports the fraction of supporting signals that agree,
capped by the original link strength. Network fallback links score at most 0.2.
These are heuristic scores, not calibrated probabilities. Similar machines can share an ID and privacy settings
can split one device across IDs. Avoid using it for authentication or as the
sole reason to block someone. Visitor matching, velocity and decisions are unchanged.

**Event fields**

| Field | Meaning |
|---|---|
| `visitorId`, `confidence` (0–1), `matchedBy` | `storage`, `fingerprint` or `new`; confidence drops when identical devices are indistinguishable |
| `smartSignals.bot` | `bad` / `good` (verified crawler) / `notDetected`, automation kind, server + client scores |
| `smartSignals.vpn`, `proxy`, `ipBlocklist`, `ipInfo` | Timezone mismatch, iCloud Private Relay, datacenter and abuse-listed IPs |
| `smartSignals.incognito`, `privacyBrowser`, `virtualMachine`, `tampering` | Client heuristics (Brave, Firefox resistFingerprinting, hypervisor GPUs, rewritten browser APIs) |
| `smartSignals.velocity` | 5 m / 1 h / 24 h counts: events, distinct IPs, countries, `linkedId`s per visitor; distinct visitors per IP |
| `smartSignals.highActivity`, `suspectScore` | Activity over `highActivityThreshold`; additive 0–100 risk score (`SUSPECT_SCORE_WEIGHTS`) |

**Server API:** `getEvent`, `searchEvents({ visitorId, ip, linkedId, since, limit })`,
`getVisitor`, `deleteVisitor` (erasure), `onEvent` (webhooks/queues),
`sealKey` (AES-256-GCM sealed results the browser can forward but cannot read
or alter; `unsealResult` on the receiving backend).

**Storage.** The default `MemoryVisitorStore` is for development and small single-process deployments. Restarting the process clears its history and replay protection. Engines sharing the same store serialize matching and visit updates.

| Store option | Default | What expires or gets evicted |
|---|---|---|
| `retentionMs` | 30 days | Events older than the window |
| `visitorRetentionMs` | Same as `retentionMs` | Visitor records and matching keys after inactivity |
| `maxEvents` | 100,000 | Oldest events first |
| `maxVisitors` | 100,000 | Least recently seen visitors first |

Pass a configured store to `createDeviceIntelligence({ salt, store })`. Cleanup happens on access. After visitor eviction a device can receive a new ID, even if its old events still exist. Event retention is independent. Use `deleteVisitor` to remove both. Replay keys remain until their own deadlines.

For multiple instances, implement the async `VisitorStore` interface with shared persistence. Coordinate concurrent visitor updates in your backend and implement `consumeOnce(key, expiresAt)` atomically.

**Edge runtimes.** `bot-signal/edge` exports the same `createDeviceIntelligence`
and `createIdentifyHandler`, built on WebCrypto with no Node built-ins. It
exports `aggregateServerSuspicionScore` and `DEFAULT_SERVER_THRESHOLD` for custom signal combinations. It scores requests with the portable `detectServerClient` (User-Agent, headers,
client hints, TLS hash you pass in) instead of the bundled GeoIP and IP lists;
pass your own `detectServer` to add them. All crypto APIs
(`identify`, `verifyChallenge`, `verifyToken`, `sealResult`, `unsealResult`,
`digestComponents`) are async on every runtime.

**Accuracy.** Matching has unit tests and has been checked in real browsers
(the same `visitorId` after clearing cookies and storage), but there is no
published benchmark yet. Measure on your own traffic before you enforce.

**Limits — read before enforcing.**

- Fingerprints are probabilistic. Identical hardware with identical setups
  (managed fleets, the same phone model) can share a fingerprint; the
  `confidence` field reports this. Use `visitorId` for risk and rate limits,
  not as proof of identity or for authentication.
- Anti-fingerprinting browsers (Brave, Tor, Firefox resistFingerprinting,
  Safari private windows) deliberately randomise components, so visitors
  there are often new on each session. They are flagged, not penalised much.
- Incognito detection is heuristic and changes as browsers update.
- Client-reported Smart Signals are advisory; authoritative ones come from
  the server (IP, TLS, headers). Only trust IP and TLS headers your own edge
  sets.
- **Privacy law.** Device fingerprinting processes personal data. In the EU,
  fraud prevention and security are commonly argued as legitimate interest,
  but consent requirements under ePrivacy vary by country and use case. Use
  identification for security, not ad tracking, document your basis, honour
  `deleteVisitor` requests and choose a retention period. The per-deployment
  salt keeps IDs unlinkable across sites by design.

## Signals

### Instant (weighted)

Each check contributes its weight to `suspicionScore`; `isLegitClient` is
`suspicionScore < scoreThreshold` (default 0.5). Every boolean flag is still on
the result for inspection, alongside `signals[]` with per-check weights.
Distinctive Playwright, Puppeteer, and ChromeDriver artifacts block on their
own. `isPlaywright` is set when Playwright-specific page artifacts are exposed.
A default Playwright-controlled Chromium session can instead show generic
automation markers; those results use `kind: "browser-automation"` and list
Playwright among the possible alternatives. A stealth setup that removes all
page-visible automation evidence cannot be attributed to Playwright reliably.
Generic legacy or embedded-runtime markers stay soft because ordinary
applications can reuse those global names.

| Flag | Weight | Triggers when |
|------|--------|---------------|
| `isWebDriver` | 1.0 | `navigator.webdriver === true` |
| `isPlaywright` | 1.0 | Playwright bindings, init scripts, or exposed-function source markers |
| `isPuppeteer` | 1.0 | Puppeteer bindings, evaluation artifacts, or `puppeteer_*` functions |
| `isChromeDriver` | 1.0 | Distinctive ChromeDriver or WebDriver cache artifacts |
| `isAutomationArtifacts` | 0.35 | Umbrella for framework, legacy automation, exposed-function, embedded-runtime, or document-attribute markers |
| `isSelenium` | 1.0 | Selenium document markers |
| `isPhantomJS` | 1.0 | PhantomJS-specific `callPhantom` or `_phantom` global present |
| `isNightmare` | 1.0 | Nightmare.js marker |
| `isDomAutomation` | 1.0 | Chrome DOM automation globals |
| `isHeadless` | 0.9 | WebDriver, Lightpanda UA, or a HeadlessChrome UA / appVersion / Client Hints brand |
| `isSuspiciousWebDriverDescriptor` | 0.9 | Patched/deleted `navigator.webdriver` |
| `isSuspiciousResolution` | 0.7 | Screen < 136×170 |
| `isUserAgentValid` | 0.7 | UA is malformed or contains a known bot, scripting, or automation token |
| `isSoftwareRenderer` | 0.6 | SwiftShader / llvmpipe WebGL |
| `isUserAgentDataMismatch` | 0.65 | UA version/mobile/platform conflicts with Client Hints |
| `isNativeFunctionTampered` | 0.8 | Native functions or Navigator getters were patched |
| `isNavigatorIdentityInconsistent` | 0.65 | UA conflicts with Navigator vendor/platform/product/touch claims |
| `isPluginArrayInconsistent` | 0.65 | Plugin/MIME arrays or entries have non-native prototypes |
| `isIframeInconsistent` | 0.8 | A fresh iframe hands back the page's own `window`/`navigator`, or disagrees about `navigator.webdriver` |
| `isErrorStackAutomation` | 0.85 | Error stack contains an automation source marker |
| `isEngineInconsistent` | 0.8 | `eval.toString().length` (33 in V8, 37 in SpiderMonkey/JSC) or SpiderMonkey-only globals contradict the browser the UA claims |
| `isGpuPlatformMismatch` | 0.6 | WebGL renderer names Direct3D off Windows, Metal off Apple, or Adreno/Mali/PowerVR Rogue outside Android, ChromeOS or Linux with ARM or touch indicators |
| `isMediaQueryInconsistent` | 0.5 | The CSS `resolution` query contradicts `devicePixelRatio` (2% tolerance for zoom and fractional scaling) |
| `isLanguageInconsistent` | 0.45 | `language` disagrees with `languages[0]` |
| `isPluginMimeTypeInconsistent` | 0.45 | Plugins and MIME types were patched inconsistently |
| `isScreenGeometryInconsistent` | 0.45 | `availWidth`/`availHeight` exceed the screen, or an impossible colour depth |
| `isTimezoneInconsistent` | 0.5 | The IANA zone `Intl` resolves contradicts the UTC offset `Date` reports |
| `isMissingProprietaryCodecs` | 0.4 | Chromium build with no H.264 (unbranded automation image, not Google Chrome) |
| `isMissingGreaseBrand` | 0.4 | Client Hints brands omit the GREASE entry every Chromium build injects |
| `isCanvasNoiseInjected` | 0.35 | Two identical canvas renders read back different **pixels** |
| `isMissingChromeObject` | 0.35 | Chromium without `window.chrome` (in-app browsers) |
| `isWebGLSupported` | 0.35 | No WebGL context (GPU-less VMs, headless Chromium 139+) |
| `isSuspiciousWindowDimensions` | 0.3 | Zero outer size, or no browser chrome + origin placement (F11 fullscreen) |
| `isModern` | 0.3 | Below Chrome 121 / Firefox 128 / Safari 16.4 |
| `isEmptyPlugins` | 0.25 | Zero plugins on **desktop** Chromium |
| `isSuspiciousHardware` | 0.3 | `deviceMemory` off the power-of-two grid, or an impossible CPU count |
| `isZeroConnectionRtt` | 0.2 | Zero Network Information RTT outside Android |
| `isDefaultAutomationViewport` | 0.2 | 800×600 or 1280×720 screen/viewport default |
| `hasSparseCanvasNoise` | 0.25 | Repeated reads of a solid fill show the same scattered one-step changes. Privacy tools can do this too. |
| `isCanvasTampered` | 0.2 | Deterministic canvas pixel moves more than ±8 per channel on readback |
| `isShaderF16Supported` | 0.3 | Async — missing WebGPU `shader-f16` on Chromium |
| `isCdpDetected` | 0.25 | Async — CDP serialized an `Error` object (deduplicated with worker CDP) |
| `isNotificationPermissionInconsistent` | 0.55 | Async — Notification and Permissions states contradict |
| `isHighEntropyUserAgentDataMismatch` | 0.65 | Async — high-entropy UA-CH conflicts with the UA |
| `isWorkerInconsistent` | 0.8 | Async — the worker realm names a different operating system than the page |
| `isWebDriverInWorker` | 0.9 | Async — a non-standard worker `navigator.webdriver === true` exposure |
| `isWorkerWebGLInconsistent` | 0.35 | Async — non-empty unmasked WebGL vendor/renderer values disagree between page and worker |
| `isCdpDetectedInWorker` | 0.25 | Async — CDP serialized an `Error` in a worker (deduplicated with page CDP) |
| `isMissingMediaDevices` | 0.3 | Async — desktop Chromium enumerated no audio or video devices |
| `isVoiceListInconsistent` | 0.35 | Async — installed speech voices contradict the claimed platform or browser brand |

**Browser fingerprint protection is not automation.** Protection rewrites
Navigator values per realm by design — Opera 133 reports 2 cores and a
normalised locale to the page while its workers report the machine's real 10 —
so the cross-realm checks are deliberately split by how reachable each realm
is:

- `isWorkerInconsistent` compares one thing: whether the two realms name a
  different **operating system**. Everything softer turned out to be something
  a stock browser does — protection normalises the locale in the document but
  not in a worker, and User-Agent reduction and per-site compatibility
  overrides change the browser version in the document only. Locale, raw
  strings, browser version, and `hardwareConcurrency` are all left out.
- `isWebDriverInWorker` is FPScanner-inspired and fires only if a non-standard
  worker property exposes the definitive boolean value `true`; WebDriver does
  not normally define this property on `WorkerNavigator`. Missing worker
  support or an absent worker property returns `null`.
- `isWorkerWebGLInconsistent` compares the unmasked vendor and renderer only
  when both realms expose complete values. Missing OffscreenCanvas, WebGL, or
  debug-renderer data returns `null` and contributes no suspicion. It remains
  a soft corroborating signal because privacy tooling can rewrite only the page.
- `isIframeInconsistent` compares no Navigator values, because an
  `about:blank` frame is the realm every content script reaches — ad blockers,
  privacy tools, and the extensions Chromium forks ship built in all inject
  there. It fires only when the frame hands back the page's own `window` or
  `navigator`, or when the realms disagree about `navigator.webdriver`. Neither
  is reachable by injected code. A missing `window.chrome` inside a fresh frame
  is ignored entirely, since Chromium forks and Electron do that legitimately.

For the same reason `isMediaQueryInconsistent` compares only `resolution`
against `devicePixelRatio` — Opera reports `screen.colorDepth` 24 on a 10-bit
display, so no mapping onto the CSS `color` query survives contact with a stock
browser — and `isCanvasTampered` allows ±8 per channel, clearing both
colour-managed readback and injected per-origin noise.

`isCanvasNoiseInjected` is the complement to that tolerance: instead of asking
what a pixel is, it asks whether the same render answers twice the same way.
Fingerprint protection that ships in a browser seeds its noise per session and
per origin, so it stays self-consistent; only a spoofer that re-randomises on
every call disagrees with itself. It compares **pixels**, never `toDataURL()`:
PNG encoding is not byte-stable, and identical pixels were measured producing
different encodings on the same Chromium build depending on the page's origin.

Signals weighted below the 0.5 threshold are soft: individually they flag but
don't block, so common false-positive cases (in-app browsers, kiosk fullscreen,
VMs) pass unless they stack. `isEmptyPlugins` is skipped entirely on mobile
Chrome, which legitimately reports no plugins. The Chromium-only CDP probes
use medium confidence and contribute at most one 0.25 signal when either or
both trigger, because an open DevTools session can also serialize the
diagnostic objects.

### Behavioral (weighted)

| ID | Weight | Confidence | Description |
|----|--------|------------|-------------|
| `no-mouse-activity` | 0.20 | low | Pointer clicks with zero mouse/touch events |
| `click-without-mouse-movement` | 0.35 | high | Click with no mouse or touch activity in the prior 2s |
| `linear-mouse-movement` | 0.25 | medium | Straight path, uniform speed |
| `zero-mouse-movement-deltas` | 0.30 | medium | More than 50 mouse events all report zero `movementX`/`movementY` |
| `cdp-input-coordinate-leak` | 0.20 | low | Two distinct trusted pointer positions have identical page/screen coordinates; a soft CDP hint because ordinary window/scroll geometry can collide |
| `teleport-mouse` | 0.40 | high | Implausible cursor jumps between closely-spaced events |
| `linear-touch-movement` | 0.25 | medium | Swipe path is straight with uniform speed |
| `teleport-touch` | 0.40 | high | Contact point jumps implausibly mid-gesture |
| `linear-tap-rhythm` | 0.30 | medium | Robotic or superhuman tap intervals |
| `linear-scroll` | 0.30 | medium | Uniform scroll deltas/timing |
| `linear-typing` | 0.35 | high | Robotic or superhuman intervals (key auto-repeat excluded) |
| `synthetic-events` | 0.50 | high | `isTrusted === false` |

Touch devices are scored, not just tolerated: swipe paths and tap rhythm go
through the same linearity and teleport heuristics as mouse movement, so a
phone or tablet is analysed rather than waved through. Each new contact starts
a fresh gesture, so lifting a finger and landing elsewhere never reads as a
jump, and multi-finger activity (pinch, rotate) is recorded but excluded from
gesture analysis, since interleaved contacts would look like one point
teleporting between fingers.

Touch taps, keyboard-activated clicks (`detail === 0`), and cursor re-entry
after leaving the window are recognized and never counted against the user.

Mouse and touch linearity checks still measure path deviation when a trace
returns to its starting point. Closing a loop does not by itself make the path
linear; collinear out-and-back movement is evaluated with the usual tolerance.

The exact numeric thresholds inside the heuristics (linearity CV cutoffs,
distance/time teleport rules, etc.) are tuned constants. They are not
currently exposed as options in order to keep the public API small and
predictable. See source for the documented constants if you need to fork
the logic.

### Server (weighted)

| ID | Weight | Confidence | Description |
|----|--------|------------|-------------|
| `scripting-user-agent` | 0.75 | medium | UA claims curl/Python/Go/Java |
| `bot-user-agent` | 0.90 | high | UA claims a conservative known bot, HTTP client (Wget, Node, undici, Deno, axios, Scrapy, libwww-perl), or automation product token |
| `missing-user-agent` | 0.60 | medium | `userAgent` was passed but is empty. Leaving the property out means "not collected" and is not flagged |
| `crawler-identity-spoofed` | 0.95 | high | Trusted Web Bot Auth, FCrDNS/CIDR, or equivalent verification rejected a crawler claim |
| `client-hints-mismatch` | 0.65 | high | Chromium UA version conflicts with `sec-ch-ua` |
| `missing-client-hints` | 0.30 | medium | Chrome 89+ UA without `sec-ch-ua` when `isHttps` is true. WebViews and worker script requests are exempt |
| `client-user-agent-mismatch` | 0.80 | high | HTTP UA conflicts with `navigator.userAgent` from a client beacon |
| `client-language-mismatch` | 0.45 | medium | Accept-Language conflicts with Navigator languages |
| `client-platform-mismatch` | 0.55 | high | UA OS conflicts with Navigator or UA-CH platform |
| `client-hints-mobile-mismatch` | 0.55 | high | `sec-ch-ua-mobile` conflicts with the UA |
| `missing-browser-headers` | 0.35 | medium | Browser UA lacks Fetch Metadata headers (opt-in) |
| `timezone-mismatch` | 0.45 | high | Client TZ ≠ GeoIP TZ (sub-threshold: VPNs/travelers don't block alone) |
| `known-suspicious-tls` | 0.55 | high / entry confidence | JA3/JA4 matches a caller-supplied suspicious value |
| `tls-user-agent-mismatch` | 0.50 | entry confidence | JA3/JA4 family conflicts with User-Agent |
| `missing-tls-fingerprint` | 0.25 | medium | Browser UA without a TLS fingerprint |
| `accept-language-geo-mismatch` | 0.20 | low | No acceptable Accept-Language country matches GeoIP (region-less, numeric-region, and q=0-only headers pass) |
| `datacenter-browser-mismatch` | 0.35 | medium | Datacenter IP + browser UA |
| `abuse-listed-ip` | 0.60 | high | AbuseIPDB 30-day blocklist |
| `icloud-private-relay` | 0.15 | low | iCloud Private Relay egress |

`crawlerVerificationStatus` must come from infrastructure you trust, just like
`tlsFingerprint`; never copy it from a client-supplied header. Only `spoofed`
triggers `crawler-identity-spoofed`. `verified` does not whitelist a crawler—the
separate `bot-user-agent` signal still reports that the client is a bot so the
host application can apply its own verified-bot policy. Even without a
recognized UA, `verified` sets `automation.isAutomated` while remaining
score-neutral. Use `spoofed` only for a conclusive known-identity mismatch;
ambiguous authentication errors must be `unverified`.

**Bundled IP data:** `data/datacenter_asn_ranges.csv` contains IPv4 and IPv6
ranges for selected cloud and hosting networks, refreshed three times a week from IPtoASN
(public domain, PDDL 1.0). These take precedence over `data/datacenter_ip_ranges.csv`,
the archived ipcat IPv4 snapshot retained for additional providers. The selection
is not exhaustive. A hosting match is a signal, not proof of automation.

The other lists are `data/abuse_ip_db_30d_ips.csv` (AbuseIPDB) and
`data/icloud_private_relay_ip_ranges.csv` (Apple, IPv4 + IPv6).

Lists are parsed once into sorted intervals (~0.5s, lazily on first `clientIp`
check); each lookup is then a binary search (~1µs). IPv4-mapped IPv6 input
(`::ffff:1.2.3.4`) normalizes to IPv4 before matching. Call `preloadIpLists()`
once at boot to move that one-off parse cost out of the first request.

> **Note on caching:** `getIpListChecker` uses a module-level cache. In
> environments that load both ESM and CJS versions of the package you may
> observe separate caches. This is harmless for the vast majority of use cases.

> **IPv6 note:** `datacenter-browser-mismatch` works with IPv6 hosting ranges.
> The bundled GeoIP database is IPv4-only. Pass `ipTimezone` and `ipCountry`
> from an IPv6-capable source for `timezone-mismatch` and
> `accept-language-geo-mismatch` on IPv6 clients.

### Reference checker coverage

The referenced public checker pages and open-source detectors/tools were
audited against the library. `bot-signal` implements reusable passive signals and cross-layer
contradictions; it deliberately does not turn every fingerprint value or
browser feature absence into bot evidence.

| Checker | Coverage in `bot-signal` | Boundary |
|---------|--------------------------|----------|
| [Sannysoft Antibot](https://bot.sannysoft.com/) | UA/WebDriver/getter, Chrome object, permissions, plugins/MIME/languages, iframe realm/WebDriver consistency, Selenium/PhantomJS/Sequentum globals and document attributes | Generic `window.phantom` is omitted because the Phantom wallet uses it; alert timing, broken-image pixels, battery, codecs, iframe Chrome state, and detailed WebGL expectations are intrusive or high-noise |
| [Incolumitas Bot Detection](https://bot.incolumitas.com/) | Header-vs-JS UA/language, native getter and plugin integrity, worker consistency, RTT, behavior, IP/TLS/timezone/datacenter signals | Its server challenge classifiers and network latency/open-port tests require site-owned infrastructure |
| [Rebrowser Bot Detector](https://bot-detector.rebrowser.net/) | CDP serialization, Playwright/Puppeteer globals, exposed bindings and init scripts, WebDriver getter, default viewport, automation-specific stack URLs | Treating any own Navigator property as automation, CSP bypass, main-world hooks, honeypot access, live stable-version comparison, and requiring Google Chrome branding/high-entropy data (which rejects legitimate unbranded Chromium) are intentionally omitted |
| [Pixelscan Bot Check](https://pixelscan.net/bot-check) | WebDriver/CDP, Selenium/ChromeDriver, Electron/Phantom/Awesomium/CEF/FMiner/Geb/Phantomas-style artifacts, headless UA, native tampering, unusual environment combinations | Pixelscan's private “advanced” model is not published |
| [Scrapfly Automation Detector](https://scrapfly.io/web-scraping-tools/automation-detector) | All stable passive categories: WebDriver, UA, plugins/MIME/languages, native functions/descriptors, Selenium/ChromeDriver/Phantom artifacts, permissions | `chrome.runtime` is intentionally not required: it is an extension API and is absent on ordinary pages |
| [DeviceAndBrowserInfo](https://deviceandbrowserinfo.com/are_you_a_bot) | Main/iframe WebDriver consistency, worker WebDriver/OS/WebGL consistency, automation globals, bot UA, WebGL availability/software GPU, WebGPU feature, hardware/default-screen, CDP, high-entropy UA-CH, canvas and behavior | The iframe `self.get` hook is omitted because extensions can define it; population-based GPU, timing, and shader-backend expectations remain version-dependent; distinctive globals are checked once rather than re-polled every ~200ms |
| [APIVoid Bot Detection](https://www.apivoid.com/tools/bot-detection-test/) | Screen/zero-window, scripting/headless/bot UA, Navigator identity/platform/touch consistency, WebDriver, hardware, plugins, permissions, WebGL availability/software GPU, canvas, automation properties | Cookie availability, WebRTC-vs-public-IP comparison, Web Audio, SpeechSynthesis, Bluetooth, font/media capabilities, and engine/version baselines are not scored as standalone bot signals |
| [Fingerprint Web Scraping Prevention](https://demo.fingerprint.com/web-scraping) | Public BotD-style UA, runtime, document, plugin, permission, WebGL, window, and distinctive-property categories | The commercial Web Scraping Smart Signal is a proprietary server model and cannot be reproduced locally |
| [FingerprintJS BotD](https://github.com/fingerprintjs/BotD) | Its open-source UA, engine, runtime, document, permission, plugin, WebGL, and window detectors map to instant signals | Generic Node-style `emit`/`spawn` globals are omitted because ordinary applications can expose them |
| [FPScanner](https://fpscanner.com/) | WebDriver/descriptors, Selenium/Playwright/CDP, screen/hardware, engine/platform/GPU contradictions, iframe WebDriver, worker WebDriver/OS, and the soft worker/page WebGL comparison | UTC timezone, high core counts, iframe platform strings, and other raw cross-realm differences are too common on legitimate privacy-protected or virtualized browsers |
| [Brotector](https://ttlns.github.io/brotector/) | Playwright/ChromeDriver globals, CDP serialization, untrusted input, and a low-weight trusted CDP Input page/screen-coordinate hint | Empty high-entropy UA-CH can be caused by policy/privacy withholding; mobile touch-coordinate equality is noisy, while debugger stalls, popup crashes, PDF styling, and function hooks are intrusive |
| [HMaker Selenium Detector](https://hmaker.github.io/selenium-detector/) | Named Selenium/ChromeDriver artifacts plus descriptor-only detection of renamed Array/Promise/Symbol aliases and the exact element-cache prototype | Renamed aliases are checked in the main realm only; active query-selector call-stack hooks and execute/async token challenges are not installed into application code |
| [FCaptcha](https://webdecoy.com/product/fcaptcha-demo/) | Existing synthetic-event, movement-delta, teleport, scroll, typing, tap, and touch-gesture signals overlap with its passive behavior model | Key dwell/rollover, coalesced-pointer and delta coherence, micro-motion, touch force/radius, sensor entropy, paste/fill, form cadence, and proof-of-work need broader form-specific collection or challenge infrastructure |
| [InfoSimples Detect Headless](https://infosimples.github.io/detect-headless/) | UA/appVersion, WebDriver, Chrome object, permissions, plugin/MIME prototypes, languages, window size, RTT, CDP, and zero mouse movement deltas | Blocking `alert()` timing and broken-image probes are intrusive/obsolete and are not run |
| [Intoli Headless Chrome Test](https://intoli.com/blog/not-possible-to-block-chrome-headless/chrome-headless-test.html) | UA, WebDriver, Chrome object, permissions, plugins, languages | Covered by the instant and async result fields above |
| [CreepJS Fingerprint Checker](https://creepjs.org/checker) | Relevant lie/tamper and cross-realm consistency categories map to native, canvas, UA/platform, WebGL/WebGPU, timezone, language, and worker signals | Its raw rendering/device/media/font values are fingerprint inputs, not bot detections |
| [BrowserLeaks JavaScript](https://browserleaks.com/javascript) | Relevant Navigator/screen/language/timezone/CPU/plugin contradictions are covered | The page is a JavaScript capability/fingerprint viewer and does not publish a bot verdict |
| [BrowserScan](https://www.browserscan.net/) | UA/OS/client-hint, webdriver, screen/touch/memory, canvas, WebGL availability/software GPU, WebGPU feature, timezone/language, IP/blocklist/TLS/JA3/JA4 categories | Detailed GPU “correctness” needs BrowserScan's private population and browser-version baselines |
| [Scrapfly Browser Fingerprint](https://scrapfly.io/web-scraping-tools/browser-fingerprint) | Consistency signals cover screen, canvas, GPU availability, Navigator, UA-CH, MIME, permissions, timezone, and language | Server-profile population matching plus audio/fonts/codecs/DRM/voices are fingerprint inputs, not direct local automation evidence |
| [BrowserAudit](https://browseraudit.com/) | No BrowserAudit security-conformance assertions are executed | BrowserAudit is a standards/security suite, not a bot detector; its 400+ assertions are out of scope for bot scoring |
| [tls.peet.ws](https://tls.peet.ws/) / [fpcheck](https://github.com/North-web-dev/fpcheck) | Their JA3/JA4 portions map to caller-supplied fingerprints, family-labelled profiles, and UA-family mismatch | JA4H, Akamai HTTP/2 settings/order, and raw header-order profiles are not accepted or hardcoded because browser versions and intermediaries change them; callers can enforce trusted edge profiles separately |
| [CrawlerDetect](https://crawlerdetect.io/) | Conservative bot/crawler UA tokens are detected in both browser and server layers | A broad self-declared-UA corpus is neither proof of automation nor verified crawler identity, so it is not imported wholesale |
| [Cloudflare Web Bot Auth test](https://crawltest.com/cdn-cgi/web-bot-auth) | Cryptographic verification is performed at the edge; a successful trusted verdict can feed `crawlerVerificationStatus: "verified"` | This package does not verify HTTP Message Signatures locally; Cloudflare 401 conflates unknown keys with signature failure, so 400/401/non-200 responses must remain `unverified`, not `spoofed` |
| [Google crawler verification](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) / [Bingbot verification](https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26) | A trusted Google/Bing FCrDNS result, or a Google published-IP-range result, can feed `crawlerVerificationStatus`; conclusive spoofing adds a high-confidence signal | DNS verification and Google range refresh belong in infrastructure with caching; lookup failures must remain `unverified`, and Bing ranges must not be hardcoded |
| [VexTrio Fingerprint Analyzer](https://github.com/HackingLZ/fingerprint_js) — the [threat actor's own script](https://gi7w0rm.medium.com/vextrios-browser-fingerprinting-aeb721be6e30), plus 2022–2025 extensions | Language/screen/platform/`oscpu`/`productSub`/ETSL/WebGL-vendor contradictions, automation globals, permission anomalies, GREASE brands, Intl-vs-`Date` timezone, deviceMemory grid, Apple/Google speech voices | `AudioContext.sampleRate`, `pdfViewerEnabled`, `document.hasFocus()`, and macOS `screen.availTop` are rejected: Bluetooth audio, a user setting, a background tab, and a secondary display each move them on real hardware |
| [rebrowser-patches](https://github.com/rebrowser/rebrowser-patches) | Each leak it patches is a detection vector — `Runtime.Enable` CDP serialization, `pptr:` source URLs, utility-world names, exposed bindings — and all are already scored | The patches themselves are evasion tooling; the value here is the enumeration of what leaks, not the fixes |
| [CloakBrowser](https://github.com/CloakHQ/CloakBrowser) | Its 71 source-level spoofing patches read backwards as a detection map: canvas/audio/WebGL noise seeds, screen and hardware overrides, timezone/locale, and the dedicated Windows speech-voice tables that motivated `isVoiceListInconsistent` | Font metrics, storage quota, and WebRTC ICE candidates are fingerprint inputs or need infrastructure, and are not scored locally |
| [niespodd/browser-fingerprinting](https://github.com/niespodd/browser-fingerprinting) | Survey of anti-bot vendors and stealth tooling; confirms canvas/audio override detection and cross-realm inconsistency as the durable signal classes | p0f TCP-stack OS matching and font-rendering-backend leaks are edge/infrastructure concerns, not browser-side checks |
| [azerpas/detect-headless](https://github.com/azerpas/detect-headless) | Compiles the Akamai/DataDome property probes — automation globals, `window.chrome`, WebRTC presence, screen/window geometry, ChromeDriver `cdc_` keys | Bare capability presence (`XDomainRequest`, `DeviceMotionEvent`, `emit`, `spawn`) is not bot evidence on its own |
| [paulirish/headless-cat-n-mouse](https://github.com/paulirish/headless-cat-n-mouse) / [infosimples/detect-headless](https://github.com/infosimples/detect-headless) | The detection-vs-evasion pairs it tracks are covered by the headless UA, `window.chrome`, permission, plugin, and RTT signals | Already reflected in the InfoSimples row above |

Challenge-only tests belong in the host application because they require a
nonce, CSP policy, instrumented main world, network endpoint, or historical
population baseline. Optional capability absence is omitted or kept soft to
avoid blocking privacy-hardened browsers, assistive environments, VMs, and
legitimate embedded browsers.

---

## API

Use the entry point for your runtime. Browser bundlers resolve the root import to the browser build.

```ts
// Browser (also available from the root import)
import {
  isHuman,
  isHumanAsync,
  detectInstantClient,
  detectInstantClientAsync,
  buildInstantSignals,
  createBehavioralClientDetector,
  analyzeBehavioralSamples,
  isAutomationArtifacts,
  isSoftwareRenderer,
  collectDeviceSignals, identify, protect, solveChallenge,
  VERSION,
} from "bot-signal/browser";

// Server (also available from the root import in Node)
import {
  detectServerClient,
  detectServerClientAsync,
  enrichServerContext,
  lookupClientIpGeo,
  createIpListChecker,
  preloadIpLists,
  parseIp,
  isTimezoneMismatch,
  isTlsUserAgentMismatch,
  isValidJa3Hash,
  KNOWN_SUSPICIOUS_TLS_FINGERPRINTS,
  contextFromHeaders,
  createDeviceIntelligence, createIdentifyHandler, MemoryVisitorStore,
  createVisitPass,
  decide, resolvePolicy, DEFAULT_POLICIES, sealResult, unsealResult,
  VERSION as serverVersion,
} from "bot-signal/server";
```

### Server options

```ts
detectServerClientAsync(context, {
  dataDir: "./custom-data",
  lookupGeo: true,
  checkIpLists: true,
  timezoneToleranceMinutes: 60,
  scoreThreshold: 0.5,
  requireTlsFingerprint: false,
  requireBrowserHeaders: false,
  suspiciousTlsFingerprints: [],
  suspiciousTlsFingerprintEntries: [
    {
      id: "trusted-curl-ja3",
      label: "Trusted curl JA3",
      fingerprintType: "ja3", // optional; defaults to ja3
      hash: "e7d705a3286e19ea42f587b344ee6865",
      families: ["curl"],
      confidence: "high",
    },
  ],
});
```

For JA4, set `tlsFingerprintType: "ja4"` on the request context as well as
`fingerprintType: "ja4"` on the structured entry; the context defaults to JA3.

### Behavioral options

```ts
createBehavioralClientDetector({
  context: window,
  minObservationMs: 3_000,
  scoreThreshold: 0.55,
  pollIntervalMs: 1_000,
  sampleWindowMs: 60_000, // retain only recent samples (Infinity = keep all)
  onUpdate: (result) => {},
});
```

A long-lived detector (`start()` without `stop()`) keeps only the last
`sampleWindowMs` of events, so memory stays bounded. `observe()` rejects if an
observation is already in progress.

---

## Examples

### Defense in depth

```ts
if (!isHuman(window)) block();

fetch("/api/beacon", {
  headers: { "X-Timezone": Intl.DateTimeFormat().resolvedOptions().timeZone },
});

const behavioral = await createBehavioralClientDetector({ context: window }).observe(10_000);
if (!behavioral.isLegitClient) challenge();

const server = await detectServerClientAsync({ clientIp: req.ip /* ... */ });
if (!server.isLegitClient) return res.status(403).end();
```

### Express middleware

```ts
import { contextFromHeaders, detectServerClientAsync } from "bot-signal";

app.use(async (req, res, next) => {
  const result = await detectServerClientAsync({
    ...contextFromHeaders(req.headers),
    clientIp: req.ip,
    clientTimezone: req.headers["x-timezone"],
    tlsFingerprint: req.headers["x-ja3-hash"],
  });

  if (!result.isLegitClient) {
    return res.status(403).json({ signals: result.signals });
  }
  next();
});
```

### Next.js client guard

```tsx
"use client";
import { useEffect } from "react";
import { isHuman } from "bot-signal";

export function BotGuard({ children }) {
  useEffect(() => {
    if (!isHuman(window)) {
      window.location.href = "/blocked";
    }
  }, []);
  return children;
}
```

---

## FAQ

**Can client-side checks be bypassed?**  
Yes. Use instant + behavioral for friction; server detection for authoritative decisions.

**False positives?**  
Every layer is weighted, so ambiguous single signals (in-app browsers, F11
fullscreen, GPU-less VMs, VPN timezone mismatches) flag but don't block on their
own — they only cross the threshold in combination. Tune `scoreThreshold` per
layer to trade friction for coverage.

**How often is IP data updated?**
The lists are checked on Mondays, Wednesdays, and Fridays at 04:00 UTC. Changes trigger an npm patch
release. Upgrade `bot-signal` to pick up the new lists, or run `npm run update:ip-data`
in a local checkout.

**Works without bundlers?**
Yes — ESM + CJS + types, plus a global IIFE build on unpkg/jsdelivr (`BotSignal.*`).

**Why does headless Chrome fail the WebGL check?**
Chromium 139+ removed the software WebGL fallback, so GPU-less headless
sessions expose no WebGL at all — which is exactly what `isWebGLSupported`
flags. Real desktop browsers with working GPUs pass.

**Can you identify Patchright with certainty?**
No client-side library can reliably prove the controller package after a
stealth driver removes its unique leaks. The test suite verifies that
page-owned JavaScript classifies the default headless Chromium launched by
Patchright as generic `browser-automation`; the triggering `HeadlessChrome`
marker is not Patchright-specific. Combine instant, behavioral, TLS/header,
IP, and rate-limit signals for enforcement instead of blocking on a framework
label alone.

---

## Development

```bash
git clone https://github.com/okasi/bot-signal.git
cd bot-signal
npm install
npx patchright install chromium   # once, for browser tests
npx playwright install chromium  # once, for actual Playwright tests
npm test                          # unit tests
npm run test:coverage             # unit tests + 100% coverage gate
npm run test:patchright           # real Chromium via patchright
npm run test:cloakbrowser         # optional local CloakBrowser regression test (needs a display)
npm run test:playwright           # actual Playwright, headed + headless Chromium
npm run build
npm run lint:package              # publint + Are The Types Wrong
npm run lint:deadcode             # Knip checks unused files, exports and dependencies
npm run check                     # typecheck + Knip + coverage + both browser suites + build + package lint
npm run build:site                # generate the GitHub Pages artifact in .pages/
```

The optional CloakBrowser test runs the npm wrapper in headed and headless
modes against two local origins. Use a configured CloakBrowser installation
or set `CLOAKBROWSER_BINARY_PATH` to an existing supported executable.
The wrapper's current browser download requires a license key.

On macOS, `cloakbrowser@0.8.1` with Chromium 145 produced stable sparse
canvas edits and inconsistent speech voices. Together they score 0.5125.
Use `detectInstantClientAsync()` or `isHumanAsync()` for this combination.
The synchronous check alone can miss it. The demo on page load and
`collectDeviceSignals()` follow up with async checks when sparse edits
occur below threshold. Attribution stays low confidence under
`browser-automation` with possible CloakBrowser in the evidence. Other
profiles and versions can produce different results.

The Playwright suite runs detection in ordinary page scripts and verifies
`isHuman()` and `isHumanAsync()` return `false` for stock headed and headless
Chromium. A real exposed binding verifies `isPlaywright` and exact attribution.
Headed tests need a display; on Linux without one, use
`xvfb-run -a npm run test:playwright`.
CI also runs this suite on Windows. The demo's **Copy detection details** button
copies the library version, browser identity, and current result for reporting
false negatives; share it together with your automation launch configuration.

Live demo: https://okasi.github.io/bot-signal/ (deployed from `.pages/` after a successful release from `main`).

**GitHub Pages setup (one time):** Settings → Pages → Build and deployment → **GitHub Actions**.

### Publish to npm

Push tested changes to `main`. GitHub Actions bumps the patch version, tests the package, creates the release commit and tag, and publishes through npm Trusted Publishing. Changed IP lists trigger the same release process on Mondays, Wednesdays, and Fridays at 04:00 UTC. Verify the published version with `npm view bot-signal version`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development and pull request checks,
[SECURITY.md](SECURITY.md) for private vulnerability reporting, and [AGENTS.md](AGENTS.md)
for architecture guidance.

## License

[MIT](LICENSE) © [okasi](https://github.com/okasi)

---

<div align="center">

**If this saved you time, consider starring the repo.**

[![GitHub stars](https://img.shields.io/github/stars/okasi/bot-signal?style=social)](https://github.com/okasi/bot-signal)

</div>
