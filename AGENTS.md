# AGENTS.md

Guidance for AI agents and contributors working on the **bot-signal** package (npm name: `bot-signal`, GitHub: okasi/bot-signal). It exports `isHuman()` etc. as the simple entry points plus full detection APIs.

## Project overview

TypeScript npm library with three detection layers:

| Layer | Entry point | Location |
|-------|-------------|----------|
| Instant (browser) | `detectInstantClient` | `src/detectInstantClient.ts`, `src/checks.ts`, `src/asyncChecks.ts`, `src/webgpu.ts` |
| Behavioral (browser) | `createBehavioralClientDetector` | `src/behavioral/` |
| Server (Node) | `detectServerClientAsync` | `src/server/` |
| Identification + protect (browser) | `collectDeviceSignals`, `identify`, `protect`, `solveChallenge` | `src/identification/` |
| Identification engine (any runtime) | `createDeviceIntelligence`, `createIdentifyHandler`, `decide`, challenges, tokens | `src/engine/` |
| Node wrapper | `createDeviceIntelligence` defaulting to `detectServerClientAsync` | `src/server/deviceIntelligence.ts` |

`src/automation.ts` contains the shared best-effort attribution result types.
Instant and server results expose `automation` (`kind`, confidence, evidence,
and alternatives); stealth framework names are probabilistic, not definitive.
`src/userAgent.ts` contains shared scripting-client and conservative
bot/HTTP-client/automation User-Agent token parsing.

Entry points: `src/index.ts` (full API), `src/browser.ts` (browser-only),
`src/server.ts` (server-only, Node), `src/edge.ts` (engine + portable
`detectServerClient`, WebCrypto only), `src/challenge.ts` (puzzle and visit
passes only, both sides, WebCrypto only). The package.json `exports` map routes the root
import to the browser build under the `browser` condition so browser bundlers
never see `node:fs`. `src/version.ts` provides `VERSION`. Build output: `dist/` (tsup — ESM + CJS + IIFE
`browser.global.js` for CDNs).

## Repository layout

```
src/
  index.ts                    # root entry (full API)
  browser.ts                  # browser entry (instant + behavioral)
  server.ts                   # server entry (server detection only)
  automation.ts               # shared automation attribution types/helper
  userAgent.ts                # shared scripting/bot/HTTP-client/automation UA parser
  detectInstantClient.ts      # instant detection entry
  checks.ts                   # high-value browser checks
  asyncChecks.ts              # CDP, permissions, UA-CH, media devices, worker WebDriver/OS/WebGL checks
  webgpu.ts                   # shader-f16 + isChromiumBrowser
  behavioral/
    analysis.ts               # mouse/touch/CDP-input/scroll/typing heuristics
    scoring.ts                # weighted score aggregation
    index.ts                  # detector (DOM event listener lifecycle)
    types.ts
  server/
    geoip.ts                  # doc999tor-fast-geoip wrapper
    ipLists.ts                # parseIp + interval matching (IPv4/IPv6, binary search)
    enrich.ts                 # auto-fill context from clientIp
    analysis.ts               # request contradictions + trusted crawler-verification verdict
    scoring.ts                # detectServerClient(Async)
    headers.ts                # contextFromHeaders (no IP, TLS or crawler verdict: those need trusted infrastructure)
    tls.ts                    # JA3 blocklist + UA mismatch
    timezone.ts               # TZ offset + accept-language checks
    types.ts
  challenge.ts                # challenge entry (puzzle + visit passes, no detection code)
  edge.ts                     # edge entry (engine + portable request scoring, no Node built-ins)
  identification/             # browser: components (canvas/audio/webgl/fonts…), smart signals, identify() / protect() client
    frontendFingerprint.ts    # optional browser-only evidence and similarity, separate from the device payload and server scoring
    frontendDeviceId.ts       # stateless origin-scoped profile for the live demo, independent of server IDs
    hash.ts                   # isomorphic hash64 for in-page component hashing
    sha256.ts                 # pure-JS SHA-256 + leadingZeroBits (shared by solver and verifier)
    challenge.ts              # solveChallenge: Web Worker proof-of-work, batched main-thread fallback
  engine/                     # identification engine, WebCrypto only: payload validation, HMAC digests + fuzzy matching,
                              # visitPass.ts (pass without identity), store (consumeOnce), velocity, suspect score, decide/policies, challenges, tokens, sealing, Fetch handler
  server/scoreCore.ts         # sync detectServerClient (no GeoIP/IP-list imports; safe for edge)
  server/scoring.ts           # re-exports scoreCore + detectServerClientAsync (enrichment)
  server/deviceIntelligence.ts # Node createDeviceIntelligence (defaults to detectServerClientAsync)
data/                         # bundled blocklists (shipped in npm package)
docs/                         # Pages demo. app.js boots instant, behavioral, server, device and protect modules
  ui.js                       # shared DOM, clipboard, banner and meter helpers
  demo-server.js              # isolated simulations and in-tab engine
knip.json                     # public entries, demo and standalone tools for dead-code checks
scripts/build-site.ts         # builds .pages/ with dist/browser.js + dist/edge.js (in-tab demo engine) + stamped asset URLs
scripts/update-ip-data.ts     # fetches and writes data/*.csv
scripts/datacenter-ranges.ts  # selects cloud and hosting ASNs from IPtoASN
test/                         # vitest unit + patchright and playwright browser tests
  fixtures/harness.html         # DOM fixtures for browser tests
  helpers/                      # test server + patchright harness
  patchright/                   # real Chromium tests via patchright
  playwright/                   # actual Playwright, headed/headless, page-owned detection
.github/workflows/
  ci.yml                      # typecheck + unit + both browser suites + build (Node 24.x ≥ 24.15.0 or Node ≥ 26.13.0)
  pages.yml                   # deploy .pages/ from main after Publish npm succeeds
  publish.yml                 # publish to npm on v* tags
  update-ip-data.yml          # blocklist refresh on Mon/Wed/Fri
```

## Commands

```bash
npm install
npm run typecheck
npm test                    # unit tests (vitest, mocked window)
npm run test:coverage       # unit tests + 100% coverage gate
npm run test:cloakbrowser   # optional smoke test with a configured CloakBrowser installation
npm run test:patchright     # browser tests (patchright + real Chromium)
npm run test:playwright     # browser tests (actual Playwright, headed + headless Chromium)
npm run test:all            # unit + patchright + playwright
npm run build
npm run lint:package        # publint + Are The Types Wrong
npm run lint:deadcode       # Knip checks internal exports, files and dependencies
npm run check               # typecheck + Knip + coverage + both browser suites + build + package lint
npm run build:site        # GitHub Pages artifact in .pages/
npm run update:ip-data    # refresh data/*.csv from upstream sources
```

Always run `npm run check` before committing.

Patchright browser tests require `npx patchright install chromium` once after install.
Playwright browser tests require `npx playwright install chromium`; headed tests
need a display (use `xvfb-run -a npm run test:playwright` on Linux without one).
The browser bundle (`dist/browser.js`, entry `src/browser.ts`) is injected into Patchright's
isolated execution context via blob URL import — page scripts in the main world are not visible
to `page.evaluate`.

## Conventions

- **Imports at top of file** — no inline imports
- **Exhaustive switch** — use `never` in default case for discriminated unions
- **Minimal scope** — focused diffs, match existing style
- **Tests required** for new signals and non-trivial logic
- **Documentation** — update `README.md` (user-facing) and `AGENTS.md` (architecture) only. Do not add other doc files.

## Adding a detection signal

### Instant (browser)

1. Add check in `src/checks.ts` or `detectInstantClient.ts`
2. Add boolean field to `InstantClientResult` in `src/types.ts`
3. Add a spec (weight + confidence) to `INSTANT_SIGNAL_SPECS` in
   `detectInstantClient.ts` — use `triggerWhenFalse` for positive-health flags.
   Definitive markers weigh 1.0; false-positive-prone checks weigh 0.25–0.45 so
   they only block in combination (score `≥ scoreThreshold`, default 0.5).
4. Add test in `test/detectInstantClient.test.ts`
5. Document flag + weight in `README.md` signals table

### Behavioral

1. Add heuristic in `src/behavioral/analysis.ts`
2. Register in `buildBehavioralSignals` with `weight` and `confidence`
3. Add test in `test/behavioral.test.ts`
4. Document in `README.md`

### Server

1. Add check in `src/server/analysis.ts` or dedicated module
2. Extend `ServerClientContext` if new input is needed
3. Register signal in `buildServerSignals`
4. Add test in `test/server.test.ts` (use temp `dataDir` fixtures)
5. Document in `README.md`

Prefer low false-positive signals. Use weighted scoring for ambiguous checks.

### Verifying a new signal

Unit tests prove the logic; they cannot prove the premise. Before adding a
check that asserts "real browsers always do X", measure X in a real browser —
repeatedly, and on more than one origin. Three premises have already failed that
test in this repo:

- `screen.colorDepth` does not track the CSS `color` query (Opera reports 24 on
  a 10-bit panel), which is why `isMediaQueryInconsistent` compares resolution
  only.
- `canvas.toDataURL()` is not byte-stable. Identical pixels produced different
  PNG encodings on the same Chromium build depending on the page's origin, so
  `isCanvasNoiseInjected` compares `getImageData` pixels instead.

- Chromium does not send `sec-ch-ua` with worker script requests, even over
  HTTPS, and never sends it over plain HTTP. `isMissingClientHints` exempts the
  first and needs `isHttps` for the second.

Anything a browser's fingerprint protection is free to rewrite — locale,
`hardwareConcurrency`, UA strings, colour depth — is too soft to judge a client
on. Build cross-realm and consistency checks on values protection does not
touch.

## Device identification

- The browser payload is untrusted: `parseDevicePayload` strictly validates
  shape and size before anything else runs. Keep it that way for new fields.
- Components are re-keyed server-side with the deployment `salt`
  (HMAC-SHA-256); never store raw component values.
- Matching = weighted similarity (`COMPONENT_WEIGHTS`) over candidates found
  via `INDEX_GROUPS`; a match needs `MIN_COMPARABLE_WEIGHT` of shared evidence
  and `matchThreshold` similarity. A storage token only matches when the device
  also clears `tokenMatchThreshold`.
- Optional cross-browser grouping lives in `src/engine/deviceMatch.ts`.
  Keep its HMAC `d1:` and `dn1:` keys separate from visitor lookup and the 12-key
  visitor history budget. Preserve visitor-based decisions and velocity.
- Adding a component: add it to `DEVICE_COMPONENT_NAMES`, a reader in
  `components.ts`, a weight in `COMPONENT_WEIGHTS`, and tests. Only add
  components measured stable across reloads and origins in a real browser.
- `src/engine/` uses WebCrypto (`crypto.subtle`) only — never import `node:*`
  there or from `src/server/scoreCore.ts`; `dist/edge.js`, `dist/challenge.js`, `dist/browser.js`
  and `dist/browser.global.js` must stay free of Node imports.
- Secrets for tokens and challenges are derived from the `salt` with
  `deriveSecret(salt, purpose)`; never reuse the raw salt as a key.
- Challenges and tokens are HMAC-signed, expiring and single-use via
  `VisitorStore.consumeOnce`. Database stores must implement it atomically.
- `checkChallengeSolution` and `checkToken` are stateless. Callers handle reuse,
  through `consumeOnce` or by recording the token nonce.
- The solver's worker runs `createSha256.toString()`. Keep that function
  self-contained: no imports, module variables or syntax that needs a helper.
- Decision reasons stay server-side: the Fetch handler never returns them.
- MemoryVisitorStore indexes events by visitor, IP and linked ID. TimeIndex
  orders expiry and eviction by timestamp. Keep replay deadlines separate.
  Serialize memory-store matching through event insertion. Run external
  detection and onEvent outside that queue.
- Demo presets use the edge scorer. Custom toggles use the same signal metadata,
  aggregateServerSuspicionScore and DEFAULT_SERVER_THRESHOLD.
- The demo (`docs/`) runs the real engine in the tab from `edge.js`; keep the
  ids the Playwright demo test relies on (`#instant-banner`,
  `#hero-verdict-text`, `#copy-detection`, `#device-visitor-id`, `#device-log`).

## IP blocklists

**Do not hand-edit** `data/*.csv`. Update `scripts/update-ip-data.ts` instead.

| File | Source |
|------|--------|
| `abuse_ip_db_30d_ips.csv` | `borestad/blocklist-abuseipdb` (all countries) |
| `icloud_private_relay_ip_ranges.csv` | `mask-api.icloud.com` (all countries, `cidr,country`) |
| `datacenter_asn_ranges.csv` | IPtoASN combined IPv4/IPv6 TSV, filtered by hosting ASN |
| `datacenter_ip_ranges.csv` | Archived `client9/ipcat` IPv4 fallback, not refreshed |

On Mondays, Wednesdays, and Fridays, `.github/workflows/update-ip-data.yml` dispatches `ip-data-updated`
after pushing changed CSVs to `main`. `publish.yml` handles that event because
pushes made with `GITHUB_TOKEN` do not trigger other workflows.
Matching: `src/server/ipLists.ts` parses lists once into sorted numeric
intervals (IPv4 as numbers, IPv6 as bigints) and binary-searches per lookup.
IPv4-mapped IPv6 input normalizes to IPv4. Abuse entries may carry trailing
`# country AS provider` annotations — only the first token is the IP.
GeoIP: `doc999tor-fast-geoip` via `lookupClientIpGeo` when `clientIp` is set
(IPv4-only, like the ipcat datacenter list). Call `preloadIpLists()` at boot to
pay the one-off parse cost up front. `scripts/update-ip-data.ts` validates row
shapes with `parseIp`, rejects HTML error pages, and refuses to overwrite a list
whose row count collapses (`--force` to override).

## Scoring formula

All three modes:

```
suspicionScore = 1 - Π(1 - weightᵢ)   for each triggered signal
isLegitClient = suspicionScore < scoreThreshold
```

Instant now uses this too (previously a hard boolean AND) — see
`INSTANT_SIGNAL_SPECS`. Default thresholds: instant 0.5, behavioral 0.55,
server 0.5.

## Testing notes

- **Coverage gate is 100%** (statements/branches/functions/lines) on `src/**`
  except `types.ts`; browser tests are excluded from coverage, so every
  branch needs a unit test. Run `npm run test:coverage`.
- Server tests use `createFixtureDataDir()` with temp CSVs and `resetIpListCheckerCache()`
- Browser instant unit tests mock `window` / `navigator` with prototype-based `webdriver`
- Patchright tests (`test/patchright/`) run detection in real Chromium via `test/helpers/patchright-harness.ts`; `runInstantDetection(page, { scoreThreshold })` passes options through
- Playwright tests (`test/playwright/`) use the actual `playwright` package with stock headed/headless Chromium, a real exposed binding, and the demo UI including copied diagnostics. Detection runs in ordinary page scripts and results are read from a DOM attribute, so Playwright evaluation stacks cannot influence the detector. Both browser suites are excluded from unit coverage and included in `npm run check` and CI; the Playwright suite also has a dedicated Windows CI job.
- `scripts/smoke-cloakbrowser.ts` runs page-owned async detection across two loopback origins, headed and headless. Keep it separate from CI because the current binary requires a license.
- GeoIP tests call real `lookup("8.8.8.8")` — requires `doc999tor-fast-geoip` data in node_modules

## Package publishing

`package.json` `files`: `["dist", "data"]`  
Exports: `.` (browser condition → `dist/browser.*`), `./browser`, `./server`, `./edge`, `./challenge`,
each with ESM + CJS + split `.d.ts`/`.d.cts`. CDN: `unpkg`/`jsdelivr` point at
`dist/browser.global.js` (IIFE, global `BotSignal`). Keep `publint` and
`@arethetypeswrong/cli` green when touching the exports map.

GitHub Actions (`.github/workflows/publish.yml`) publishes via **npm Trusted Publishing** (OIDC). Every push to `main` automatically creates a patch release: the workflow increments `package.json`, `package-lock.json`, and `src/version.ts`, commits the release version, creates the matching `v*` tag, and publishes it to npm. The workflow uses a concurrency group so main pushes release serially, and GitHub's built-in token prevents the generated release commit/tag from recursively starting another workflow.

**First release:** publish as `bot-signal`. One-time local `npm publish --access public`, then Trusted publishing: `okasi` / `bot-signal` / `publish.yml`.

Every user-facing release must also be published to npm. The normal release process is:

1. Run `npm run check`, commit the user-facing change, and push it to `main`.
2. Let `.github/workflows/publish.yml` create the patch version commit and matching `v*` tag and publish through OIDC. Do not manually bump the version for an ordinary main-branch release.
3. Verify `npm view bot-signal version` reports the new version; do not consider the release complete until it is available on npmjs.com.

## Pull request checklist

- [ ] `npm run check` passes
- [ ] `README.md` updated for user-facing changes
- [ ] `AGENTS.md` updated if architecture or layout changed
- [ ] User-facing releases are versioned, tagged, published, and verified on npmjs.com
- [ ] No new documentation files beyond README.md and AGENTS.md
