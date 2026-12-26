# Cloudflare Native Migration Implementation Plan (`spamreport.enflamemedia.com`)

> **For agentic workers:** Execution mode selected by user: **Native** (`superpowers:executing-plans`). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Convert Phishing Support (`/volume1/Projects/phishing`) to run natively on Cloudflare Workers at **`https://spamreport.enflamemedia.com`** using Cloudflare D1, R2, 4 Queues, 5 Workflows, 3 Durable Objects, 3 Cron Triggers, Email Routing & Sending (subdomain-isolated on `spamreport.enflamemedia.com`), Images, AI Gateway, Edge Cache, KV, `cloudflare:sockets`, scale-to-zero Containers, Hono.js + OpenAPI 3.1, and Vue 3 + ShadCN-Vue + TanStack Form.

**Architecture:** Lean 4-Worker workspace monorepo (`packages/{shared,db,core,api-client}`, `apps/{api,worker-realtime,worker-email,worker-jobs,web,container-bridge}`). `apps/api` serves both the Hono OpenAPI 3.1 API and `apps/web/dist` via Workers Static Assets (zero redundant front Worker hop; static assets served free at edge). `packages/core` uses `AsyncLocalStorage<CoreRuntime>` (`PSH-25`) to isolate per-request bindings across all domain services. Native Workers Rate Limiters protect login and public submissions, `caches.default` caches public CDN routes for free, D1 stores `TEXT` Snowflake IDs + `ct_log_cursors` + `$r2Ref` overflow pointers (`> 256 KiB`), and exception-only `ctx.waitUntil` GitHub error reporting avoids Tail Worker invocation doubling.

**Tech Stack:** TypeScript 5.9, Cloudflare Workers (`nodejs_compat`, `observability: { enabled: true }`), Wrangler, Cloudflare D1 (`drizzle-orm/d1`), R2, KV, Edge Cache (`caches.default`), Native Rate Limiters, 4 Queues, 5 Workflows, 3 Durable Objects (WebSocket Hibernation API), 3 Cron Triggers, Email Routing & Sending (`postal-mime`, `cloudflare:email`), Cloudflare Images + lazy `@resvg/resvg-wasm` (`@phishing/core/images/og`), AI Gateway, `@cloudflare/containers` (+ optional `@cloudflare/puppeteer` staging fallback), Hono.js + `@hono/zod-openapi`, `openapi-typescript` + `openapi-fetch`, Vue 3 + Vite + Tailwind CSS v4 + ShadCN-Vue (`reka-ui`) + `@tanstack/vue-form` + `@tanstack/vue-query`, `@cloudflare/vitest-pool-workers`.

**Spec:** [2026-12-25-cloudflare-native-migration-design.md](file:///volume1/Projects/phishing/docs/superpowers/specs/2026-12-25-cloudflare-native-migration-design.md)
**Linear Project:** `P-PSH-8` — *Cloudflare Native Migration* (`PSH-1` through `PSH-25`)

## Global Constraints

- Zero Node/Bun-only runtime APIs in deployed Worker bundles (`apps/api`, `apps/worker-jobs`, `apps/worker-email`, `apps/worker-realtime`): no `bun:sqlite`, `node:fs`, `node:child_process`, `node:dns`, `sharp`, `imapflow`, `nodemailer`, `next`, or `next-ws`; zero `@resvg/resvg-wasm` inside `apps/worker-jobs` or `apps/worker-email`.
- 64-bit Snowflake ID fidelity: every Snowflake ID column is `TEXT` in D1 and decimal `string` in OpenAPI JSON; domain code decodes via `parseId`/`isId` (`MAX_ID = 2n ** 63n - 1n`).
- D1 hard-limit guards: `chunkArray(..., 50)` on every `inArray` query (100-bind-param ceiling); `packD1Json`/`unpackD1Json` (`> 256 KiB` runtime / `> 64 KiB` migration) spilling oversized JSON to R2 `$r2Ref` (1 MB row & 100 KB SQL statement limits).
- Atomic state transitions: every legacy `db.transaction` site uses D1 `db.batch()`, guarded `WHERE status IN (...)` CAS (`changes === 1`), or `CoordinatorLockDO`.
- Domain & cookie isolation: `SITE_URL=https://spamreport.enflamemedia.com`, `REPLY_DOMAIN=spamreport.enflamemedia.com`, `INTAKE_ADDRESS=report@spamreport.enflamemedia.com`, `MAIL_FROM=support@spamreport.enflamemedia.com`, host-only operator cookies (NO `Domain=` attribute), and `isOwnServiceHost` blocking `spamreport.enflamemedia.com` without touching apex `enflamemedia.com` MX records.
- No secret or PII leakage: enforce `withoutBackendSecrets(projectSseEvent(...))`, keep `provider_login_sessions` out of audit events, bind all secrets via `wrangler secret`, and keep `SAMPLES_BUCKET` strictly private with AES `"infected"` ZIPs.
- Typed OpenAPI contract & Vue form stack: all Vue API calls use `@phishing/api-client`; all forms use `@tanstack/vue-form` + Zod + ShadCN-Vue (`reka-ui`).
- Verification gates: every task passes `bun run cf:typecheck`, `vue-tsc` (for `apps/web`), linter, Vitest/Miniflare tests, and `wrangler deploy --dry-run`.

## Review Focus

1. **64-bit Snowflake ID truncation & D1 1 MB row / 100 KB statement limits**: IDs `> 9007199254740991` must round-trip bit-exact via `TEXT`, and `> 256 KiB` runtime / `> 64 KiB` migrated JSON rows (e.g. 1.5 MiB OpenAI `analysis_runs.output`) must transparently spill to R2 `$r2Ref` — pinned in **Task 2 (`PSH-2`)**, **Task 3 (`PSH-3`)**, **Task 4 (`PSH-4`)**, and **Task 23 (`PSH-23`)**.
2. **D1 100-bound-parameter ceiling & concurrent double-submission races**: Bulk `IN (...)` queries must chunk `<= 50` (tested with 120 IDs), concurrent route/submission transitions must allow at most one winner (`changes === 1`), and `unknown_external_state` must never replay — pinned in **Task 4 (`PSH-4`)**, **Task 5 (`PSH-5`)**, **Task 16 (`PSH-16`)**, and **Task 17 (`PSH-17`)**.
3. **Worker 128 MB RAM OOMs, image decompression bombs & XSS/SVG injection**: `evidence.zip` must stream `level: 0` STORE entries one-by-one from R2, images declaring `> 40_000_000` pixels must fail before decode, `env.IMAGES` must skip already-compliant images (`0` calls) and cap transforms at `<= 2`, OG/address-bar SVGs must XML-escape URLs, `ArchivedFrame.vue` must enforce `<iframe sandbox="">`, and `SafeMarkdown.vue` must strip XSS with zero `v-html` — pinned in **Task 7 (`PSH-7`)**, **Task 11 (`PSH-11`)**, and **Task 20 (`PSH-20`)**.
4. **Cloudflare Email Sending `Message-ID` rewriting, Queues/Workflows hard ceilings & subrequest safety**: Outbound email must persist BOTH generated and provider-returned `Message-ID`s alongside `Reply-To: abuse-<token>@spamreport.enflamemedia.com`, Queue delays `> 43_200s` must defer in D1, `psh-bulk-queue` (`max_batch_size: 5`) paired with 25-domain NRD chunks must stay `<= 125` subrequests/invocation, and Workflows must use async `202` + `step.waitForEvent()` + fallback `getTaskStatus` with `< 64 KiB` step payloads — pinned in **Task 14 (`PSH-14`)**, **Task 15 (`PSH-15`)**, **Task 16 (`PSH-16`)**, **Task 17 (`PSH-17`)**, and **Task 18 (`PSH-18`)**.
5. **Cloudflare cost, DO-proliferation defense, SPA social SEO & resource discipline**: Validate `isId(id)` + D1 record existence BEFORE instantiating `RUN_STREAM_HUB`/`LIVE_VISIT_HUB` (blocks 404 scanner DO proliferation), enforce `MAX_VIEWERS_PER_IP = 5`, use `HTMLRewriter` for `/submissions/:id` & `/campaigns/:id` OG meta tags, keep 0 per-token DO storage writes, native Rate Limiters (no per-IP DOs), D1 `ct_log_cursors` + 0-watch short-circuit, 3 Crons (`*/5`, `*/6h`, daily), zero Tail Worker, and zero `@resvg/resvg-wasm` inside `worker-jobs`/`worker-email` — pinned in **Task 9 (`PSH-9`)**, **Task 10 (`PSH-10`)**, **Task 11 (`PSH-11`)**, **Task 18 (`PSH-18`)**, and **Task 24 (`PSH-24`)**.

---

## Workspace File Structure Map

```text
/volume1/Projects/phishing/
├── packages/
│   ├── shared/              # Task 1 (PSH-1): Snowflake IDs, CloudflareEnv, 3 QueueTiers, LiveVisit protocol, Bridge interfaces
│   ├── db/                  # Task 2–5 (PSH-2..5): Drizzle D1 schema (+ ct_log_cursors, error_report_dedupe), R2 Blob/Sample/Overflow stores, async D1 repos
│   ├── core/                # Task 6–8, 8b (PSH-6..8, PSH-25): DoH DNS, Port43 sockets, CF Images + lazy OG WASM subpath, Web Crypto auth, AI Gateway, KV, CoreRuntime (AsyncLocalStorage), spamreport.enflamemedia.com identity, portable domain services, MIME/postal-mime, Queue producer, exception-only GitHub error reporter
│   └── api-client/          # Task 13 (PSH-13): Generated OpenAPI 3.1 JSON + openapi-typescript + openapi-fetch SDK
├── apps/
│   ├── worker-realtime/     # Task 9–10 (PSH-9..10): CoordinatorLockDO, RunStreamHub, LiveVisitHub (WebSocket Hibernation)
│   ├── api/                 # Task 11–12 (PSH-11..12): Unified Hono OpenAPI 3.1 + Workers Static Assets (../web/dist) + Native Rate Limiters + Edge SEO/OG + Operator routes
│   ├── worker-email/        # Task 14–15 (PSH-14..15): Cloudflare Email Routing inbound + Email Sending outbound RPC (spamreport.enflamemedia.com)
│   ├── worker-jobs/         # Task 16–18 (PSH-16..18): 4 Queues (priority, bulk, visit, dlq) + 5 Workflows + 3 Cron triggers (*/5m, */6h, daily)
│   ├── container-bridge/    # Task 18 (PSH-18): Scale-to-zero Cloudflare Container (Browser Fabric / CF Browser Rendering, address-bar stamping, raw TLS/SOCKS5)
│   └── web/                 # Task 19–22 (PSH-19..22): Vite + Vue 3 + Tailwind v4 + ShadCN-Vue + TanStack Form SPA -> dist/
├── scripts/cf-migration/    # Task 23 (PSH-23): SQLite->D1 (+ 64 KiB $r2Ref spill) & Disk->R2 migration + parity audit CLI
├── tests/cf-e2e/            # Task 24 (PSH-24): Multi-worker Miniflare E2E & static bundle audit tests
└── docs/runbooks/           # Task 24 (PSH-24): Provisioning, spamreport.enflamemedia.com subdomain DNS/MX & cutover runbook
```

---

## Milestone 1: Foundation & Cloudflare Infrastructure

### Task 1 (PSH-1): Monorepo Workspace, Wrangler Topology & Shared Domain Package

**Linear Issue:** `PSH-1` (no upstream blockers)

**Files:**
- Modify: `package.json` (`workspaces: ["packages/*", "apps/*"]`, `cf:typecheck`, `cf:test`, `cf:dry-run`)
- Create: `tsconfig.base.json`, `vitest.workers.config.ts`, `.dev.vars.example`
- Create: `packages/shared/{package.json,tsconfig.json}`, `packages/shared/src/{index,ids,env,queues,bridges}.ts`
- Create: `apps/{api,worker-jobs,worker-email,worker-realtime}/wrangler.jsonc` + minimal stub entrypoints
- Test: `packages/shared/src/ids.test.ts`

**Interfaces:**
- Consumes: Legacy epoch & `MAX_ID` (`src/lib/db/ids.ts`); env inventory (`docker-compose.yml`)
- Produces: `generateId`, `generateIdString`, `isId`, `parseId`, `idList`, `CloudflareEnv`, `QueueTier` (`"priority" | "bulk" | "visit"`), `QUEUE_NAMES`, `QueueJobMessage`, `BrowserBridgeClient`, `OriginProbeClient`

- [ ] **Step 1: Write failing test** (`packages/shared/src/ids.test.ts`) asserting `parseId("720575940379279361") === 720575940379279361n`, `parseId("9223372036854775808") === undefined`, and `QueueJobMessage` validating all 3 tiers (`priority`, `bulk`, `visit`).
- [ ] **Step 2: Run test to verify failure** — `bun test packages/shared/src/ids.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement workspace config, `packages/shared` (including async `startTask`/`getTaskStatus` bridge contracts), `.dev.vars.example` (defaulting to `spamreport.enflamemedia.com`), and the 4 Worker `wrangler.jsonc` files** (with `apps/api` mounting Static Assets `../web/dist`, `cf:dry-run` ensuring a minimal placeholder `apps/web/dist/index.html` when unbuilt, `observability: { enabled: true }`, `staging`/`production` envs, and zero committed secrets).
- [ ] **Step 4: Verify** — `bun test packages/shared/src/ids.test.ts && bun run cf:typecheck && bun run cf:dry-run && bun run typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "chore(cf): scaffold lean monorepo workspace, shared contracts, and wrangler topology (PSH-1)"`.

---

### Task 2 (PSH-2): Cloudflare D1 Schema, Snowflake TEXT ID Strategy & D1 Migration Suite

**Linear Issue:** `PSH-2` (blocked by `PSH-1`)

**Files:**
- Create: `packages/db/{package.json,tsconfig.json,drizzle.config.ts}`, `packages/db/src/{types,client,util,test_helpers}.ts`
- Create: `packages/db/src/schema/{submissions,abuse,campaign,brand_report,favicon,liveness,mjp,ops,index}.ts`
- Create: `packages/db/migrations/0001_initial_d1.sql`
- Test: `packages/db/src/schema.test.ts`

**Interfaces:**
- Consumes: `@phishing/shared` (`isId`, `parseId`, `MAX_ID`), legacy `src/lib/*/schema.ts` & `drizzle/0000`–`0049`
- Produces: `d1SnowflakeId` (`TEXT` <-> `bigint`), `d1Integer`, `d1Timestamp`, `createD1Db(d1)`, `D1Db`, `chunkArray`, all Drizzle tables (including `mailIngest.ingestKey`, `ctLogCursors`, `errorReportDedupe`), `applyD1Migrations`

- [ ] **Step 1: Write failing test** (`packages/db/src/schema.test.ts` in Miniflare Workers pool) asserting `0001_initial_d1.sql` applies cleanly, **Review Focus #1** (`720575940379279361n` round-trips bit-exact), FK cascade/restrict works, and `mail_ingest.ingest_key` + `ct_log_cursors` work.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- packages/db/src/schema.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `packages/db` schema modules, `createD1Db`, `chunkArray`, and `0001_initial_d1.sql`** preserving all indexes (`0036`, `0038`, `0046`, `0048`) plus `(created_at DESC, id DESC)` indexes.
- [ ] **Step 4: Verify** — `bun run cf:test -- packages/db/src/schema.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(db): add Cloudflare D1 schema with TEXT Snowflake IDs and ops tables (PSH-2)"`.

---

### Task 3 (PSH-3): Cloudflare R2 Storage Adapters & D1 JSON Overflow Helper

**Linear Issue:** `PSH-3` (blocked by `PSH-1`)

**Files:**
- Create: `packages/db/src/storage/{blob_store,sample_store,json_overflow,index}.ts`, `packages/db/r2-lifecycle.example.json`
- Test: `packages/db/src/storage/{blob_store,sample_store,json_overflow}.test.ts`

**Interfaces:**
- Consumes: `R2Bucket`, `@zip.js/zip.js`
- Produces: `BlobStore`, `R2BlobStore`, `MemoryBlobStore`, `SampleStore`, `R2SampleStore`, `MemorySampleStore`, `packD1Json`, `unpackD1Json`, `extractR2OverflowHashes`, `D1_JSON_OVERFLOW_THRESHOLD_BYTES = 256 * 1024`

- [ ] **Step 1: Write failing tests** verifying R2 dedup, non-SHA-256 rejection, streaming reads, `"infected"` AES ZIP round-trip & 100 MiB cap, and **Review Focus #1** (`packD1Json`/`unpackD1Json` spilling a 1.5 MiB JSON object into R2 `{ "$r2Ref", "bytes" }` and hydrating identically).
- [ ] **Step 2: Run tests to verify failure** — `bun run cf:test -- packages/db/src/storage/`. Expected: FAIL.
- [ ] **Step 3: Implement `blob_store.ts`, `sample_store.ts`, and `json_overflow.ts`** using Web Crypto SHA-256 and `@zip.js/zip.js` with zero `node:fs`.
- [ ] **Step 4: Verify** — `bun run cf:test -- packages/db/src/storage/ && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(db): add R2 BlobStore, encrypted SampleStore, and D1 JSON overflow helper (PSH-3)"`.

---

## Milestone 2: Data Layer, Runtime Portability & Core Domain Port

### Task 4 (PSH-4): Refactor Core Submissions, Artifacts, Runs, Mail-Ingest & Ops Persistence to Async D1

**Linear Issue:** `PSH-4` (blocked by `PSH-2`, `PSH-3`)

**Files:**
- Create: `packages/db/src/repositories/{submissions,artifacts,analysis_runs,mail_ingest,submission_retries,ops,orphan_blobs,index}.ts`
- Test: `packages/db/src/repositories/core_repos.test.ts`

**Interfaces:**
- Consumes: `D1Db`, `BlobStore`, `packD1Json`, `unpackD1Json`, `extractR2OverflowHashes`, `chunkArray(..., 50)`
- Produces: `createSubmissionsRepo`, `createArtifactsRepo`, `createAnalysisRunsRepo`, `createMailIngestRepo`, `createSubmissionRetriesRepo`, `createOpsRepo`, `sweepOrphanR2Blobs`

- [ ] **Step 1: Write failing test** (`core_repos.test.ts`) verifying R2-before-D1 writes, `stripInputImages` + **Review Focus #1** (1.5 MiB `analysis_runs.output` round-trip via `$r2Ref`), **Review Focus #2** (120-ID `getMany` chunking), atomic `ingestKey` deduplication, `OpsRepo` CT cursor updates, and `sweepOrphanR2Blobs` scanning all 5 overflow tables (`analysis_runs`, `submissions`, `abuse_reports`, `abuse_provider_runs`, `jobs`) + <24h grace window.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- packages/db/src/repositories/core_repos.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement all 6 core repos and `sweepOrphanR2Blobs`**.
- [ ] **Step 4: Verify** — `bun run cf:test -- packages/db/src/repositories/core_repos.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(db): port core repositories, ops cursors, and R2 orphan sweep to D1/R2 (PSH-4)"`.

---

### Task 5 (PSH-5): Refactor Abuse, Campaign, Brand, Liveness, Favicon & MJP Repositories to D1 Batch & CAS

**Linear Issue:** `PSH-5` (blocked by `PSH-2`, `PSH-3`)

**Files:**
- Create: `packages/db/src/locks.ts`, `packages/db/src/repositories/abuse/{reports,targets,routes,provider_runs,artifacts,email_delivery,approvals,jobs,events,locks,sessions,index}.ts`, `packages/db/src/repositories/{campaign,brand_report,liveness,favicon,mjp}.ts`
- Test: `packages/db/src/repositories/abuse_cas.test.ts`

**Interfaces:**
- Consumes: `D1Db`, `BlobStore`, `packD1Json`/`unpackD1Json`, `chunkArray(..., 50)`
- Produces: `DistributedLock`, `MemoryDistributedLock`, `createAbuseRepo`, `createCampaignRepo`, `createBrandReportRepo`, `createLivenessRepo`, `createFaviconRepo`, `createMjpRepo`

- [ ] **Step 1: Write failing test** (`abuse_cas.test.ts`) verifying **Review Focus #2** (two concurrent `transitionRouteStatus` / `startProviderSubmission` calls allow at most one `{ transitioned: true }`, `db.batch()` rolls back on constraint violation, 120-ID lookup chunks cleanly), **Review Focus #1** (1.5 MiB `abuse_reports.original_request` / `abuse_provider_runs` / `jobs.payload` round-trip via `packD1Json`/`unpackD1Json`), and `provider_login_sessions` never leaks to `abuse_events`.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- packages/db/src/repositories/abuse_cas.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `DistributedLock` and port all 68 legacy `db.transaction` sites** to D1 `db.batch()`, guarded `WHERE` CAS, and `withLock`.
- [ ] **Step 4: Verify** — `bun run cf:test -- packages/db/src/repositories/abuse_cas.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(db): port abuse, campaign, brand, liveness, favicon, and MJP repos to D1 batch/CAS (PSH-5)"`.

---

### Task 6 (PSH-6): Workers-Native Networking: DoH DNS Client & `cloudflare:sockets` Port-43 WHOIS Resolver

**Linear Issue:** `PSH-6` (blocked by `PSH-1`)

**Files:**
- Create: `packages/core/{package.json,tsconfig.json}`, `packages/core/src/security/ip.ts`, `packages/core/src/network/{doh_dns,port43}.ts`
- Test: `packages/core/src/network/{doh_dns,port43}.test.ts`

**Interfaces:**
- Consumes: `ipaddr.js`, `cloudflare:sockets`, `caches.default` (free DoH cache), optional `APP_CACHE_KV` (low-cardinality TLD WHOIS referrals ONLY)
- Produces: `isIp`, `isPublicIp`, `assertPublicDnsHost`, `DnsClient`, `createDohDnsClient`, `createPort43WhoisClient`

- [ ] **Step 1: Write failing tests** verifying DoH `NXDOMAIN`/`NODATA` + FREE `caches.default`/LRU TTL caching (0 KV writes for per-domain DNS!), `dns.google` fallback, `isPublicIp` rejecting private/loopback/`::ffff:127.0.0.1`, CRLF rejection, `1 MiB` byte cap, 12s timeout, and IANA->TLD referral following (KV-cached 24h).
- [ ] **Step 2: Run tests to verify failure** — `bun test packages/core/src/network/`. Expected: FAIL.
- [ ] **Step 3: Implement `ip.ts`, `doh_dns.ts`, and `port43.ts`** with zero `node:dns`/`node:net`.
- [ ] **Step 4: Verify** — `bun test packages/core/src/network/ && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(core): add DoH DNS client and cloudflare:sockets Port-43 WHOIS resolver (PSH-6)"`.

---

### Task 7 (PSH-7): Replace Native `sharp` with Cloudflare Images Binding & Lazy WASM OG Subpath

**Linear Issue:** `PSH-7` (blocked by `PSH-1`)

**Files:**
- Create: `packages/core/assets/fonts/dejavu-sans-subset.ttf` (< 150 KiB)
- Create: `packages/core/src/images/{types,header_inspect,cf_images,og_svg,index}.ts`
- Test: `packages/core/src/images/images.test.ts`

**Interfaces:**
- Consumes: `ImagesBinding` (`env.IMAGES`), `@resvg/resvg-wasm` (isolated on `@phishing/core/images/og` subpath only!)
- Produces: `ImageProcessor`, `createCloudflareImageProcessor`, `fitRequestImages`, `fitEmailAttachmentImage`, `InvalidImageError`, and subpath `@phishing/core/images/og` (`renderSvgToPng`, `buildOgSvg`)

- [ ] **Step 1: Write failing test** (`images.test.ts`) verifying **Review Focus #3**: (a) synthetic `10000x10000` PNG header (`> 40_000_000` pixels) throws `InvalidImageError` before `env.IMAGES`, (b) `fitImage` calls `env.IMAGES` **0 times** when image already fits and **<= 2 times** when resizing, (c) `buildOgSvg` XML-escapes `<script>&"'` and `renderSvgToPng` produces valid PNG bytes.
- [ ] **Step 2: Run test to verify failure** — `bun test packages/core/src/images/images.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `header_inspect.ts`, `cf_images.ts`, and isolated `og_svg.ts` subpath** with zero `sharp` imports.
- [ ] **Step 4: Verify** — `bun test packages/core/src/images/images.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(core): replace sharp with skip-when-fits CF Images and lazy WASM OG subpath (PSH-7)"`.

---

### Task 8 (PSH-8): Cloudflare AI Gateway Integration, Web Crypto Host-Only Auth & Runtime Env/KV Layer

**Linear Issue:** `PSH-8` (blocked by `PSH-1`, `PSH-7`)

**Files:**
- Create: `packages/core/src/{util/hash,config/env,cache/kv_cache,auth/operator_auth,openai/client}.ts`
- Test: `packages/core/src/auth/operator_auth.test.ts`, `packages/core/src/openai/client.test.ts`

**Interfaces:**
- Consumes: `CloudflareEnv`, `ImageProcessor`, `KVNamespace`, `openai`
- Produces: `sha256Hex`, `hmacSha256Base64Url`, `hashStableJson`, `envBool`/`envInt`/`envString`, `verifyOperatorPassword`, `createOperatorSessionToken`, `isOperatorRequest`, `verifyCloudflareAccessJwt`, `operatorSessionCookieHeader` (strictly host-only, NO `Domain=`), `getOpenAIClient`, `optionalOpenAIClient`, `KvCache`

- [ ] **Step 1: Write failing tests** verifying legacy `v1` HMAC compatibility, host-only cookie (`!header.includes("Domain=")`), short password / tamper / open-redirect rejection, ephemeral RS256 Cloudflare Access JWT (`aud` mismatch fails), AI Gateway URL + `cf-aig-authorization`, and `KvCache`.
- [ ] **Step 2: Run tests to verify failure** — `bun test packages/core/src/auth/ packages/core/src/openai/`. Expected: FAIL.
- [ ] **Step 3: Implement all 5 modules** using Web Crypto (`crypto.subtle`) and explicit `env` passing.
- [ ] **Step 4: Verify** — `bun test packages/core/src/auth/ packages/core/src/openai/ && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(core): add Web Crypto host-only auth, AI Gateway client, and KV cache (PSH-8)"`.

---

### Task 8b (PSH-25): Core Runtime Context (`AsyncLocalStorage`), `spamreport.enflamemedia.com` Identity & Portable Domain Services

**Linear Issue:** `PSH-25` (blocked by `PSH-4`, `PSH-5`, `PSH-6`, `PSH-7`, `PSH-8`)

**Files:**
- Create: `packages/core/src/runtime.ts`, `packages/core/src/network/service_identity.ts`
- Create: `packages/core/src/domain/{abuse,analysis,brand_report,campaign,exfiltration,investigation,liveness,provider_stats,sharing,website,x_ads}/index.ts`
- Modify: `packages/core/package.json` (granular tree-shakeable subpath `exports`, `"sideEffects": false`)
- Test: `packages/core/src/runtime.test.ts`

**Interfaces:**
- Consumes: `packages/db`, `packages/core` primitives (`PSH-6`–`PSH-8`), `node:async_hooks` (`AsyncLocalStorage`)
- Produces: `CoreRuntime`, `runWithCoreRuntime(runtime, fn)`, `getCoreRuntime()`, `serviceIdentity(env)` & `ownServiceDomains(env)` (defaulting to `https://spamreport.enflamemedia.com` / `support@spamreport.enflamemedia.com`), and all portable domain service subpaths

- [ ] **Step 1: Write failing test** (`runtime.test.ts` in Miniflare Workers pool) asserting concurrent `Promise.all([runWithCoreRuntime(ctxA, ...), runWithCoreRuntime(ctxB, ...)])` keeps contexts strictly isolated, `isOwnServiceHost("spamreport.enflamemedia.com")` and `isOwnServiceHost("sub.spamreport.enflamemedia.com")` return `true`, and static scan finds zero `bun:sqlite`/`node:fs`/`node:dns`/`sharp`/`process.env` in `packages/core/src/`.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- packages/core/src/runtime.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `runtime.ts`, env-driven `service_identity.ts`, and port the core business-logic domain services** under tree-shakeable subpaths.
- [ ] **Step 4: Verify** — `bun run cf:test -- packages/core/src/runtime.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(core): add AsyncLocalStorage CoreRuntime, spamreport.enflamemedia.com identity, and domain ports (PSH-25)"`.

---

## Milestone 3: Hono OpenAPI API & Realtime Durable Objects

### Task 9 (PSH-9): `CoordinatorLockDO` & `RunStreamHub` Durable Objects

**Linear Issue:** `PSH-9` (blocked by `PSH-1`, `PSH-5`)

**Files:**
- Create: `apps/worker-realtime/{package.json,tsconfig.json}`, `apps/worker-realtime/src/{run_stream_hub,coordinator_lock,sse_projection,index}.ts`
- Modify: `apps/worker-realtime/wrangler.jsonc` (`new_sqlite_classes`)
- Test: `apps/worker-realtime/src/realtime_hubs.test.ts`

**Interfaces:**
- Consumes: `CloudflareEnv`, `DistributedLock` (`PSH-5`)
- Produces: `RunStreamHub` DO (in-memory 500-event ring buffer, milestone-only storage, `MAX_SSE_VIEWERS = 50`, terminal auto-close, WS Hibernation `/ws`, alarm `deleteAll()`), `CoordinatorLockDO` (`lock:<key>` with alarm `deleteAll()` + singleton `pool:global` for LLM cooldown & Browser Fabric/visit slots), `createDoDistributedLock`

- [ ] **Step 1: Write failing test** (`realtime_hubs.test.ts`) verifying **Review Focus #5**: 500-event in-memory replay with **0 DO storage writes on streaming token chunks**, `withoutBackendSecrets` redaction, `MAX_SSE_VIEWERS = 50`, alarm `deleteAll()` cleanup, lock TTL expiry, LLM 429 cooldown, and fair-share slots.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/worker-realtime/src/realtime_hubs.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `RunStreamHub`, `CoordinatorLockDO`, and `sse_projection.ts`** (keeping IP rate limiting out of DOs—handled by native Rate Limiters in `PSH-11`).
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-realtime/src/realtime_hubs.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-realtime/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(realtime): add cost-optimized RunStreamHub and CoordinatorLockDO Durable Objects (PSH-9)"`.

---

### Task 10 (PSH-10): `LiveVisitHub` Durable Object with WebSocket Hibernation API

**Linear Issue:** `PSH-10` (blocked by `PSH-1`)

**Files:**
- Create: `packages/shared/src/live_visit/{protocol,input,index}.ts`, `apps/worker-realtime/src/live_visit_hub.ts`
- Modify: `apps/worker-realtime/src/index.ts`, `apps/worker-realtime/wrangler.jsonc`
- Test: `apps/worker-realtime/src/live_visit_hub.test.ts`

**Interfaces:**
- Consumes: `DurableObject`, `zod`
- Produces: `encodeFrame`, `decodeFrame`, `LIVE_INPUT`, `CLIENT_MESSAGE`, `ServerMessage`, `LiveVisitHub` DO (`GET /connect`, internal `GET /producer`, `ctx.acceptWebSocket`, `setWebSocketAutoResponse`)

- [ ] **Step 1: Write failing test** (`live_visit_hub.test.ts`) verifying close codes `1008`/`1009`/`1013` (>50 global AND **>5 per client IP `MAX_VIEWERS_PER_IP = 5`**)/`1000`, `take`/`release` single-driver exclusivity, driver auto-release on disconnect, `low`/`high` binary JPEG fan-out, and producer auth guard.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/worker-realtime/src/live_visit_hub.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `packages/shared/src/live_visit/*` and `LiveVisitHub`**.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-realtime/src/live_visit_hub.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-realtime/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(realtime): add LiveVisitHub Durable Object with WebSocket Hibernation (PSH-10)"`.

---

### Task 11 (PSH-11): Unified Hono.js + OpenAPI 3.1 API, Static Assets, Native Rate Limiters & Edge SEO/OG Routes

**Linear Issue:** `PSH-11` (blocked by `PSH-4`–`PSH-10`, `PSH-25`)

**Files:**
- Create: `apps/api/{package.json,tsconfig.json}`, `apps/api/src/{index,app}.ts`
- Create: `apps/api/src/middleware/{context,auth,rate_limit,security_headers}.ts`
- Create: `apps/api/src/routes/{auth,submissions,public_views,artifacts,favicons,feeds,seo,realtime}.ts`
- Test: `apps/api/src/routes/public_api.test.ts`

**Interfaces:**
- Consumes: `packages/db`, `packages/core` (`PSH-25`, `@phishing/core/images/og`), `LOGIN_RATE_LIMITER`, `SUBMISSION_RATE_LIMITER`, `caches.default`, `ASSETS` (`../web/dist`), DOs & Queues
- Produces: `createApiApp()`, `requireOperator` (host-only cookie + Basic + optional CF Access + CSRF check), OpenAPI 3.1 `/api/openapi.json`, all public/auth/feed/streaming-ZIP/favicon/SEO/OG/realtime routes on `https://spamreport.enflamemedia.com`

- [ ] **Step 1: Write failing test** (`public_api.test.ts`) verifying valid OpenAPI 3.1 JSON, **Review Focus #5** (native `LOGIN_RATE_LIMITER` & `SUBMISSION_RATE_LIMITER` 429s + opt-in Turnstile + `caches.default` on favicons/feeds/OG + 0 `env.IMAGES` calls on favicon GET + **404 before instantiating `RUN_STREAM_HUB`/`LIVE_VISIT_HUB` for unknown IDs** + **`HTMLRewriter` injecting case-specific `<title>` & `<meta property="og:image">` on `/submissions/:id` & `/campaigns/:id`**), **Review Focus #3** (streaming `level: 0` `evidence.zip` & 25 MiB `.eml` cap), `/robots.txt` + `/sitemap.xml` pointing at `https://spamreport.enflamemedia.com`, PNG OG output, and `426`/WS upgrade on `/api/live/:id/socket`.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/api/src/routes/public_api.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `apps/api` bootstrap, middlewares, and all public/auth/feed/SEO/OG/realtime routes** wrapped in `runWithCoreRuntime(...)`.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/api/src/routes/public_api.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/api/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(api): add unified Hono OpenAPI 3.1 Worker, Static Assets, rate limiters, and SEO/OG routes (PSH-11)"`.

---

### Task 12 (PSH-12): Hono.js OpenAPI Operator, Campaign, Brand, Watch & MJP Referral Routes

**Linear Issue:** `PSH-12` (blocked by `PSH-4`, `PSH-5`, `PSH-8`, `PSH-25`, `PSH-11`)

**Files:**
- Create: `packages/core/src/referral/pdf/mjp_pdf.ts`, `apps/api/src/routes/operator/{brands,campaigns,mjp,approvals,operations,index}.ts`
- Modify: `apps/api/src/app.ts`
- Test: `apps/api/src/routes/operator/operator_api.test.ts`

**Interfaces:**
- Consumes: `requireOperator` (`PSH-11`), `packages/db`, `packages/core`, `pdf-lib`
- Produces: All 21 `/api/operator/*` OpenAPI routes + `generateMjpPdf`

- [ ] **Step 1: Write failing test** (`operator_api.test.ts`) asserting all 21 `/api/operator/*` routes return `401` (`no-store`, no `WWW-Authenticate`) unauthenticated, cross-origin cookie mutations return `403`, authenticated mutations enqueue `PRIORITY_QUEUE`/`BULK_QUEUE`, and MJP PDF returns valid `%PDF-` bytes with German umlauts and zero `node:fs`.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/api/src/routes/operator/operator_api.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `mjp_pdf.ts` and all 5 operator OpenAPI sub-routers**.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/api/src/routes/operator/operator_api.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/api/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(api): add Hono OpenAPI operator, brand, campaign, approval, and MJP routes (PSH-12)"`.

---

### Task 13 (PSH-13): OpenAPI TypeScript Client Generation Pipeline & Contract Test Suite

**Linear Issue:** `PSH-13` (blocked by `PSH-11`, `PSH-12`)

**Files:**
- Create: `packages/api-client/{package.json,tsconfig.json}`, `packages/api-client/scripts/generate.ts`, `packages/api-client/{openapi.json,src/schema.d.ts,src/client.ts,src/index.ts}`
- Modify: `package.json` (`cf:api-client:generate`, `cf:api-client:check`)
- Test: `packages/api-client/src/contract.test.ts`

**Interfaces:**
- Consumes: `createApiApp()`, `openapi-typescript`, `openapi-fetch`
- Produces: `createPhishingApiClient` (with `uploadEml`, `downloadBlob`, `ApiError`, `credentials: "include"`)

- [ ] **Step 1: Write failing test** (`contract.test.ts`) verifying valid OpenAPI 3.1, unique `operationId`s, Snowflake IDs typed as `string`, and live typed `openapi-fetch` calls against Miniflare `apps/api`.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- packages/api-client/src/contract.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement generator, run codegen, and implement `client.ts` + drift check**.
- [ ] **Step 4: Verify** — `bun run cf:api-client:check && bun run cf:test -- packages/api-client/src/contract.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(api-client): generate typed OpenAPI 3.1 SDK and contract tests (PSH-13)"`.

---

## Milestone 4: Email, 4 Queues, 5 Workflows, 3 Crons & Container Bridge

### Task 14 (PSH-14): Cloudflare Email Routing Inbound Worker (`spamreport.enflamemedia.com`)

**Linear Issue:** `PSH-14` (blocked by `PSH-3`, `PSH-4`, `PSH-5`)

**Files:**
- Create: `packages/core/src/mail/{parse_postal,forwarded,reply_ingest,delivery_report}.ts`
- Create: `apps/worker-email/{package.json,tsconfig.json}`, `apps/worker-email/src/inbound.ts`
- Test: `apps/worker-email/src/inbound.test.ts`

**Interfaces:**
- Consumes: `postal-mime`, `ForwardableEmailMessage`, `packages/db`, `PRIORITY_QUEUE`
- Produces: `parseEmailWithPostalMime`, `extractEmlsFromIncomingMessage`, `handleInboundEmail`

- [ ] **Step 1: Write failing test** (`inbound.test.ts`) exercising `report@spamreport.enflamemedia.com`, `abuse-<token>@spamreport.enflamemedia.com`, `bounces@spamreport.enflamemedia.com`, **Review Focus #4** (correlating replies referencing either our generated `Message-ID` OR provider-rewritten `Message-ID`), all 17 legacy DSN fixtures, and duplicate delivery idempotency.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/worker-email/src/inbound.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `postal-mime` mail modules and `inbound.ts`** with zero `imapflow`/`mailparser`/`node:fs`.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-email/src/inbound.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-email/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(email): add Cloudflare Email Routing inbound Worker for spamreport.enflamemedia.com (PSH-14)"`.

---

### Task 15 (PSH-15): Cloudflare Email Sending Outbound Adapter & Web-Native RFC 5322 / XARF Composer

**Linear Issue:** `PSH-15` (blocked by `PSH-3`, `PSH-5`, `PSH-7`, `PSH-8`)

**Files:**
- Create: `packages/core/src/mail/{mime_composer,xarf,attachment_policy}.ts`, `apps/worker-email/src/{outbound,index}.ts`, `scripts/cf-email-smoke.ts`
- Test: `apps/worker-email/src/outbound.test.ts`

**Interfaces:**
- Consumes: `EMAIL_SENDER`, `ImageProcessor`, `R2BlobStore`, `AbuseRepo`
- Produces: `buildCanonicalAbuseMail`, `xarfMailParts`, `applyAttachmentPolicy`, `OutboundMailTransport`, `EmailWorkerEntrypoint.sendAbuseMail`

- [ ] **Step 1: Write failing test** (`outbound.test.ts`) verifying MIME round-trip through `parseEmailWithPostalMime`, CRLF injection rejection, 9/6 MiB budgets via `ImageProcessor`, R2 archival BEFORE send, **Review Focus #4** (persisting BOTH generated `Message-ID` and provider-returned `messageId` alongside `Reply-To: abuse-<token>@spamreport.enflamemedia.com`), and permanent/temporary/unknown error classification.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/worker-email/src/outbound.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement MIME/XARF composer, `outbound.ts`, `EmailWorkerEntrypoint`, and `scripts/cf-email-smoke.ts`**.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-email/src/outbound.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-email/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(email): add RFC 5322/XARF composer and Cloudflare Email Sending RPC (PSH-15)"`.

---

### Task 16 (PSH-16): Lean 4-Queue Cloudflare Queues Topology (`priority`, `bulk`, `visit`, `dlq`)

**Linear Issue:** `PSH-16` (blocked by `PSH-4`, `PSH-5`, `PSH-6`, `PSH-8`, `PSH-9`, `PSH-25`, `PSH-14`, `PSH-15`)

**Files:**
- Create: `packages/core/src/queues/producer.ts`, `apps/worker-jobs/{package.json,tsconfig.json}`, `apps/worker-jobs/src/queues/{consumer,handlers/priority,handlers/bulk,handlers/visit,handlers/dlq}.ts`
- Modify: `apps/worker-jobs/wrangler.jsonc` (4 Queues)
- Test: `apps/worker-jobs/src/queues/consumer.test.ts`

**Interfaces:**
- Consumes: `packages/db`, `packages/core` (`PSH-25`), `EMAIL_WORKER`, `COORDINATOR_LOCK_DO`, `RUN_STREAM_HUB`, 5 Workflows
- Produces: `enqueueJob`, `tierForJobType`, `handleQueueBatch`, `handleDeadLetterBatch`

- [ ] **Step 1: Write failing test** (`consumer.test.ts`) verifying 3-tier routing (`psh-bulk-queue` `max_batch_size: 5`), **Review Focus #4** (`delaySeconds > 43_200` stores `nextRunAt` in D1 instead of invalid `queue.send`), withdrawn job drop (`passive` preserved), LLM 429 cooldown deferral, **Review Focus #2** (`unknown_external_state` never retries), and DLQ `supplementary` isolation.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/worker-jobs/src/queues/consumer.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement producer, 3 tier consumers, and DLQ handler** wrapped in `runWithCoreRuntime(...)`.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-jobs/src/queues/consumer.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-jobs/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(queues): add 4-queue Cloudflare Queues producer, consumers, and DLQ (PSH-16)"`.

---

### Task 17 (PSH-17): 5 Cloudflare Workflows for Long-Running Visits, Portals, Investigations & Origin Sweeps

**Linear Issue:** `PSH-17` (blocked by `PSH-1`, `PSH-4`, `PSH-5`, `PSH-7`, `PSH-8`, `PSH-9`, `PSH-10`, `PSH-25`, `PSH-15`, `PSH-16`)

**Files:**
- Create: `apps/worker-jobs/src/workflows/{website_visit,provider_portal,followup,investigation,origin_sweep,index}.ts`
- Modify: `apps/worker-jobs/wrangler.jsonc` (5 Workflows)
- Test: `apps/worker-jobs/src/workflows/workflows.test.ts`

**Interfaces:**
- Consumes: `WorkflowEntrypoint`, `BrowserBridgeClient` & `OriginProbeClient` (`packages/shared`), `packages/db`, `packages/core` (`PSH-25`), DOs, `EMAIL_WORKER`
- Produces: `WebsiteVisitWorkflow`, `ProviderPortalWorkflow`, `FollowUpWorkflow`, `InvestigationWorkflow`, `OriginSweepWorkflow`

- [ ] **Step 1: Write failing test** (`workflows.test.ts`) verifying **Review Focus #4** (container steps use `startTask` `202` + `step.waitForEvent()` + HMAC-authenticated `sendEvent` callback + timeout-fallback `getTaskStatus`, and every `step.do`/`waitForEvent` output serializes `< 64 KiB` JSON with zero binary buffers), **Review Focus #2** (`task_started` crash settles `unknown_external_state` without replay), `step.sleep` scanner/VT polling + `releaseAfterFailedInvestigation`, and guaranteed cleanup of `CoordinatorLockDO` slot + `LiveVisitHub.endVisit()`.
- [ ] **Step 2: Run test to verify failure** — `bun run cf:test -- apps/worker-jobs/src/workflows/workflows.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement all 5 `WorkflowEntrypoint` classes** with zero `@resvg/resvg-wasm` imports.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-jobs/src/workflows/workflows.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-jobs/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(workflows): add 5 Cloudflare Workflows for long-running jobs (PSH-17)"`.

---

### Task 18 (PSH-18): 3 Cloudflare Cron Triggers & Scale-to-Zero Cloudflare Containers Bridge

**Linear Issue:** `PSH-18` (blocked by `PSH-1`, `PSH-2`, `PSH-4`, `PSH-5`, `PSH-6`, `PSH-8`, `PSH-9`, `PSH-10`, `PSH-25`, `PSH-16`)

**Files:**
- Create: `apps/worker-jobs/src/cron/{index,ct_tick,nrd_fanout,mjp_tick,schedulers,maintenance}.ts`
- Modify: `apps/worker-jobs/src/index.ts`, `apps/worker-jobs/wrangler.jsonc` (3 Crons: `*/5 * * * *`, `0 */6 * * *`, `0 3 * * *`)
- Create: `apps/container-bridge/{Dockerfile,wrangler.jsonc,package.json,tsconfig.json}`, `apps/container-bridge/src/{worker,server,browser_handler,cf_browser_rendering,address_bar,origin_probe_handler,socks_handler}.ts`
- Test: `apps/worker-jobs/src/cron/cron.test.ts`, `apps/container-bridge/src/bridge.test.ts`

**Interfaces:**
- Consumes: `packages/db`, `packages/core` (`PSH-25`), `BrowserBridgeClient` & `OriginProbeClient` (`packages/shared`), `@cloudflare/containers`
- Produces: `handleScheduled` (3 Crons), `BridgeContainer` (`sleepAfter: "10m"`, supporting `BROWSER_BACKEND=fabric` & `cf_browser_rendering`, capture-time address-bar stamping, raw IPv4 TLS cert/kit-hash sweep, SOCKS5 Censys fetch)

- [ ] **Step 1: Write failing tests** (`cron.test.ts`, `bridge.test.ts`) verifying **Review Focus #5**: (a) only 3 Cron schedules exist (no `* * * * *`), (b) CT tailer persists cursors in D1 `ct_log_cursors` (0 KV writes) and both CT & NRD make 0 outbound fetches when active watches == 0, (c) NRD uses `DecompressionStream("gzip")` + `BULK_QUEUE` **25-domain** fan-out (`<= 125` subrequests/batch), (d) `origin_probe_handler` blocks private IPv4 and verifies TLS cert + kit hash, (e) `browser_handler` returns `202` + `{ taskId }`, emits HMAC callback + serves `GET /tasks/:taskId`, stamps address bar with XML-escaped URL, and unlinks `/tmp` uploads in `finally`.
- [ ] **Step 2: Run tests to verify failure** — `bun run cf:test -- apps/worker-jobs/src/cron/cron.test.ts && bun test apps/container-bridge/src/bridge.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement 3 Cron handlers and `apps/container-bridge`**.
- [ ] **Step 4: Verify** — `bun run cf:test -- apps/worker-jobs/src/cron/cron.test.ts && bun test apps/container-bridge/src/bridge.test.ts && bun run cf:typecheck && wrangler deploy --dry-run -c apps/worker-jobs/wrangler.jsonc && wrangler deploy --dry-run -c apps/container-bridge/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(daemons): add 3 Cron triggers and scale-to-zero Containers bridge (PSH-18)"`.

---

## Milestone 5: Vue 3 + ShadCN-Vue + TanStack Form Frontend

### Task 19 (PSH-19): Vue 3 + ShadCN-Vue + TanStack Form App Shell & Static Assets Integration

**Linear Issue:** `PSH-19` (blocked by `PSH-11`, `PSH-13`)

**Files:**
- Create: `apps/web/{package.json,vite.config.ts,tsconfig.json,components.json,index.html}`
- Create: `apps/web/src/{main.ts,App.vue}`, `apps/web/src/router/index.ts`, `apps/web/src/assets/globals.css`, `apps/web/src/lib/{api,i18n,query}.ts`
- Create: `apps/web/src/components/ui/*` (12 ShadCN-Vue primitives + `Select`, `Sonner`, `FormField.vue`)
- Create: `apps/web/src/components/{SiteLayout,LanguageSwitch,ExternalLinkConfirm,Address,JsonLd}.vue`
- Test: `apps/web/src/components/shell.test.ts`

**Interfaces:**
- Consumes: `@phishing/api-client` (`baseUrl: ""` same-origin on `apps/api`), `reka-ui`, `@tanstack/vue-form`, `@tanstack/vue-query`
- Produces: `apps/web/dist` static bundle consumed directly by `apps/api` Workers Static Assets (`spamreport.enflamemedia.com`), `FormField.vue`, `useLocale()`, operator route guard

- [ ] **Step 1: Write failing test** (`shell.test.ts`) verifying `SiteLayout.vue` shows `spamreport.enflamemedia.com` / `report@spamreport.enflamemedia.com`, `ExternalLinkConfirm.vue` blocks `javascript:`/`data:` URLs, `LanguageSwitch.vue` toggles `en`/`de`, and operator guard redirects to `/login?next=...`.
- [ ] **Step 2: Run test to verify failure** — `bun --cwd apps/web test src/components/shell.test.ts`. Expected: FAIL.
- [ ] **Step 3: Scaffold `apps/web`** outputting to `apps/web/dist` (no separate `apps/web/wrangler.jsonc`).
- [ ] **Step 4: Verify** — `bun --cwd apps/web run build && bun --cwd apps/web run typecheck && bun --cwd apps/web test && wrangler deploy --dry-run -c apps/api/wrangler.jsonc`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(web): scaffold Vue 3 + ShadCN-Vue + TanStack Form SPA for unified Static Assets (PSH-19)"`.

---

### Task 20 (PSH-20): Public Pages & Submission Workflows in Vue 3, ShadCN-Vue & TanStack Form

**Linear Issue:** `PSH-20` (blocked by `PSH-13`, `PSH-19`)

**Files:**
- Create: `apps/web/src/composables/{useAnalysisStream,useSubmissionDetail,useArchivedHtml,useCopy}.ts`
- Create: `apps/web/src/components/{submissions,reports,campaigns,providers}/*.vue` (including `SafeMarkdown.vue`)
- Create: `apps/web/src/views/{HomeView,InfoView,GuideView,ReportsListView,ReportDetailView,SubmissionDetailView,CampaignPublicView,ProvidersListView,ProviderDetailView}.vue`
- Test: `apps/web/src/views/public_views.test.ts`

**Interfaces:**
- Consumes: `@phishing/api-client`, `@tanstack/vue-form`, `@tanstack/vue-query`, ShadCN-Vue primitives, `/api/stream/:id` SSE
- Produces: All 11 public Vue views + `LiveConsole` mount slot in `SubmissionDetailView.vue`

- [ ] **Step 1: Write failing test** (`public_views.test.ts`) verifying `SubmissionForm.vue` TanStack Form Zod validation (including 25 MiB `.eml` check & optional Cloudflare Turnstile widget when `VITE_TURNSTILE_SITE_KEY` is configured), SSE stream consumption + terminal `["submission", id]` TanStack Query invalidation + unmount cleanup, **Review Focus #3** (`ArchivedFrame.vue` `<iframe sandbox="" referrerpolicy="no-referrer">` + `SafeMarkdown.vue` stripping `<img src=x onerror=alert(1)>` & `<script>` with zero `v-html`), and report filter URL sync.
- [ ] **Step 2: Run test to verify failure** — `bun --cwd apps/web test src/views/public_views.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement all public Vue 3 views, composables, TanStack Forms, and `SafeMarkdown.vue`**.
- [ ] **Step 4: Verify** — `bun --cwd apps/web run typecheck && bun --cwd apps/web test src/views/public_views.test.ts && bun --cwd apps/web run build`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(web): port all public pages and TanStack Form submissions to Vue 3 (PSH-20)"`.

---

### Task 21 (PSH-21): Interactive Live Browser Console Component in Vue 3 (`LiveVisitHub` WebSocket)

**Linear Issue:** `PSH-21` (blocked by `PSH-10`, `PSH-19`)

**Files:**
- Create: `apps/web/src/components/live_visit/{geometry,keys,input_queue,live_state,live_channel,useLiveVisit,useLiveDriver}.ts`
- Create: `apps/web/src/components/live_visit/{LiveConsole,LiveScreen,ConsoleControls,ConsoleStatus,VisitLog}.vue`
- Modify: `apps/web/src/views/SubmissionDetailView.vue`
- Test: `apps/web/src/components/live_visit/{geometry,keys,input_queue,live_state,live_channel,LiveConsole}.test.ts`

**Interfaces:**
- Consumes: `packages/shared/src/live_visit`, `wss://<origin>/api/live/:id/socket`, `@tanstack/vue-form`
- Produces: `<LiveConsole :submission-id="id" :active="isLive" @ended="refetchSubmission" />`

- [ ] **Step 1: Write failing tests** porting all 5 pure unit suites + `LiveConsole.test.ts` asserting binary JPEG canvas rendering (`bitmap.close()`), responsive scaling, `take`/`release`/`message` TanStack Form, `ended` event triggering `["submission", id]` TanStack Query invalidation, and unmount WebSocket close.
- [ ] **Step 2: Run tests to verify failure** — `bun --cwd apps/web test src/components/live_visit/`. Expected: FAIL.
- [ ] **Step 3: Implement pure modules, Vue composables, and Live Console SFCs** wired into `SubmissionDetailView.vue`.
- [ ] **Step 4: Verify** — `bun --cwd apps/web run typecheck && bun --cwd apps/web test src/components/live_visit/ && bun --cwd apps/web run build`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(web): port Live Browser Console to Vue 3 with end-of-visit auto-refresh (PSH-21)"`.

---

### Task 22 (PSH-22): Operator Console & Workflows in Vue 3, ShadCN-Vue & TanStack Form

**Linear Issue:** `PSH-22` (blocked by `PSH-12`, `PSH-13`, `PSH-19`)

**Files:**
- Create: `apps/web/src/views/LoginView.vue`, `apps/web/src/views/operator/{OperatorLayout,OperatorCampaignsView,OperatorCampaignDetailView,OperatorApprovalsView,OperatorBrandsView,OperatorRetriesView,OperatorWatchesView}.vue`
- Create: `apps/web/src/components/operator/{OperatorNav,LogoutButton,DraftedMail,UpcomingSteps,BrandOwners,MjpSessionPanel,MjpReferralSection,RebuildCampaignsButton,RetractionDialog}.vue`
- Test: `apps/web/src/views/operator/operator_views.test.ts`

**Interfaces:**
- Consumes: `@phishing/api-client` (`/api/auth/*`, `/api/operator/*`), `@tanstack/vue-form`, `@tanstack/vue-query`, ShadCN-Vue `AlertDialog`
- Produces: Lazy-loaded `/operator/*` workspace & `/login`

- [ ] **Step 1: Write failing test** (`operator_views.test.ts`) verifying login TanStack Form 401/429 handling, auth guard redirect, `queryClient.clear()` on logout, `AlertDialog` confirmation gating drafted-mail send / MJP queue / retraction, and brand/watch CRUD forms.
- [ ] **Step 2: Run test to verify failure** — `bun --cwd apps/web test src/views/operator/operator_views.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `LoginView.vue` and all 6 lazy-loaded operator views & sub-components**.
- [ ] **Step 4: Verify** — `bun --cwd apps/web run typecheck && bun --cwd apps/web test src/views/operator/operator_views.test.ts && bun --cwd apps/web run build`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(web): port operator console, approvals, brands, watches, and MJP referrals to Vue 3 (PSH-22)"`.

---

## Milestone 6: Data Migration, E2E Verification & Production Cutover

### Task 23 (PSH-23): SQLite-to-D1 & Local-Blob-to-R2 Zero-Data-Loss Migration Tooling

**Linear Issue:** `PSH-23` (blocked by `PSH-2`, `PSH-3`)

**Files:**
- Create: `scripts/cf-migration/{migrate_sqlite_to_d1,migrate_blobs_to_r2,verify_parity}.ts`
- Test: `scripts/cf-migration/migration.test.ts`

**Interfaces:**
- Consumes: Legacy read-only SQLite snapshot (`bun:sqlite` `{ readonly: true, safeIntegers: true }`), `packages/db` schema & `packD1Json` (`64 KiB` spill threshold), `aws4fetch` / Wrangler D1
- Produces: Resumable CLI migration & parity audit toolkit

- [ ] **Step 1: Write failing test** (`migration.test.ts`) seeding a legacy SQLite DB with **Review Focus #1** (`id = 720575940379279361n` AND a 1.5 MiB `analysis_runs.output` JSON row) + disk blobs/samples, migrating twice (idempotency), asserting every emitted SQL statement is `< 90 KiB`, and passing `verify_parity.ts` with 0 errors and 100% R2 + `$r2Ref` parity.
- [ ] **Step 2: Run test to verify failure** — `bun test scripts/cf-migration/migration.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement `migrate_sqlite_to_d1.ts`, `migrate_blobs_to_r2.ts`, and `verify_parity.ts`**.
- [ ] **Step 4: Verify** — `bun test scripts/cf-migration/migration.test.ts && bun run cf:typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(migration): add idempotent SQLite-to-D1 (+ $r2Ref spill) and Disk-to-R2 CLI (PSH-23)"`.

---

### Task 24 (PSH-24): Miniflare E2E Suite, Observability, Bundle Audit & Staged Cutover Runbook

**Linear Issue:** `PSH-24` (blocked by `PSH-11`, `PSH-12`, `PSH-14`, `PSH-15`, `PSH-16`, `PSH-17`, `PSH-18`, `PSH-20`, `PSH-21`, `PSH-22`, `PSH-23`)

**Files:**
- Create: `packages/core/src/monitoring/{github_reporter,github_reporter.test}.ts` (exception-only `ctx.waitUntil` reporter backed by D1 `error_report_dedupe`, zero Tail Worker!)
- Create: `tests/cf-e2e/{submission_lifecycle,email_pipeline,operator_workflow,bundle_audit}.test.ts`
- Create: `scripts/cf-deploy.ts`, `docs/runbooks/cloudflare-cutover.md`
- Modify: `package.json` (`cf:verify-all`)

**Interfaces:**
- Consumes: All 4 Workers (`api`, `worker-realtime`, `worker-email`, `worker-jobs`), `apps/container-bridge`, `apps/web/dist`, `scripts/cf-migration/*`
- Produces: `bun run cf:verify-all`, `scripts/cf-deploy.ts --env staging|production`, `docs/runbooks/cloudflare-cutover.md` (subdomain-isolated `spamreport.enflamemedia.com` DNS/MX/SPF/DKIM/DMARC)

- [ ] **Step 1: Write failing tests** (`github_reporter.test.ts` & `tests/cf-e2e/*.test.ts`) verifying secret scrubbing (`x-atok`/`vses2`/`Authorization`/`Cookie`), full submission -> Queue -> Workflow -> DO SSE/WS -> OG PNG lifecycle, Email Routing (`report@spamreport.enflamemedia.com`) -> Email Sending -> reply/bounce lifecycle, operator login -> approval -> MJP PDF -> retraction lifecycle, and **Review Focus #5** (`bundle_audit.test.ts` confirming all 4 Worker bundles fit size budgets with zero forbidden Node/Bun imports and zero `@resvg/resvg-wasm` in `worker-jobs`/`worker-email`).
- [ ] **Step 2: Run tests to verify failure** — `bun run cf:test -- packages/core/src/monitoring/ tests/cf-e2e/`. Expected: FAIL.
- [ ] **Step 3: Implement `github_reporter.ts`, `scripts/cf-deploy.ts`, `docs/runbooks/cloudflare-cutover.md`, and `cf:verify-all`**.
- [ ] **Step 4: Run full verification gate** — `bun run cf:verify-all`. Expected: PASS (exit code 0).
- [ ] **Step 5: Commit** — `git commit -m "feat(cf): add multi-worker E2E suite, exception-only error reporter, bundle audit, and cutover runbook (PSH-24)"`.
