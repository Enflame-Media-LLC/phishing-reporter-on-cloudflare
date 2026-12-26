# Phishing Support (`spamreport.enflamemedia.com`) — Cloudflare-Native Architecture & Migration Design

**Date:** 2026-12-25 (Revised after Adversarial Audit Passes 1–3 — Converged)
**Status:** Approved (`Native` execution selected by user)
**Target Site Address:** `https://spamreport.enflamemedia.com`
**Target Mail Subdomain:** `spamreport.enflamemedia.com` (`support@`, `report@`, `abuse-<token>@`, `bounces@` — isolated from apex `enflamemedia.com` MX)
**Repository:** `/volume1/Projects/phishing`
**Linear Team / Project:** `PSH` / `P-PSH-8` (*Cloudflare Native Migration*, `PSH-1` – `PSH-25`)

---

## 1. Intent & Why

Phishing Support currently runs as a self-hosted monolith inside Docker on Bun: a custom Node HTTP server (`src/server.ts`) hosting Next.js 16 + `next-ws`, spawning a long-lived child Bun worker (`src/worker.ts`) backed by a local SQLite file (`bun:sqlite`), local-disk content-addressed blobs, local-disk malware samples, native `sharp` (libvips), `imapflow`, a self-hosted Postfix container (`docker/mailer`), and an external Browser Fabric relay.

This migration converts Phishing Support to a **Cloudflare-native, cost-optimized architecture** deployed at **`https://spamreport.enflamemedia.com`**:
- **Unified Edge Web & API Worker (`apps/api`):** Hono.js + `@hono/zod-openapi` (OpenAPI 3.1) + **Cloudflare Workers Static Assets** serving `apps/web/dist` directly (zero extra front-proxy Worker hop; static assets served free at edge!) + streaming `HTMLRewriter` OG/SEO `<meta>` injection on `/submissions/:id` and `/campaigns/:id` HTML requests (cached in `caches.default`) + D1 existence pre-check before DO instantiation
- **Frontend (`apps/web`):** Vue 3 + Vite + Tailwind CSS v4 + ShadCN-Vue (`reka-ui`) + TanStack Form + TanStack Query + generated OpenAPI TypeScript SDK (`@phishing/api-client`) + opt-in Cloudflare Turnstile on public submissions
- **Database:** Cloudflare D1 (`drizzle-orm/d1`) with `TEXT` 64-bit Snowflake IDs, `db.batch()` + CAS persistence, transparent `> 256 KiB` R2 JSON overflow (`$r2Ref`) across all 5 large-JSON tables (`analysis_runs`, `submissions`, `abuse_reports`, `abuse_provider_runs`, `jobs`), and `ct_log_cursors` / `error_report_dedupe` tables
- **Object Storage:** Cloudflare R2 (`ARTIFACTS_BUCKET` & private `SAMPLES_BUCKET` with lifecycle retention)
- **Messaging & Orchestration:** **3 Lean Cloudflare Queues + 1 DLQ** (`psh-priority-queue`, `psh-bulk-queue` [`max_batch_size: 5` paired with 25-domain NRD batches = `<= 125` subrequests/invocation], `psh-visit-queue`, `psh-dead-letter-queue`), **5 Cloudflare Workflows** (using async `202` + `step.waitForEvent()` + fallback `getTaskStatus` poll so no HTTP connection is ever held open across multi-minute container runs!), **3 Cloudflare Cron Triggers** (`*/5 * * * *`, `0 */6 * * *`, `0 3 * * *` — no wasteful 1-minute cron!)
- **Real-Time, Locks & Rate Limits:** Cloudflare Durable Objects (`LiveVisitHub` WebSocket Hibernation with `MAX_VIEWERS = 50` & `MAX_VIEWERS_PER_IP = 5`, `RunStreamHub` in-memory ring buffer, lean `CoordinatorLockDO`) + **native Cloudflare Workers Rate Limiting bindings** (`LOGIN_RATE_LIMITER`, `SUBMISSION_RATE_LIMITER`) + opt-in Turnstile
- **Email (`spamreport.enflamemedia.com` subdomain-isolated):** Cloudflare Email Routing (`postal-mime`) + Cloudflare Email Sending (dual `Reply-To` + provider `Message-ID` correlation)
- **Supporting Services:** Cloudflare Images (skip-when-fits, `<= 2` passes, ingest-once favicons) + lazy WASM OG renderer (`@phishing/core/images/og`), Cloudflare AI Gateway, Cloudflare Edge Cache API (`caches.default`, free for public cacheable routes), Cloudflare KV (low-write caches only), `cloudflare:sockets` (WHOIS port 43), Cloudflare Containers (`apps/container-bridge`, `sleepAfter: "10m"`, supporting Browser Fabric + optional Cloudflare Browser Rendering staging fallback), native Workers Logs + exception-only `ctx.waitUntil` GitHub error reporting (no always-on Tail Worker!).

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Full functional parity** across all public reporting, website/email analysis, live interactive browser console, campaign grouping, provider takedown automation, criminal/MJP referrals, brand reporting, threat feeds (MISP/CSV), and operator workflows at `https://spamreport.enflamemedia.com`.
2. **Cloudflare-native execution** with zero `bun:sqlite`, `node:fs`, `node:dns`, `sharp`, `imapflow`, `nodemailer`, `next`, or `next-ws` in any deployed Worker.
3. **Minimal Cloudflare resource footprint & billing efficiency**: 4 Workers (not 6+), 4 Queues (not 9), 3 Crons starting at `*/5` (not `* * * * *`), zero Tail Worker invocation doubling, zero KV write storms, zero unnecessary `env.IMAGES` transforms, and free Edge Cache (`caches.default`) for public cacheable routes.
4. **Domain & subdomain safety**: Isolate all Email Routing/Sending MX/SPF/DKIM/DMARC records and host-only operator cookies strictly to `spamreport.enflamemedia.com` so apex `enflamemedia.com` mail and sibling subdomains are never impacted.
5. **Zero data loss** for existing SQLite records (including `> 2^53` Snowflake IDs and `> 1 MB` JSON rows) and local disk blobs/samples.

### Non-Goals
- Redesigning domain reporting rules (provider playbooks, XARF specs, campaign linking heuristics, or MJP legal workflows).
- Replacing Browser Fabric's headful Chrome / `llm-captcha` / Tor & residential egress in production where phishing kits cloak headless datacenter Chrome (Cloudflare Browser Rendering is provided strictly as an opt-in staging/direct fallback).
- Touching apex `enflamemedia.com` email routing or adding multi-tenant user accounts beyond operator auth + optional Cloudflare Access.

### Anti-Goals (Failure Modes Explicitly Prevented)
- **Silent 64-bit Snowflake ID truncation in D1:** All Snowflake IDs stored as `TEXT` (`d1SnowflakeId`).
- **D1 1 MB row limit / 100 KB SQL statement failures:** Automatic R2 overflow (`$r2Ref` > `256 KiB` at runtime, `> 64 KiB` during migration) + `stripInputImages` on write.
- **D1 100-bind-parameter crashes:** Automatic `chunkArray(..., 50)` on every `inArray` query.
- **Worker 128 MB RAM OOMs:** Streaming `level: 0` `ZipWriter` (`evidence.zip`) cached in R2 + 25 MiB streaming `.eml` upload cap.
- **Cloudflare resource/cost waste:** Eliminated redundant front Worker, Tail Worker, 5 extra Queues, `* * * * *` Cron, per-chunk DO storage writes, per-IP rate-limit DO proliferation, KV CT cursors, and redundant `env.IMAGES` calls.
- **Broken transactional invariants:** All 68 sync transactions replaced with D1 `db.batch()`, `WHERE` CAS guards, and `CoordinatorLockDO`.
- **DO proliferation & single-IP slot exhaustion:** `apps/api` validates `isId(id)` + D1 record existence before instantiating `RUN_STREAM_HUB` or `LIVE_VISIT_HUB` (404 scanners never spawn DOs), and `LiveVisitHub` enforces `MAX_VIEWERS_PER_IP = 5`.
- **Workflow->Container HTTP timeouts & Queue subrequest overflows:** Container tasks return `202 Accepted` and resume Workflows via HMAC-authenticated `step.waitForEvent()` (+ fallback `getTaskStatus` poll), and `psh-bulk-queue` pairs `max_batch_size: 5` with 25-domain NRD chunks (`<= 125` subrequests/invocation).
- **Broken SPA social previews:** `HTMLRewriter` injects case-specific `<title>` and `<meta property="og:*">` tags on `/submissions/:id` and `/campaigns/:id` HTML requests (cached 60s in `caches.default`).
- **Self-targeting SSRF / cookie leaks:** `ownServiceDomains` blocks `spamreport.enflamemedia.com`, and session cookies omit `Domain=` (strictly host-only).

---

## 3. Approaches Considered

| Approach | Summary | Trade-Offs | Verdict |
|---|---|---|---|
| **A. OpenNext / Next.js on Workers** | Keep Next.js 16 + React via `@opennextjs/cloudflare`. | Fails Vue 3 / ShadCN-Vue / TanStack Form / Hono OpenAPI requirements; `next-ws` unsupported. | **Rejected** |
| **B. Over-Segmented 7-Worker / 9-Queue / Always-On Tail Architecture** | Separate front Worker, separate Tail Worker, 9 Queues, 1-minute Cron, KV CT cursors, per-IP rate-limit DOs. | Doubles Worker invocations on API & healthy traffic, wastes ~345k KV writes/month on eventually-consistent cursors, risks botnet DO proliferation, and doubles infrastructure to manage. | **Rejected (Refined in Audit Pass 1)** |
| **C. Lean 4-Worker + Unified Static Assets + 4-Queue + 5-Workflow + Scale-to-Zero Container Architecture (Chosen)** | `apps/api` (Hono OpenAPI + `apps/web/dist` Static Assets), `apps/worker-realtime` (3 DOs), `apps/worker-email` (Email Routing & Sending), `apps/worker-jobs` (4 Queues, 5 Workflows, 3 Crons), plus scale-to-zero `apps/container-bridge`. | Optimal balance of strict bundle/failure isolation, minimal Cloudflare billing footprint, zero timeouts on long jobs, free edge static asset serving, and clean single-origin cookies. | **Selected** |

---

## 4. Target System Architecture (`spamreport.enflamemedia.com`)

```mermaid
flowchart TB
    Browser["Browsers -> https://spamreport.enflamemedia.com"] --> API["apps/api (Unified Edge Worker)\nHono.js + OpenAPI 3.1 + Workers Static Assets (apps/web/dist)\nNative Rate Limiters + caches.default + Edge SEO/OG"]
    Browser <-->|"WebSocket / SSE"| RT["apps/worker-realtime\nDurable Objects:\nLiveVisitHub | RunStreamHub | CoordinatorLockDO"]

    EmailIn["Inbound Email\nreport@ / abuse-*@ / bounces@\nspamreport.enflamemedia.com"] --> EmailW["apps/worker-email\nCloudflare Email Routing (postal-mime)\n+ Email Sending Binding"]
    EmailW -->|"Outbound Reports\nsupport@spamreport.enflamemedia.com"| EmailOut["Provider Abuse Desks\n(Cloudflare Email Sending)"]

    API <--> D1[("Cloudflare D1\n(Drizzle ORM, TEXT Snowflake IDs,\nct_log_cursors, error_report_dedupe)")]
    API <--> R2A[("Cloudflare R2\nARTIFACTS_BUCKET\n(blobs + $r2Ref overflow + zip cache)")]
    API <--> KV[("Cloudflare KV\nAPP_CACHE_KV\n(low-write: JWKS, WHOIS, NRD ETags)")]
    API -->|"Enqueue"| Queues["4 Cloudflare Queues\npriority | bulk | visit | dlq"]
    API <--> RT
    EmailW <--> D1
    EmailW <--> R2A
    EmailW -->|"Enqueue"| Queues

    Cron["3 Cron Triggers\n*/5m | */6h | daily 03:00"] --> Queues
    Queues --> JobsW["apps/worker-jobs\nQueue Consumers + Crons"]
    JobsW --> Workflows["5 Cloudflare Workflows\nVisit | Portal | FollowUp |\nInvestigation | OriginSweep"]
    JobsW <--> D1
    JobsW <--> R2A
    JobsW <--> R2S[("Cloudflare R2\nSAMPLES_BUCKET\n(AES 'infected' ZIPs + Lifecycle)")]
    JobsW -->|"Send Email RPC"| EmailW
    JobsW -->|"Publish / Locks"| RT
    JobsW --> AIGW["Cloudflare AI Gateway"]
    JobsW --> Images["Cloudflare Images\n(skip-when-fits, <= 2 passes)"]
    JobsW --> DoH["Cloudflare DoH (1.1.1.1)\n+ cloudflare:sockets (Port 43)"]
    Workflows --> Containers["apps/container-bridge\nCloudflare Containers (sleepAfter: 10m)\nBrowser Fabric / CF Browser Rendering\nAddress-Bar Stamping & Raw TLS/SOCKS5"]
    Containers <--> Fabric["Browser Fabric\n(Headful Chrome, llm-captcha,\nTor & Residential Egress)"]
```

---

## 5. Architectural Decisions by Subsystem

### 5.1 Workspace & Worker Topology (4 Workers + 1 Scale-to-Zero Container)
- `packages/shared` — Snowflake IDs, `CloudflareEnv`, `QueueTier` (`priority`|`bulk`|`visit`), `QueueJobMessage`, `LiveVisit` protocol, `BrowserBridgeClient` & `OriginProbeClient` interfaces.
- `packages/db` — Drizzle D1 schema (`d1SnowflakeId` `TEXT`, `ct_log_cursors`, `error_report_dedupe`, `mail_ingest.ingest_key`), baseline D1 migration, R2 `BlobStore` / `SampleStore` / `json_overflow` (`$r2Ref`), and async D1 repositories.
- `packages/core` — Request-scoped `AsyncLocalStorage<CoreRuntime>` (`PSH-25`), env-driven `spamreport.enflamemedia.com` `serviceIdentity`, DoH DNS, `cloudflare:sockets` Port 43 WHOIS, `ImageProcessor` (+ separate lazy `@phishing/core/images/og` subpath), Web Crypto auth, AI Gateway client, `postal-mime` & RFC 5322/XARF composer, Queue producer, exception-only GitHub error reporter, and tree-shakeable domain subpath exports.
- `packages/api-client` — Generated OpenAPI 3.1 SDK (`openapi-typescript` + `openapi-fetch`).
- `apps/web` — Pure Vite + Vue 3 + Tailwind CSS v4 + ShadCN-Vue + TanStack Form + TanStack Query SPA compiling to `apps/web/dist`.
- `apps/api` — Unified Hono OpenAPI Worker + Workers Static Assets (`directory: "../web/dist"`) + edge SEO/OG routes (`/robots.txt`, `/sitemap.xml`, `/opengraph-image`, `/submissions/:id/opengraph-image`) + native Rate Limiters (`LOGIN_RATE_LIMITER`, `SUBMISSION_RATE_LIMITER`).
- `apps/worker-realtime` — `LiveVisitHub` (WebSocket Hibernation), `RunStreamHub` (in-memory 500-event ring buffer + milestone storage), `CoordinatorLockDO` (`lock:<key>` with alarm cleanup + singleton `pool:global`).
- `apps/worker-email` — Cloudflare Email Routing `email()` handler + Cloudflare Email Sending RPC (`sendAbuseMail`).
- `apps/worker-jobs` — 4 Queue consumers (`priority`, `bulk`, `visit`, `dlq`), 5 Workflows, 3 Cron Triggers (`*/5 * * * *`, `0 */6 * * *`, `0 3 * * *`).
- `apps/container-bridge` — Cloudflare Containers (`sleepAfter: "10m"`) for Browser Fabric CDP (or `BROWSER_BACKEND=cf_browser_rendering`), screenshot address-bar compositing, raw IPv4 TLS origin sweeps, and SOCKS5 Censys egress.

### 5.2 Database, Storage & Large-Payload Safety
- **Snowflake `TEXT` IDs** prevent D1 JSON number truncation (`> 2^53 - 1`).
- **68 Sync Transactions → D1 `db.batch()` + `WHERE` CAS + `CoordinatorLockDO`** preserve idempotency and single-submission guarantees.
- **`chunkArray(..., 50)`** prevents D1's 100-bind-parameter error on bulk `IN (...)` queries.
- **`packD1Json`/`unpackD1Json` (`$r2Ref`)** spills JSON `> 256 KiB` at runtime (`> 64 KiB` in migration) into `ARTIFACTS_BUCKET`, eliminating D1's 1 MB row limit and 100 KB SQL statement limit.
- **R2 `ARTIFACTS_BUCKET` & `SAMPLES_BUCKET`** remain strictly private, with R2 Lifecycle Rules enforcing `SAMPLE_RETENTION_DAYS` and daily orphan sweeps honoring `$r2Ref` pointers + 24h upload grace period.

### 5.3 Email Subdomain Isolation (`spamreport.enflamemedia.com`)
- All Email Routing MX records and Email Sending SPF/DKIM/DMARC records live strictly on the **`spamreport.enflamemedia.com`** subdomain (`report@`, `support@`, `abuse-<token>@`, `bounces@`), leaving `enflamemedia.com` apex mail completely untouched.
- Outbound `sendAbuseMail` persists BOTH our generated `Message-ID` AND any provider-assigned `messageId` returned by `EMAIL_SENDER.send()` alongside cryptographic `Reply-To: abuse-<48-hex>@spamreport.enflamemedia.com`, and gates Milestone 4 with an early live staging smoke check (`scripts/cf-email-smoke.ts`).

### 5.4 Caching, Observability & Security Discipline
- **Free Edge Cache (`caches.default`)** serves public `/feeds/*`, `/api/favicons/:domain`, `/sitemap.xml`, OG PNGs, rewritten `/submissions/:id` HTML, AND per-domain DoH DNS lookups (+ bounded 500-entry isolate LRU) instead of burning KV reads/writes (saving ~600k+ KV writes/month during NRD & liveness runs!).
- **KV (`APP_CACHE_KV`)** is restricted strictly to low-write, low-cardinality caches (CF Access JWKS 1h, ~1,500 TLD WHOIS referrals 24h, NRD ETags 6h). CT cursors and error deduplication live in strongly consistent D1 tables (`ct_log_cursors`, `error_report_dedupe`).
- **Host-only session cookies** (`HttpOnly; SameSite=Lax; Secure; Path=/`, NO `Domain=`) prevent leakage to sibling `enflamemedia.com` subdomains; mutating cookie requests enforce CSRF `Origin`/`Sec-Fetch-Site` checks.
- **Native Workers Logs (`observability: { enabled: true }`)** + exception-only `ctx.waitUntil(reportProductionError(...))` eliminate Tail Worker invocation doubling.

---

## 6. Global Constraints

1. **Zero Node/Bun-only runtime APIs in deployed Workers:** No `bun:sqlite`, `node:fs`, `node:child_process`, `node:dns`, `sharp`, `imapflow`, `nodemailer`, `next`, or `next-ws` in `apps/api`, `apps/worker-jobs`, `apps/worker-email`, or `apps/worker-realtime`, and zero `@resvg/resvg-wasm` inside `apps/worker-jobs` or `apps/worker-email`.
2. **64-bit Snowflake ID fidelity:** Stored as `TEXT` in D1 and decimal `string` in OpenAPI JSON; decoded to `bigint` via `parseId`/`isId`.
3. **D1 hard-limit guards:** `chunkArray(..., 50)` on all `inArray` queries; `packD1Json`/`unpackD1Json` (`> 256 KiB` runtime / `> 64 KiB` migration) on large JSON columns.
4. **Atomic state transitions:** Every former `db.transaction` uses D1 `db.batch()`, guarded `WHERE` CAS (`changes === 1`), or `CoordinatorLockDO`.
5. **Domain & cookie isolation:** Default `SITE_URL=https://spamreport.enflamemedia.com`, subdomain-only mail on `spamreport.enflamemedia.com`, host-only session cookies (no `Domain=`), and `isOwnServiceHost` blocking `spamreport.enflamemedia.com`.
6. **Typed OpenAPI contract & Vue form stack:** All Vue API calls use `@phishing/api-client`; all forms use `@tanstack/vue-form` + Zod + ShadCN-Vue (`reka-ui`).
7. **Verification gates:** Every task passes `bun run cf:typecheck`, `vue-tsc` (for `apps/web`), linter, Vitest/Miniflare tests, and `wrangler deploy --dry-run`.

---

## 7. Execution Plan & Linear Structure (`Native` Execution)

Organized into **6 Milestones / 25 PRD Issues (`PSH-1` – `PSH-25`)** under Linear Project `P-PSH-8`:
- **M1:** Foundation & Cloudflare Infrastructure (`PSH-1` – `PSH-3`)
- **M2:** Data Layer, Runtime Portability & Core Domain Port (`PSH-4` – `PSH-8`, `PSH-25`)
- **M3:** Hono OpenAPI API & Realtime Durable Objects (`PSH-9` – `PSH-13`)
- **M4:** Email Routing/Sending, 4 Queues, 5 Workflows, 3 Crons & Container Bridge (`PSH-14` – `PSH-18`)
- **M5:** Vue 3 + ShadCN-Vue + TanStack Form Frontend (`PSH-19` – `PSH-22`)
- **M6:** Data Migration, E2E Verification, Bundle Audit & Cutover (`PSH-23` – `PSH-24`)
