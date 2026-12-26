import type { QueueJobMessage } from "./queues";

export const DEFAULT_SITE_URL = "https://spamreport.enflamemedia.com";
export const DEFAULT_REPLY_DOMAIN = "spamreport.enflamemedia.com";
export const DEFAULT_INTAKE_ADDRESS = "report@spamreport.enflamemedia.com";
export const DEFAULT_MAIL_FROM = "support@spamreport.enflamemedia.com";
export const DEFAULT_MAIL_RETURN_PATH = "bounces@spamreport.enflamemedia.com";

/** Cloudflare Workers native Rate Limiting binding (`ratelimits` in `wrangler.jsonc`). */
export interface RateLimitBinding {
	limit(options: { key: string }): Promise<{ success: boolean }>;
}

/** Cloudflare Email Sending binding (`send_email` in `wrangler.jsonc`). */
export interface EmailSendBinding {
	send(message: unknown): Promise<{ messageId?: string } | void>;
}

/** Minimal Cloudflare Workflows binding contract used by Queue producers/consumers. */
export interface WorkflowBinding<TParams = Record<string, unknown>> {
	create(options?: { id?: string; params?: TParams }): Promise<{ id: string }>;
	get(id: string): Promise<{
		id: string;
		status(): Promise<{ status: string; output?: unknown; error?: string }>;
		sendEvent(options: { type: string; payload?: unknown }): Promise<void>;
	}>;
}

/** RPC Service Binding contract exposed by `apps/worker-email`. */
export interface EmailWorkerService {
	sendAbuseMail(payload: {
		from: string;
		to: string[];
		replyTo: string;
		rawMimeBase64: string;
		messageId: string;
	}): Promise<
		| { ok: true; providerMessageId?: string }
		| { ok: false; kind: "permanent" | "temporary" | "unknown"; detail: string }
	>;
}

/**
 * Canonical Cloudflare Worker bindings shared across `apps/api`, `apps/worker-jobs`,
 * `apps/worker-email`, and `apps/worker-realtime`. Individual Workers bind the subset
 * declared in their `wrangler.jsonc`.
 */
export interface CloudflareEnv {
	// Core data & storage bindings
	DB: D1Database;
	ARTIFACTS_BUCKET: R2Bucket;
	SAMPLES_BUCKET?: R2Bucket;
	APP_CACHE_KV: KVNamespace;
	IMAGES?: ImagesBinding;
	ASSETS?: Fetcher;

	// Native Rate Limiters (apps/api)
	LOGIN_RATE_LIMITER?: RateLimitBinding;
	SUBMISSION_RATE_LIMITER?: RateLimitBinding;

	// Lean 3-tier Queue producers (DLQ is consumer-only on apps/worker-jobs)
	PRIORITY_QUEUE?: Queue<QueueJobMessage>;
	BULK_QUEUE?: Queue<QueueJobMessage>;
	VISIT_QUEUE?: Queue<QueueJobMessage>;

	// Durable Object namespaces (hosted by apps/worker-realtime)
	RUN_STREAM_HUB?: DurableObjectNamespace;
	LIVE_VISIT_HUB?: DurableObjectNamespace;
	COORDINATOR_LOCK_DO?: DurableObjectNamespace;

	// 5 Cloudflare Workflows (hosted by apps/worker-jobs)
	WEBSITE_VISIT_WORKFLOW?: WorkflowBinding;
	PROVIDER_PORTAL_WORKFLOW?: WorkflowBinding;
	FOLLOWUP_WORKFLOW?: WorkflowBinding;
	INVESTIGATION_WORKFLOW?: WorkflowBinding;
	ORIGIN_SWEEP_WORKFLOW?: WorkflowBinding;

	// Service & Container bindings
	EMAIL_SENDER?: EmailSendBinding;
	EMAIL_WORKER?: Fetcher & Partial<EmailWorkerService>;
	BRIDGE_CONTAINER?: DurableObjectNamespace;

	// Public & subdomain config vars
	ENVIRONMENT?: "development" | "staging" | "production";
	SITE_URL?: string;
	REPLY_DOMAIN?: string;
	INTAKE_ADDRESS?: string;
	MAIL_FROM?: string;
	MAIL_RETURN_PATH?: string;
	OWN_SERVICE_DOMAINS?: string;

	// Runtime secrets (set via `wrangler secret put` or `.dev.vars` ONLY)
	OPERATOR_PASSWORD?: string;
	ABUSE_TRACKING_TOKEN_SECRET?: string;
	INTERNAL_CALLBACK_SECRET?: string;
	CF_ACCESS_TEAM_DOMAIN?: string;
	CF_ACCESS_AUD?: string;
	TURNSTILE_SECRET_KEY?: string;

	OPENAI_API_KEY?: string;
	OPENAI_API_BASE_URL?: string;
	OPENAI_MODEL?: string;
	AI_GATEWAY_BASE_URL?: string;
	CF_AIG_TOKEN?: string;

	BROWSER_BACKEND?: "fabric" | "cf_browser_rendering";
	FABRIC_API_URL?: string;
	FABRIC_PROJECT?: string;
	FABRIC_CF_ACCESS_CLIENT_ID?: string;
	FABRIC_CF_ACCESS_CLIENT_SECRET?: string;

	ABUSE_CLOUDFLARE_ACCOUNT_ID?: string;
	ABUSE_CLOUDFLARE_LOGIN_EMAIL?: string;
	ABUSE_CLOUDFLARE_LOGIN_PASSWORD?: string;
	ABUSE_REPORTER_PHONE?: string;
	GNAME_REPORTER_EMAIL?: string;

	URLSCAN_API_KEY?: string;
	VIRUSTOTAL_API_KEY?: string;
	CENSYS_API_TOKEN?: string;
	CENSYS_PROXY_URL?: string;
	MALWAREBAZAAR_AUTH_KEY?: string;
	URLHAUS_AUTH_KEY?: string;
	TRIAGE_API_KEY?: string;
	SPAMHAUS_SUBMISSION_API_KEY?: string;
	CZDS_USERNAME?: string;
	CZDS_PASSWORD?: string;

	CT_TAILER_ENABLED?: string;
	NRD_WATCHER_ENABLED?: string;
	NRD_NS_PIVOT_ENABLED?: string;
	APWG_REPORT_MAIL_ENABLED?: string;
	PUBLIC_FEEDS_ENABLED?: string;
	EXFILTRATION_PUBLIC_UPLOAD_PROVIDERS?: string;
	ESET_SAMPLE_SUBMISSION_ENABLED?: string;
	SAMPLE_RETENTION_DAYS?: string;

	REFERRAL_COMPLAINANT_NAME?: string;
	REFERRAL_COMPLAINANT_ADDRESS?: string;
	REFERRAL_COMPLAINANT_PHONE?: string;

	GITHUB_ERROR_REPORTING_ENABLED?: string;
	GITHUB_ERROR_REPORTING_TOKEN?: string;
	GITHUB_ERROR_REPORTING_REPO?: string;
	GITHUB_ERROR_REPORTING_LABELS?: string;
	GITHUB_ERROR_REPORTING_MAX_NEW_PER_HOUR?: string;
	GITHUB_ERROR_REPORTING_UPDATE_COOLDOWN_MS?: string;
}
