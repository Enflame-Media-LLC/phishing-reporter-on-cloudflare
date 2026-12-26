import { AsyncLocalStorage } from "node:async_hooks";
import {
	type AbuseRepo,
	type AnalysisRunsRepo,
	type ArtifactsRepo,
	type BlobStore,
	type BrandReportRepo,
	type CampaignRepo,
	createAbuseRepo,
	createAnalysisRunsRepo,
	createArtifactsRepo,
	createBrandReportRepo,
	createCampaignRepo,
	createFaviconRepo,
	createLivenessRepo,
	createMailIngestRepo,
	createMjpRepo,
	createOpsRepo,
	createSubmissionRetriesRepo,
	createSubmissionsRepo,
	type D1Db,
	type DistributedLock,
	type FaviconRepo,
	type LivenessRepo,
	type MailIngestRepo,
	type MjpRepo,
	type OpsRepo,
	type SampleStore,
	type SubmissionRetriesRepo,
	type SubmissionsRepo,
} from "@phishing/db";
import type { BrowserBridgeClient, CloudflareEnv, OriginProbeClient, QueueJobMessage } from "@phishing/shared";
import type { KvCache } from "./cache/kv_cache";
import type { ImageProcessor } from "./images/types";
import type { DnsClient } from "./network/doh_dns";
import type { Port43WhoisClient } from "./network/port43";
import type { ConfiguredOpenAIClient } from "./openai/client";

export interface CoreRepos {
	submissions: SubmissionsRepo;
	artifacts: ArtifactsRepo;
	analysisRuns: AnalysisRunsRepo;
	mailIngest: MailIngestRepo;
	submissionRetries: SubmissionRetriesRepo;
	ops: OpsRepo;
	abuse: AbuseRepo;
	campaigns: CampaignRepo;
	brandReports: BrandReportRepo;
	liveness: LivenessRepo;
	favicons: FaviconRepo;
	mjp: MjpRepo;
}

export function createCoreRepos(deps: { db: D1Db; blobs: BlobStore; locks: DistributedLock }): CoreRepos {
	return {
		submissions: createSubmissionsRepo({ db: deps.db, blobs: deps.blobs }),
		artifacts: createArtifactsRepo({ db: deps.db, blobs: deps.blobs }),
		analysisRuns: createAnalysisRunsRepo({ db: deps.db, blobs: deps.blobs }),
		mailIngest: createMailIngestRepo({ db: deps.db }),
		submissionRetries: createSubmissionRetriesRepo({ db: deps.db }),
		ops: createOpsRepo({ db: deps.db }),
		abuse: createAbuseRepo({ db: deps.db, blobs: deps.blobs, locks: deps.locks }),
		campaigns: createCampaignRepo({ db: deps.db, locks: deps.locks }),
		brandReports: createBrandReportRepo({ db: deps.db }),
		liveness: createLivenessRepo({ db: deps.db }),
		favicons: createFaviconRepo({ db: deps.db }),
		mjp: createMjpRepo({ db: deps.db }),
	};
}

export interface CoreRuntime {
	env: CloudflareEnv;
	db: D1Db;
	repos: CoreRepos;
	blobs: BlobStore;
	samples?: SampleStore;
	dns: DnsClient;
	whois: Port43WhoisClient;
	images?: ImageProcessor;
	openai?: ConfiguredOpenAIClient;
	kv?: KvCache;
	locks: DistributedLock;
	enqueueJob?: (message: QueueJobMessage) => Promise<void>;
	browserBridge?: BrowserBridgeClient;
	originProbe?: OriginProbeClient;
}

const runtimeStorage = new AsyncLocalStorage<CoreRuntime>();

/**
 * Runs `fn` with a strictly request-scoped `CoreRuntime` bound via `AsyncLocalStorage`
 * (supported natively in Cloudflare Workers under `nodejs_compat`).
 */
export function runWithCoreRuntime<T>(runtime: CoreRuntime, fn: () => Promise<T> | T): Promise<T> | T {
	return runtimeStorage.run(runtime, fn);
}

/** Returns the active request's `CoreRuntime`, throwing if called outside `runWithCoreRuntime`. */
export function getCoreRuntime(): CoreRuntime {
	const runtime = runtimeStorage.getStore();
	if (!runtime) {
		throw new Error("CoreRuntime is not bound to the current async execution context.");
	}
	return runtime;
}

/** Returns the active request's `CoreRuntime`, or `undefined` if unbound. */
export function optionalCoreRuntime(): CoreRuntime | undefined {
	return runtimeStorage.getStore();
}
