import { z } from "zod";

import { SnowflakeIdStringSchema } from "./queues";

export const WORKFLOW_NAMES = [
	"WEBSITE_VISIT_WORKFLOW",
	"PROVIDER_PORTAL_WORKFLOW",
	"FOLLOWUP_WORKFLOW",
	"INVESTIGATION_WORKFLOW",
	"ORIGIN_SWEEP_WORKFLOW",
] as const;

export type WorkflowName = (typeof WORKFLOW_NAMES)[number];

/** HMAC-authenticated callback descriptor used by `apps/container-bridge` to resume Cloudflare Workflows via `step.waitForEvent()`. */
export const WorkflowCallbackSchema = z
	.object({
		workflowName: z.enum(WORKFLOW_NAMES),
		instanceId: z.string().min(1).max(128),
		eventType: z.string().min(1).max(128),
		token: z.string().min(16).max(512),
	})
	.strict();

export type WorkflowCallback = z.infer<typeof WorkflowCallbackSchema>;

export const BrowserEgressSchema = z.enum(["phishing", "reporting", "residential"]);
export type BrowserEgress = z.infer<typeof BrowserEgressSchema>;

export const BrowserBridgeStartRequestSchema = z
	.object({
		taskId: z.string().min(1).max(128),
		kind: z.enum(["visit", "portal_task", "captcha_token", "cloudflare_login"]),
		targetUrl: z.string().url().max(4_096),
		egress: BrowserEgressSchema,
		egressCountry: z
			.string()
			.regex(/^[A-Z]{2}$/)
			.optional(),
		submissionId: SnowflakeIdStringSchema.optional(),
		routeId: SnowflakeIdStringSchema.optional(),
		evidenceR2Keys: z.array(z.string().min(1).max(256)).max(15).optional(),
		instructions: z.string().max(16_000).optional(),
		liveStreamEnabled: z.boolean().optional(),
		callback: WorkflowCallbackSchema,
	})
	.strict();

export type BrowserBridgeStartRequest = z.infer<typeof BrowserBridgeStartRequestSchema>;

export const BrowserBridgeTaskStatusSchema = z
	.object({
		taskId: z.string().min(1).max(128),
		status: z.enum(["queued", "running", "completed", "failed", "unknown_external_state"]),
		fabricSessionId: z.string().max(128).optional(),
		artifactKeys: z.array(z.string().min(1).max(256)).optional(),
		summaryJson: z.record(z.string(), z.unknown()).optional(),
		error: z.string().max(4_000).optional(),
	})
	.strict();

export type BrowserBridgeTaskStatus = z.infer<typeof BrowserBridgeTaskStatusSchema>;

/** Async `202 Accepted` + status-poll contract between Workflows (`PSH-17`) and `apps/container-bridge` (`PSH-18`). */
export interface BrowserBridgeClient {
	startTask(request: BrowserBridgeStartRequest): Promise<{ taskId: string; accepted: true }>;
	getTaskStatus(taskId: string): Promise<BrowserBridgeTaskStatus>;
	cancelTask(taskId: string): Promise<void>;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export const OriginProbeSliceRequestSchema = z
	.object({
		taskId: z.string().min(1).max(128),
		domain: z.string().min(1).max(253),
		cidr: z.string().min(1).max(64),
		expectedKitHashes: z.array(z.string().regex(SHA256_HEX_RE)).min(1).max(32),
		verificationPaths: z.array(z.string().min(1).max(512)).max(16).optional(),
		callback: WorkflowCallbackSchema,
	})
	.strict();

export type OriginProbeSliceRequest = z.infer<typeof OriginProbeSliceRequestSchema>;

export const OriginProbeMatchSchema = z
	.object({
		ip: z.string().min(7).max(45),
		certNames: z.array(z.string()),
		certFingerprint256: z.string(),
		matchedKitHash: z.string().regex(SHA256_HEX_RE),
	})
	.strict();

export const OriginProbeSliceResultSchema = z
	.object({
		taskId: z.string().min(1).max(128),
		status: z.enum(["queued", "running", "completed", "failed"]),
		probedCount: z.number().int().nonnegative(),
		matches: z.array(OriginProbeMatchSchema),
		error: z.string().max(4_000).optional(),
	})
	.strict();

export type OriginProbeSliceResult = z.infer<typeof OriginProbeSliceResultSchema>;

export interface OriginProbeClient {
	startSlice(request: OriginProbeSliceRequest): Promise<{ taskId: string; accepted: true }>;
	getSliceStatus(taskId: string): Promise<OriginProbeSliceResult>;
	socksFetchJson(input: {
		url: string;
		headers?: Record<string, string>;
		timeoutMs?: number;
	}): Promise<{ status: number; bodyText: string }>;
}
