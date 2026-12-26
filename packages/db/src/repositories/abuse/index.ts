import { generateId } from "@phishing/shared";
import { and, asc, desc, eq, inArray, lte, or, sql } from "drizzle-orm";
import type { D1Db } from "../../client";
import type { DistributedLock } from "../../locks";
import {
	type AbuseArtifactRecord,
	type AbuseEvent,
	type AbuseMailDirection,
	type AbuseMailMessage,
	type AbuseProviderRoute,
	type AbuseProviderRun,
	type AbuseReport,
	type AbuseReportCaseRole,
	type AbuseReportStatus,
	type AbuseRouteStatus,
	type AbuseRouteType,
	type AbuseRunStatus,
	type AbuseTarget,
	type AbuseTargetType,
	abuseArtifacts,
	abuseEvents,
	abuseMailMessages,
	abuseProviderRoutes,
	abuseProviderRuns,
	abuseReportCases,
	abuseReports,
	abuseTargets,
	type Job,
	type JobStatus,
	type JobType,
	jobs,
	type ProviderLoginSession,
	providerLoginSessions,
	retractedSiteGroups,
} from "../../schema";
import { type BlobStore, packD1Json, type R2JsonOverflowRef, unpackD1Json } from "../../storage";
import { chunkArray } from "../../util";

export type CasTransitionResult<TStatus extends string, TRow> =
	| { transitioned: true; row: TRow }
	| { transitioned: false; currentStatus: TStatus | null };

export interface AbuseRepoDeps {
	db: D1Db;
	blobs: BlobStore;
	locks: DistributedLock;
}

export interface CreateTargetInput {
	id?: bigint;
	ordinal: number;
	originalInput: string;
	originalInputs: string[];
	normalizedTarget: string;
	targetType: AbuseTargetType;
	observedUrls?: string[];
}

export interface CreateReportWithTargetsInput {
	id?: bigint;
	submissionId?: bigint | null;
	campaignId?: bigint | null;
	trackingTokenHash: string;
	idempotencyKey?: string | null;
	requestPayloadHash: string;
	allegationCategory: string;
	description: string;
	legalBrandUrl?: string | null;
	reportedUserAgent?: string | null;
	reporterName?: string | null;
	reporterContactEmail?: string | null;
	status?: AbuseReportStatus;
	requesterIp?: string | null;
	requesterCountry?: string | null;
	requesterHeaders?: Record<string, string> | null;
	targets: CreateTargetInput[];
	now?: Date;
}

export interface CreateRouteInput {
	id?: bigint;
	reportId: bigint;
	targetId: bigint;
	routeKey: string;
	providerRegistryKey: string;
	providerDisplayName: string;
	routeType: AbuseRouteType;
	verifiedEmail?: string | null;
	providerDefinitionVersion?: string | null;
	providerDefinitionHash?: string | null;
	resolverProvenance: Record<string, unknown>;
	resolutionSnapshot: Record<string, unknown>;
	status?: AbuseRouteStatus;
	now?: Date;
}

export interface CreateProviderRunInput {
	id?: bigint;
	reportId: bigint;
	routeId: bigint;
	providerPayload: Record<string, unknown>;
	payloadHash: string;
	correlationKey: string;
	executionStatus?: AbuseRunStatus;
	now?: Date;
}

export interface EnqueueJobInput {
	id?: bigint;
	jobType: JobType;
	reportId?: bigint | null;
	routeId?: bigint | null;
	runId?: bigint | null;
	payload?: Record<string, unknown> | null;
	dedupeKey?: string | null;
	fairKey?: string | null;
	serialKey?: string | null;
	nextAttemptAt?: Date;
	now?: Date;
}

export function createAbuseRepo({ db, blobs, locks }: AbuseRepoDeps) {
	async function hydrateReport(row: AbuseReport): Promise<AbuseReport> {
		const requesterHeaders = row.requesterHeaders
			? await unpackD1Json<Record<string, string>>(
					row.requesterHeaders as Record<string, string> | R2JsonOverflowRef,
					blobs,
				)
			: null;
		return { ...row, requesterHeaders };
	}

	async function hydrateRun(row: AbuseProviderRun): Promise<AbuseProviderRun> {
		const providerPayload = await unpackD1Json<Record<string, unknown>>(
			row.providerPayload as Record<string, unknown> | R2JsonOverflowRef,
			blobs,
		);
		return { ...row, providerPayload };
	}

	async function hydrateJob(row: Job): Promise<Job> {
		const payload = row.payload
			? await unpackD1Json<Record<string, unknown>>(row.payload as Record<string, unknown> | R2JsonOverflowRef, blobs)
			: null;
		return { ...row, payload };
	}

	return {
		locks,

		/**
		 * Atomically creates an `abuse_reports` row, all its `abuse_targets`, and an initial
		 * `report.created` audit event inside a single D1 `db.batch(...)` transaction.
		 */
		async createReportWithTargets(
			input: CreateReportWithTargetsInput,
		): Promise<{ report: AbuseReport; targets: AbuseTarget[] }> {
			const now = input.now ?? new Date();
			const reportId = input.id ?? generateId();
			const packedHeaders = input.requesterHeaders
				? ((await packD1Json(input.requesterHeaders, blobs)) as Record<string, string>)
				: null;

			const reportInsert = db
				.insert(abuseReports)
				.values({
					id: reportId,
					submissionId: input.submissionId ?? null,
					campaignId: input.campaignId ?? null,
					trackingTokenHash: input.trackingTokenHash,
					idempotencyKey: input.idempotencyKey ?? null,
					requestPayloadHash: input.requestPayloadHash,
					allegationCategory: input.allegationCategory,
					description: input.description,
					legalBrandUrl: input.legalBrandUrl ?? null,
					reportedUserAgent: input.reportedUserAgent ?? null,
					reporterName: input.reporterName ?? null,
					reporterContactEmail: input.reporterContactEmail ?? null,
					status: input.status ?? "accepted",
					requesterIp: input.requesterIp ?? null,
					requesterCountry: input.requesterCountry ?? null,
					requesterHeaders: packedHeaders,
					createdAt: now,
					updatedAt: now,
				})
				.returning();

			const targetValues = input.targets.map((target) => ({
				id: target.id ?? generateId(),
				reportId,
				ordinal: target.ordinal,
				originalInput: target.originalInput,
				originalInputs: target.originalInputs,
				normalizedTarget: target.normalizedTarget,
				targetType: target.targetType,
				observedUrls: target.observedUrls ?? [],
				createdAt: now,
				updatedAt: now,
			}));

			const eventInsert = db.insert(abuseEvents).values({
				id: generateId(),
				reportId,
				eventType: "report.created",
				data: { allegationCategory: input.allegationCategory, targetCount: targetValues.length },
				createdAt: now,
			});

			if (targetValues.length > 0) {
				const targetInsert = db.insert(abuseTargets).values(targetValues).returning();
				const [reportRows, targetRows] = await db.batch([reportInsert, targetInsert, eventInsert]);
				const report = reportRows[0];
				if (!report) throw new Error(`Failed to create abuse report ${reportId.toString()}`);
				return {
					report: { ...report, requesterHeaders: input.requesterHeaders ?? null },
					targets: targetRows,
				};
			}

			const [reportRows] = await db.batch([reportInsert, eventInsert]);
			const report = reportRows[0];
			if (!report) throw new Error(`Failed to create abuse report ${reportId.toString()}`);
			return {
				report: { ...report, requesterHeaders: input.requesterHeaders ?? null },
				targets: [],
			};
		},

		async getReport(id: bigint): Promise<AbuseReport | undefined> {
			const [row] = await db.select().from(abuseReports).where(eq(abuseReports.id, id)).limit(1);
			return row ? hydrateReport(row) : undefined;
		},

		async getManyReports(ids: readonly bigint[]): Promise<AbuseReport[]> {
			if (ids.length === 0) return [];
			const out: AbuseReport[] = [];
			for (const chunk of chunkArray(ids, 50)) {
				const rows = await db.select().from(abuseReports).where(inArray(abuseReports.id, chunk));
				for (const row of rows) {
					out.push(await hydrateReport(row));
				}
			}
			return out;
		},

		async listReports(limit = 50): Promise<AbuseReport[]> {
			const rows = await db
				.select()
				.from(abuseReports)
				.orderBy(desc(abuseReports.createdAt), desc(abuseReports.id))
				.limit(Math.max(1, Math.min(limit, 200)));
			const out: AbuseReport[] = [];
			for (const row of rows) {
				out.push(await hydrateReport(row));
			}
			return out;
		},

		async transitionReportStatus(params: {
			reportId: bigint;
			fromStatuses: readonly AbuseReportStatus[];
			toStatus: AbuseReportStatus;
			now?: Date;
		}): Promise<CasTransitionResult<AbuseReportStatus, AbuseReport>> {
			const now = params.now ?? new Date();
			const rows = await db
				.update(abuseReports)
				.set({ status: params.toStatus, updatedAt: now })
				.where(and(eq(abuseReports.id, params.reportId), inArray(abuseReports.status, [...params.fromStatuses])))
				.returning();
			if (rows.length === 1) {
				return { transitioned: true, row: await hydrateReport(rows[0]!) };
			}
			const [current] = await db
				.select({ status: abuseReports.status })
				.from(abuseReports)
				.where(eq(abuseReports.id, params.reportId))
				.limit(1);
			return { transitioned: false, currentStatus: current?.status ?? null };
		},

		async joinCaseToReport(params: {
			reportId: bigint;
			submissionId: bigint;
			role?: AbuseReportCaseRole;
			now?: Date;
		}): Promise<boolean> {
			const now = params.now ?? new Date();
			const rows = await db
				.insert(abuseReportCases)
				.values({
					id: generateId(),
					reportId: params.reportId,
					submissionId: params.submissionId,
					role: params.role ?? "primary",
					createdAt: now,
				})
				.onConflictDoNothing({ target: [abuseReportCases.reportId, abuseReportCases.submissionId] })
				.returning({ id: abuseReportCases.id });
			return rows.length === 1;
		},

		async createRoute(input: CreateRouteInput): Promise<AbuseProviderRoute> {
			const now = input.now ?? new Date();
			const [row] = await db
				.insert(abuseProviderRoutes)
				.values({
					id: input.id ?? generateId(),
					reportId: input.reportId,
					targetId: input.targetId,
					routeKey: input.routeKey,
					providerRegistryKey: input.providerRegistryKey,
					providerDisplayName: input.providerDisplayName,
					routeType: input.routeType,
					verifiedEmail: input.verifiedEmail ?? null,
					providerDefinitionVersion: input.providerDefinitionVersion ?? null,
					providerDefinitionHash: input.providerDefinitionHash ?? null,
					resolverProvenance: input.resolverProvenance,
					resolutionSnapshot: input.resolutionSnapshot,
					status: input.status ?? "resolving",
					createdAt: now,
					updatedAt: now,
				})
				.returning();
			if (!row) throw new Error("Failed to insert abuse_provider_routes row.");
			return row;
		},

		async transitionRouteStatus(params: {
			routeId: bigint;
			fromStatuses: readonly AbuseRouteStatus[];
			toStatus: AbuseRouteStatus;
			now?: Date;
		}): Promise<CasTransitionResult<AbuseRouteStatus, AbuseProviderRoute>> {
			const now = params.now ?? new Date();
			const rows = await db
				.update(abuseProviderRoutes)
				.set({ status: params.toStatus, updatedAt: now })
				.where(
					and(
						eq(abuseProviderRoutes.id, params.routeId),
						inArray(abuseProviderRoutes.status, [...params.fromStatuses]),
					),
				)
				.returning();
			if (rows.length === 1) {
				return { transitioned: true, row: rows[0]! };
			}
			const [current] = await db
				.select({ status: abuseProviderRoutes.status })
				.from(abuseProviderRoutes)
				.where(eq(abuseProviderRoutes.id, params.routeId))
				.limit(1);
			return { transitioned: false, currentStatus: current?.status ?? null };
		},

		async createProviderRun(input: CreateProviderRunInput): Promise<AbuseProviderRun> {
			const now = input.now ?? new Date();
			const packedPayload = (await packD1Json(input.providerPayload, blobs)) as Record<string, unknown>;
			const [row] = await db
				.insert(abuseProviderRuns)
				.values({
					id: input.id ?? generateId(),
					reportId: input.reportId,
					routeId: input.routeId,
					providerPayload: packedPayload,
					payloadHash: input.payloadHash,
					correlationKey: input.correlationKey,
					executionStatus: input.executionStatus ?? "pending",
					createdAt: now,
					updatedAt: now,
				})
				.returning();
			if (!row) throw new Error("Failed to create abuse_provider_runs row.");
			return { ...row, providerPayload: input.providerPayload };
		},

		async getProviderRun(runId: bigint): Promise<AbuseProviderRun | undefined> {
			const [row] = await db.select().from(abuseProviderRuns).where(eq(abuseProviderRuns.id, runId)).limit(1);
			return row ? hydrateRun(row) : undefined;
		},

		/**
		 * Durable submission boundary CAS: atomically transitions `pending|starting` -> `task_started`
		 * and increments `attempt_count`. Guarantees at most one Worker crosses the external provider boundary.
		 */
		async startProviderSubmission(
			runId: bigint,
			targetStatus: "task_started" | "submission_started" = "task_started",
			now: Date = new Date(),
		): Promise<CasTransitionResult<AbuseRunStatus, AbuseProviderRun>> {
			const rows = await db
				.update(abuseProviderRuns)
				.set({
					executionStatus: targetStatus,
					attemptCount: sql`${abuseProviderRuns.attemptCount} + 1`,
					updatedAt: now,
				})
				.where(
					and(eq(abuseProviderRuns.id, runId), inArray(abuseProviderRuns.executionStatus, ["pending", "starting"])),
				)
				.returning();
			if (rows.length === 1) {
				return { transitioned: true, row: await hydrateRun(rows[0]!) };
			}
			const [current] = await db
				.select({ status: abuseProviderRuns.executionStatus })
				.from(abuseProviderRuns)
				.where(eq(abuseProviderRuns.id, runId))
				.limit(1);
			return { transitioned: false, currentStatus: current?.status ?? null };
		},

		async saveAbuseArtifact(input: {
			reportId: bigint;
			targetId?: bigint | null;
			routeId?: bigint | null;
			runId?: bigint | null;
			name: string;
			kind: string;
			mimeType: string;
			bytes: Uint8Array;
			metadata?: Record<string, unknown> | null;
			now?: Date;
		}): Promise<AbuseArtifactRecord> {
			const stored = await blobs.putBlob(input.bytes, { contentType: input.mimeType });
			const now = input.now ?? new Date();
			const id = generateId();
			const [artifactRows] = await db.batch([
				db
					.insert(abuseArtifacts)
					.values({
						id,
						reportId: input.reportId,
						targetId: input.targetId ?? null,
						routeId: input.routeId ?? null,
						runId: input.runId ?? null,
						name: input.name,
						kind: input.kind,
						mimeType: input.mimeType,
						sha256: stored.sha256,
						size: stored.size,
						metadata: input.metadata ?? null,
						createdAt: now,
					})
					.returning(),
				db.insert(abuseEvents).values({
					id: generateId(),
					reportId: input.reportId,
					targetId: input.targetId ?? null,
					routeId: input.routeId ?? null,
					runId: input.runId ?? null,
					eventType: "artifact.stored",
					data: { artifactId: id.toString(), kind: input.kind, sha256: stored.sha256, size: stored.size },
					createdAt: now,
				}),
			]);
			const row = artifactRows[0];
			if (!row) throw new Error("Failed to insert abuse_artifacts row.");
			return row;
		},

		async recordMailMessage(input: {
			reportId: bigint;
			routeId: bigint;
			runId?: bigint | null;
			direction: AbuseMailDirection;
			kind: string;
			status: string;
			fromAddress?: string | null;
			toAddresses?: string[];
			subject?: string | null;
			textBody?: string | null;
			messageId?: string | null;
			inReplyTo?: string | null;
			references?: string[];
			replyAddress?: string | null;
			correlationKey?: string | null;
			rawArtifactId?: bigint | null;
			occurredAt?: Date;
			now?: Date;
		}): Promise<AbuseMailMessage> {
			const now = input.now ?? new Date();
			const [row] = await db
				.insert(abuseMailMessages)
				.values({
					id: generateId(),
					reportId: input.reportId,
					routeId: input.routeId,
					runId: input.runId ?? null,
					direction: input.direction,
					kind: input.kind,
					status: input.status,
					fromAddress: input.fromAddress ?? null,
					toAddresses: input.toAddresses ?? [],
					subject: input.subject ?? null,
					textBody: input.textBody ?? null,
					messageId: input.messageId ?? null,
					inReplyTo: input.inReplyTo ?? null,
					references: input.references ?? [],
					replyAddress: input.replyAddress ?? null,
					correlationKey: input.correlationKey ?? null,
					rawArtifactId: input.rawArtifactId ?? null,
					occurredAt: input.occurredAt ?? now,
					createdAt: now,
					updatedAt: now,
				})
				.returning();
			if (!row) throw new Error("Failed to insert abuse_mail_messages row.");
			return row;
		},

		async enqueueJob(input: EnqueueJobInput): Promise<Job> {
			const now = input.now ?? new Date();
			const packedPayload = input.payload
				? ((await packD1Json(input.payload, blobs)) as Record<string, unknown>)
				: null;
			const [row] = await db
				.insert(jobs)
				.values({
					id: input.id ?? generateId(),
					jobType: input.jobType,
					reportId: input.reportId ?? null,
					routeId: input.routeId ?? null,
					runId: input.runId ?? null,
					payload: packedPayload,
					dedupeKey: input.dedupeKey ?? null,
					fairKey: input.fairKey ?? null,
					serialKey: input.serialKey ?? null,
					status: "queued",
					nextAttemptAt: input.nextAttemptAt ?? now,
					createdAt: now,
					updatedAt: now,
				})
				.returning();
			if (!row) throw new Error("Failed to enqueue job.");
			return { ...row, payload: input.payload ?? null };
		},

		async getJob(jobId: bigint): Promise<Job | undefined> {
			const [row] = await db.select().from(jobs).where(eq(jobs.id, jobId)).limit(1);
			return row ? hydrateJob(row) : undefined;
		},

		async claimJob(
			jobId: bigint,
			leaseOwner: string,
			leaseMs: number,
			now: Date = new Date(),
		): Promise<CasTransitionResult<JobStatus, Job>> {
			const leaseExpiresAt = new Date(now.getTime() + leaseMs);
			const rows = await db
				.update(jobs)
				.set({
					status: "running",
					leaseOwner,
					leaseExpiresAt,
					updatedAt: now,
				})
				.where(
					and(
						eq(jobs.id, jobId),
						or(eq(jobs.status, "queued"), and(eq(jobs.status, "running"), lte(jobs.leaseExpiresAt, now))),
					),
				)
				.returning();
			if (rows.length === 1) {
				return { transitioned: true, row: await hydrateJob(rows[0]!) };
			}
			const [current] = await db.select({ status: jobs.status }).from(jobs).where(eq(jobs.id, jobId)).limit(1);
			return { transitioned: false, currentStatus: current?.status ?? null };
		},

		async appendEvent(input: {
			reportId: bigint;
			targetId?: bigint | null;
			routeId?: bigint | null;
			runId?: bigint | null;
			jobId?: bigint | null;
			eventType: string;
			data?: Record<string, unknown>;
			now?: Date;
		}): Promise<AbuseEvent> {
			const [row] = await db
				.insert(abuseEvents)
				.values({
					id: generateId(),
					reportId: input.reportId,
					targetId: input.targetId ?? null,
					routeId: input.routeId ?? null,
					runId: input.runId ?? null,
					jobId: input.jobId ?? null,
					eventType: input.eventType,
					data: input.data ?? {},
					createdAt: input.now ?? new Date(),
				})
				.returning();
			if (!row) throw new Error("Failed to append abuse_events row.");
			return row;
		},

		async listEvents(reportId: bigint): Promise<AbuseEvent[]> {
			return db
				.select()
				.from(abuseEvents)
				.where(eq(abuseEvents.reportId, reportId))
				.orderBy(asc(abuseEvents.createdAt));
		},

		async retractSiteGroup(params: {
			siteGroup: string;
			submissionId: bigint;
			reason: string;
			now?: Date;
		}): Promise<void> {
			await db
				.insert(retractedSiteGroups)
				.values({
					siteGroup: params.siteGroup,
					submissionId: params.submissionId,
					reason: params.reason,
					createdAt: params.now ?? new Date(),
				})
				.onConflictDoUpdate({
					target: retractedSiteGroups.siteGroup,
					set: {
						submissionId: params.submissionId,
						reason: params.reason,
					},
				});
		},

		async isSiteGroupRetracted(siteGroup: string): Promise<boolean> {
			const [row] = await db
				.select({ siteGroup: retractedSiteGroups.siteGroup })
				.from(retractedSiteGroups)
				.where(eq(retractedSiteGroups.siteGroup, siteGroup))
				.limit(1);
			return Boolean(row);
		},

		/** Provider dashboard login sessions are isolated in their own table — never written to abuse_events. */
		async upsertLoginSession(input: {
			sessionKey: string;
			session: Record<string, unknown> | null;
			expiresAt?: number | null;
			failureMessage?: string | null;
			failureUntil?: number | null;
			updatedAt?: number;
		}): Promise<void> {
			const updatedAt = input.updatedAt ?? Date.now();
			await db
				.insert(providerLoginSessions)
				.values({
					sessionKey: input.sessionKey,
					session: input.session,
					expiresAt: input.expiresAt ?? null,
					failureMessage: input.failureMessage ?? null,
					failureUntil: input.failureUntil ?? null,
					updatedAt,
				})
				.onConflictDoUpdate({
					target: providerLoginSessions.sessionKey,
					set: {
						session: input.session,
						expiresAt: input.expiresAt ?? null,
						failureMessage: input.failureMessage ?? null,
						failureUntil: input.failureUntil ?? null,
						updatedAt,
					},
				});
		},

		async getLoginSession(sessionKey: string): Promise<ProviderLoginSession | undefined> {
			const [row] = await db
				.select()
				.from(providerLoginSessions)
				.where(eq(providerLoginSessions.sessionKey, sessionKey))
				.limit(1);
			return row;
		},
	};
}

export type AbuseRepo = ReturnType<typeof createAbuseRepo>;
