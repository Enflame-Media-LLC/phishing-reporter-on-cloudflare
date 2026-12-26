import { like, or } from "drizzle-orm";
import type { D1Db } from "../client";
import { abuseArtifacts, abuseProviderRuns, abuseReports, analysisRuns, artifacts, jobs, submissions } from "../schema";
import { type BlobStore, extractR2OverflowHashes, SHA256_HEX } from "../storage";

export const DEFAULT_ORPHAN_GRACE_MS = 24 * 60 * 60 * 1000;

export interface SweepOrphanBlobsOptions {
	db: D1Db;
	blobs: BlobStore;
	now?: Date;
	graceWindowMs?: number;
	dryRun?: boolean;
}

export interface SweepOrphanBlobsResult {
	scanned: number;
	retainedReferenced: number;
	retainedGraceWindow: number;
	deleted: number;
	deletedHashes: string[];
}

function sha256FromBlobKey(key: string): string | undefined {
	const parts = key.split("/");
	const last = parts[parts.length - 1];
	return last && SHA256_HEX.test(last) ? last : undefined;
}

function collectFromUnknown(value: unknown, target: Set<string>): void {
	if (value === null || value === undefined) return;
	const text = typeof value === "string" ? value : JSON.stringify(value);
	for (const hash of extractR2OverflowHashes(text)) {
		target.add(hash);
	}
}

/**
 * Collects every SHA-256 hash referenced by D1 `artifacts`, `abuse_artifacts`,
 * AND `$r2Ref` JSON overflow pointers across all 5 overflow-capable tables
 * (`analysis_runs`, `submissions`, `abuse_reports`, `abuse_provider_runs`, `jobs`).
 */
export async function collectReferencedBlobHashes(db: D1Db): Promise<Set<string>> {
	const refs = new Set<string>();
	const r2RefPattern = '%"$r2Ref"%';

	const [artifactRows, abuseArtifactRows, submissionRows, runRows, reportRows, providerRunRows, jobRows] =
		await Promise.all([
			db.select({ sha256: artifacts.sha256 }).from(artifacts),
			db.select({ sha256: abuseArtifacts.sha256 }).from(abuseArtifacts),
			db.select({ data: submissions.data }).from(submissions).where(like(submissions.data, r2RefPattern)),
			db
				.select({ input: analysisRuns.input, output: analysisRuns.output, data: analysisRuns.data })
				.from(analysisRuns)
				.where(
					or(
						like(analysisRuns.input, r2RefPattern),
						like(analysisRuns.output, r2RefPattern),
						like(analysisRuns.data, r2RefPattern),
					),
				),
			db
				.select({ requesterHeaders: abuseReports.requesterHeaders })
				.from(abuseReports)
				.where(like(abuseReports.requesterHeaders, r2RefPattern)),
			db
				.select({ providerPayload: abuseProviderRuns.providerPayload })
				.from(abuseProviderRuns)
				.where(like(abuseProviderRuns.providerPayload, r2RefPattern)),
			db.select({ payload: jobs.payload }).from(jobs).where(like(jobs.payload, r2RefPattern)),
		]);

	for (const row of artifactRows) refs.add(row.sha256);
	for (const row of abuseArtifactRows) refs.add(row.sha256);
	for (const row of submissionRows) collectFromUnknown(row.data, refs);
	for (const row of runRows) {
		collectFromUnknown(row.input, refs);
		collectFromUnknown(row.output, refs);
		collectFromUnknown(row.data, refs);
	}
	for (const row of reportRows) collectFromUnknown(row.requesterHeaders, refs);
	for (const row of providerRunRows) collectFromUnknown(row.providerPayload, refs);
	for (const row of jobRows) collectFromUnknown(row.payload, refs);

	return refs;
}

export async function sweepOrphanR2Blobs(options: SweepOrphanBlobsOptions): Promise<SweepOrphanBlobsResult> {
	const now = options.now ?? new Date();
	const graceWindowMs = options.graceWindowMs ?? DEFAULT_ORPHAN_GRACE_MS;
	const cutoffMs = now.getTime() - graceWindowMs;
	const referenced = await collectReferencedBlobHashes(options.db);

	let scanned = 0;
	let retainedReferenced = 0;
	let retainedGraceWindow = 0;
	const deletedHashes: string[] = [];

	let cursor: string | undefined;
	do {
		const page = await options.blobs.listBlobKeys({ prefix: "blobs/", cursor, limit: 500 });
		for (const obj of page.keys) {
			scanned++;
			const hash = sha256FromBlobKey(obj.key);
			if (!hash) continue;
			if (referenced.has(hash)) {
				retainedReferenced++;
				continue;
			}
			if (obj.uploaded.getTime() > cutoffMs) {
				retainedGraceWindow++;
				continue;
			}
			if (!options.dryRun) {
				await options.blobs.deleteBlob(hash);
			}
			deletedHashes.push(hash);
		}
		cursor = page.truncated ? page.cursor : undefined;
	} while (cursor);

	return {
		scanned,
		retainedReferenced,
		retainedGraceWindow,
		deleted: deletedHashes.length,
		deletedHashes,
	};
}
