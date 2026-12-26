import { generateId } from "@phishing/shared";
import { asc, eq } from "drizzle-orm";
import type { D1Db } from "../client";
import { type AnalysisRun, type AnalysisRunKind, analysisRuns } from "../schema";
import { type BlobStore, packD1Json, type R2JsonOverflowRef, unpackD1Json } from "../storage";

const DATA_IMAGE = /^data:(image\/[\w.+-]+)[;,]/i;

function isInputImage(value: unknown): boolean {
	return typeof value === "object" && value !== null && (value as { type?: unknown }).type === "input_image";
}

/**
 * Strips inline `input_image` parts and `data:image/...` URIs from LLM run inputs
 * before D1/R2 persistence (the original screenshots live in `artifacts` already).
 */
export function stripInputImages<T>(input: T): T {
	if (typeof input === "string") {
		const image = DATA_IMAGE.exec(input);
		return (image ? `[${image[1]} omitted]` : input) as T;
	}
	if (Array.isArray(input)) {
		return input.filter((item) => !isInputImage(item)).map(stripInputImages) as T;
	}
	if (typeof input === "object" && input !== null) {
		return Object.fromEntries(Object.entries(input).map(([key, value]) => [key, stripInputImages(value)])) as T;
	}
	return input;
}

export interface AnalysisRunsRepoDeps {
	db: D1Db;
	blobs: BlobStore;
}

export interface CreateAnalysisRunInput {
	id?: bigint;
	submissionId: bigint;
	analysisKind: AnalysisRunKind;
	input?: Array<Record<string, unknown>>;
	createdAt?: Date;
}

export function createAnalysisRunsRepo({ db, blobs }: AnalysisRunsRepoDeps) {
	async function hydrateRun(run: AnalysisRun): Promise<AnalysisRun> {
		const rawInput = run.input
			? await unpackD1Json<Array<Record<string, unknown>>>(
					run.input as Array<Record<string, unknown>> | R2JsonOverflowRef,
					blobs,
				)
			: null;
		const output = run.output
			? await unpackD1Json<Array<Record<string, unknown>>>(
					run.output as Array<Record<string, unknown>> | R2JsonOverflowRef,
					blobs,
				)
			: null;
		const data = run.data
			? await unpackD1Json<Record<string, unknown>>(run.data as Record<string, unknown> | R2JsonOverflowRef, blobs)
			: null;
		return {
			...run,
			input: rawInput ? stripInputImages(rawInput) : null,
			output,
			data,
		};
	}

	return {
		async create(input: CreateAnalysisRunInput): Promise<bigint> {
			const id = input.id ?? generateId();
			const stripped = input.input ? stripInputImages(input.input) : undefined;
			const packedInput = stripped ? ((await packD1Json(stripped, blobs)) as Array<Record<string, unknown>>) : null;

			await db.insert(analysisRuns).values({
				id,
				submissionId: input.submissionId,
				status: "running",
				analysisKind: input.analysisKind,
				input: packedInput,
				createdAt: input.createdAt ?? new Date(),
			});
			return id;
		},

		async complete(runId: bigint, output?: Array<Record<string, unknown>>, tokensUsed?: number): Promise<void> {
			const packedOutput =
				output === undefined ? undefined : ((await packD1Json(output, blobs)) as Array<Record<string, unknown>>);
			await db
				.update(analysisRuns)
				.set({
					status: "completed",
					output: packedOutput,
					tokensUsed: tokensUsed ?? null,
				})
				.where(eq(analysisRuns.id, runId));
		},

		async fail(runId: bigint, data?: Record<string, unknown>): Promise<void> {
			const packedData = data === undefined ? undefined : ((await packD1Json(data, blobs)) as Record<string, unknown>);
			await db
				.update(analysisRuns)
				.set({
					status: "failed",
					...(packedData === undefined ? {} : { data: packedData }),
				})
				.where(eq(analysisRuns.id, runId));
		},

		async listForSubmission(submissionId: bigint): Promise<AnalysisRun[]> {
			const rows = await db
				.select()
				.from(analysisRuns)
				.where(eq(analysisRuns.submissionId, submissionId))
				.orderBy(asc(analysisRuns.createdAt));
			const hydrated: AnalysisRun[] = [];
			for (const row of rows) {
				hydrated.push(await hydrateRun(row));
			}
			return hydrated;
		},

		async failRunningForSubmission(submissionId: bigint): Promise<number> {
			const rows = await db
				.update(analysisRuns)
				.set({ status: "failed" })
				.where(eq(analysisRuns.submissionId, submissionId))
				.returning({ id: analysisRuns.id });
			return rows.length;
		},
	};
}

export type AnalysisRunsRepo = ReturnType<typeof createAnalysisRunsRepo>;
