import { generateId } from "@phishing/shared";
import { asc, eq } from "drizzle-orm";
import type { D1Db } from "../client";
import {
	type SubmissionRetry,
	type SubmissionRetryTrigger,
	type SubmissionStatus,
	submissionRetries,
	type WebsiteSiteFinding,
} from "../schema";

export interface RecordRetryInput {
	id?: bigint;
	submissionId: bigint;
	fromStatus: SubmissionStatus;
	previousInfo?: string | null;
	previousFinding?: WebsiteSiteFinding | null;
	trigger: SubmissionRetryTrigger;
	createdAt?: Date;
}

export function createSubmissionRetriesRepo({ db }: { db: D1Db }) {
	return {
		async record(input: RecordRetryInput): Promise<bigint> {
			const id = input.id ?? generateId();
			await db.insert(submissionRetries).values({
				id,
				submissionId: input.submissionId,
				fromStatus: input.fromStatus,
				previousInfo: input.previousInfo ?? null,
				previousFinding: input.previousFinding ?? null,
				trigger: input.trigger,
				createdAt: input.createdAt ?? new Date(),
			});
			return id;
		},

		async listForSubmission(submissionId: bigint): Promise<SubmissionRetry[]> {
			return db
				.select()
				.from(submissionRetries)
				.where(eq(submissionRetries.submissionId, submissionId))
				.orderBy(asc(submissionRetries.createdAt));
		},
	};
}

export type SubmissionRetriesRepo = ReturnType<typeof createSubmissionRetriesRepo>;
