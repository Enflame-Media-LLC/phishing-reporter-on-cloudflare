export type EnvRecord = Readonly<Record<string, unknown>>;

export function envString(env: EnvRecord, key: string, fallback = ""): string {
	const raw = env[key];
	if (typeof raw !== "string") return fallback;
	const trimmed = raw.trim();
	return trimmed.length > 0 ? trimmed : fallback;
}

export function envBool(env: EnvRecord, key: string, fallback: boolean): boolean {
	const raw = envString(env, key).toLowerCase();
	if (!raw) return fallback;
	if (raw === "1" || raw === "true" || raw === "yes" || raw === "on") return true;
	if (raw === "0" || raw === "false" || raw === "no" || raw === "off") return false;
	return fallback;
}

export function envInt(env: EnvRecord, key: string, fallback: number): number {
	const raw = envString(env, key);
	if (!raw) return fallback;
	const parsed = Number.parseInt(raw, 10);
	return Number.isSafeInteger(parsed) ? parsed : fallback;
}
