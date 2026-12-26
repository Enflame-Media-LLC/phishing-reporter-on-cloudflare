import { isPublicIp } from "@phishing/core/security/ip";
import {
	type OriginProbeSliceRequest,
	OriginProbeSliceRequestSchema,
	type OriginProbeSliceResult,
} from "@phishing/shared";

/** Hard cap matching `OriginSweepWorkflow` so no sweep exceeds 4,096 addresses. */
export const MAX_SWEEP_ADDRESSES = 4_096;
/** Standard per-slice batch size dispatched by `OriginSweepWorkflow`. */
export const SWEEP_SLICE_ADDRESSES = 256;

export interface OriginHostProbeObservation {
	certNames: string[];
	certFingerprint256: string;
	kitHash: string;
}

export interface OriginProbeDeps {
	probeHost?: (ip: string, domain: string, verificationPaths: string[]) => Promise<OriginHostProbeObservation | null>;
}

export function parseIpv4ToUint32(ip: string): number | null {
	const parts = ip.trim().split(".");
	if (parts.length !== 4) return null;
	let acc = 0;
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		if (part.length > 1 && part.startsWith("0")) return null;
		const octet = Number(part);
		if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
		acc = (acc << 8) | octet;
	}
	return acc >>> 0;
}

export function uint32ToIpv4(value: number): string {
	return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join(".");
}

/**
 * Expands an IPv4 CIDR into concrete target IPs while strictly rejecting:
 * - malformed CIDRs or IPv6 strings
 * - oversized sweeps (`> 4096` addresses, i.e., prefix `< 20`)
 * - ANY private, loopback, link-local, CGNAT, reserved, or otherwise non-public IPv4 address.
 */
export function validatePublicSweepTargets(cidr: string): string[] {
	const trimmed = cidr.trim();
	const slashIdx = trimmed.indexOf("/");
	if (slashIdx <= 0 || slashIdx !== trimmed.lastIndexOf("/")) {
		throw new Error(`Invalid IPv4 CIDR syntax: ${cidr}`);
	}

	const ipPart = trimmed.slice(0, slashIdx);
	const prefixPart = trimmed.slice(slashIdx + 1);
	if (!/^\d{1,2}$/.test(prefixPart)) {
		throw new Error(`Invalid IPv4 CIDR prefix: ${cidr}`);
	}

	const baseInt = parseIpv4ToUint32(ipPart);
	const prefix = Number(prefixPart);
	if (baseInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
		throw new Error(`Invalid IPv4 CIDR value: ${cidr}`);
	}
	if (prefix < 20) {
		throw new Error(`CIDR ${cidr} exceeds max sweep size of ${MAX_SWEEP_ADDRESSES} addresses.`);
	}

	const hostCount = 2 ** (32 - prefix);
	if (hostCount > MAX_SWEEP_ADDRESSES) {
		throw new Error(`CIDR ${cidr} exceeds max sweep size of ${MAX_SWEEP_ADDRESSES} addresses.`);
	}

	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	const networkStart = (baseInt & mask) >>> 0;

	const targets: string[] = [];
	for (let offset = 0; offset < hostCount; offset++) {
		const candidate = uint32ToIpv4((networkStart + offset) >>> 0);
		if (!isPublicIp(candidate)) {
			throw new Error(`Refusing non-public/private IPv4 sweep target: ${candidate} (from ${cidr})`);
		}
		targets.push(candidate);
	}
	return targets;
}

/** Checks whether a certificate SAN/CN list matches `domain` (exact or single-level wildcard `*.parent`). */
export function certMatchesDomain(certNames: readonly string[], domain: string): boolean {
	const target = domain.trim().toLowerCase().replace(/\.$/, "");
	if (!target) return false;

	for (const rawName of certNames) {
		const name = rawName.trim().toLowerCase().replace(/\.$/, "");
		if (!name) continue;
		if (name === target) return true;
		if (name.startsWith("*.")) {
			const suffix = name.slice(2);
			if (!suffix.includes(".")) continue;
			if (target.endsWith(`.${suffix}`)) {
				const leftLabel = target.slice(0, target.length - suffix.length - 1);
				if (leftLabel.length > 0 && !leftLabel.includes(".")) {
					return true;
				}
			}
		}
	}
	return false;
}

/**
 * Probes every validated public IPv4 target in a CIDR slice and returns verified matches where BOTH:
 * 1. The peer TLS certificate SAN/CN matches the target phishing domain, AND
 * 2. The observed kit SHA-256 hash matches one of `expectedKitHashes`.
 */
export async function executeOriginProbeSlice(
	request: OriginProbeSliceRequest,
	deps?: OriginProbeDeps,
): Promise<OriginProbeSliceResult> {
	const parsed = OriginProbeSliceRequestSchema.parse(request);
	const targets = validatePublicSweepTargets(parsed.cidr);
	const expectedHashes = new Set(parsed.expectedKitHashes.map((h) => h.toLowerCase()));
	const verificationPaths = parsed.verificationPaths ?? ["/"];
	const probeHost = deps?.probeHost ?? (async () => null);

	const matches: OriginProbeSliceResult["matches"] = [];
	for (const ip of targets) {
		const observed = await probeHost(ip, parsed.domain, verificationPaths);
		if (!observed) continue;
		const normalizedKitHash = observed.kitHash.trim().toLowerCase();
		if (!expectedHashes.has(normalizedKitHash)) continue;
		if (!certMatchesDomain(observed.certNames, parsed.domain)) continue;

		matches.push({
			ip,
			certNames: observed.certNames,
			certFingerprint256: observed.certFingerprint256,
			matchedKitHash: normalizedKitHash,
		});
	}

	return {
		taskId: parsed.taskId,
		status: "completed",
		probedCount: targets.length,
		matches,
	};
}
