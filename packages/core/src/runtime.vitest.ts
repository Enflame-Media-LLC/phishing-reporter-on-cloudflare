import { describe, expect, test } from "vitest";
import { isOwnServiceHost, serviceIdentity } from "./network/service_identity";
import { type CoreRuntime, getCoreRuntime, runWithCoreRuntime } from "./runtime";

function stubRuntime(siteUrl: string, tag: string): CoreRuntime {
	return {
		env: { SITE_URL: siteUrl, ENVIRONMENT: tag } as unknown as CoreRuntime["env"],
	} as CoreRuntime;
}

describe("CoreRuntime AsyncLocalStorage isolation inside workerd (PSH-25)", () => {
	test("keeps concurrent request runtimes strictly isolated across async boundaries", async () => {
		expect(() => getCoreRuntime()).toThrow(/CoreRuntime/i);

		const [resA, resB] = await Promise.all([
			runWithCoreRuntime(stubRuntime("https://spamreport.enflamemedia.com", "req-a"), async () => {
				await new Promise((r) => setTimeout(r, 20));
				return getCoreRuntime().env.ENVIRONMENT;
			}),
			runWithCoreRuntime(stubRuntime("https://staging.spamreport.enflamemedia.com", "req-b"), async () => {
				await new Promise((r) => setTimeout(r, 5));
				return getCoreRuntime().env.ENVIRONMENT;
			}),
		]);

		expect(resA).toBe("req-a");
		expect(resB).toBe("req-b");
		expect(() => getCoreRuntime()).toThrow(/CoreRuntime/i);
	});

	test("serviceIdentity defaults to spamreport.enflamemedia.com and blocks self-targeting hosts", () => {
		const id = serviceIdentity({});
		expect(id.siteUrl).toBe("https://spamreport.enflamemedia.com");
		expect(id.mailFrom).toBe("support@spamreport.enflamemedia.com");
		expect(isOwnServiceHost("spamreport.enflamemedia.com", {})).toBe(true);
		expect(isOwnServiceHost("sub.spamreport.enflamemedia.com", {})).toBe(true);
		expect(isOwnServiceHost("evil.example", {})).toBe(false);
	});
});
