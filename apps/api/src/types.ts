import type { CoreRuntime } from "@phishing/core/runtime";
import type { CloudflareEnv } from "@phishing/shared";

export type OperatorAuthMethod = "cookie" | "basic" | "cf_access";

export interface ApiVariables {
	runtime: CoreRuntime;
	siteUrl: string;
	requestId: string;
	operatorAuthMethod?: OperatorAuthMethod;
}

export interface ApiAppEnv {
	Bindings: CloudflareEnv;
	Variables: ApiVariables;
}
