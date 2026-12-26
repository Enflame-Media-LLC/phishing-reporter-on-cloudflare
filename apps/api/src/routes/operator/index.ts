import { OpenAPIHono } from "@hono/zod-openapi";
import { requireOperator } from "../../middleware/auth";
import type { ApiAppEnv } from "../../types";
import { createOperatorApprovalsRouter } from "./approvals";
import { createOperatorBrandsRouter } from "./brands";
import { createOperatorCampaignsRouter } from "./campaigns";
import { createOperatorMjpRouter } from "./mjp";
import { createOperatorOperationsRouter } from "./operations";

/**
 * Unified `/api/operator/*` router with global router-level `requireOperator`
 * (401 JSON without `WWW-Authenticate`, `Cache-Control: no-store`, and CSRF `Origin` check on cookie mutations).
 */
export function createOperatorRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.use("/api/operator/*", requireOperator);

	router.route("/", createOperatorBrandsRouter());
	router.route("/", createOperatorCampaignsRouter());
	router.route("/", createOperatorMjpRouter());
	router.route("/", createOperatorApprovalsRouter());
	router.route("/", createOperatorOperationsRouter());

	return router;
}
