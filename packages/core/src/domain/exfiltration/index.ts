const TELEGRAM_BOT_TOKEN_RE = /\bbot(\d{6,12}):[A-Za-z0-9_-]{20,}/g;
const DISCORD_WEBHOOK_TOKEN_RE = /(discord(?:app)?\.com\/api\/webhooks\/\d+\/)[A-Za-z0-9_-]{20,}/gi;

/** Strips Telegram bot secrets and Discord webhook tokens from public/event strings while preserving actor IDs. */
export function redactBackendSecrets(input: string): string {
	return input.replace(TELEGRAM_BOT_TOKEN_RE, "bot$1:[redacted]").replace(DISCORD_WEBHOOK_TOKEN_RE, "$1[redacted]");
}
