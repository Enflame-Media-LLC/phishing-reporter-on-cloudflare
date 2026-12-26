import { z } from "zod";

export const SYNTHETIC_FIELDS = [
	"email",
	"password",
	"username",
	"phone",
	"first_name",
	"last_name",
	"full_name",
	"card_number",
	"card_expiry",
	"card_cvc",
	"iban",
	"otp",
] as const;

export type SyntheticField = (typeof SYNTHETIC_FIELDS)[number];

const coordinate = z.number().finite().min(0).max(20_000);
const delta = z.number().finite().min(-10_000).max(10_000);

export const LIVE_INPUT = z.discriminatedUnion("type", [
	z.object({
		type: z.literal("pointer"),
		phase: z.enum(["down", "move", "up"]),
		x: coordinate,
		y: coordinate,
		button: z.enum(["left", "middle", "right"]).default("left"),
		clickCount: z.number().int().min(1).max(3).default(1),
	}),
	z.object({
		type: z.literal("wheel"),
		x: coordinate,
		y: coordinate,
		deltaX: delta,
		deltaY: delta,
	}),
	z.object({
		type: z.literal("key"),
		phase: z.enum(["down", "up"]),
		key: z.string().min(1).max(32),
		code: z.string().max(32).default(""),
		keyCode: z.number().int().min(0).max(255).default(0),
		modifiers: z.number().int().min(0).max(15).default(0),
	}),
	z.object({ type: z.literal("text"), text: z.string().min(1).max(2_000) }),
	z.object({ type: z.literal("fake"), field: z.enum(SYNTHETIC_FIELDS) }),
	z.object({ type: z.literal("history"), direction: z.enum(["back", "forward"]) }),
	z.object({ type: z.literal("reload") }),
	z.object({ type: z.literal("tab"), targetId: z.string().min(1).max(64) }),
	z.object({ type: z.literal("capture") }),
]);

export type LiveInput = z.infer<typeof LIVE_INPUT>;
export type PageInput = Extract<LiveInput, { type: "pointer" | "wheel" | "key" | "text" }>;

export const ALT = 1;
export const CTRL = 2;
export const META = 4;
export const SHIFT = 8;

const EDITING_COMMANDS: Readonly<Record<string, string>> = {
	a: "selectAll",
	z: "undo",
	y: "redo",
	x: "cut",
	c: "copy",
};

/** Plain keys and safe editing shortcuts only; blocks browser control hotkeys (Ctrl+W, etc.). */
export function keyAllowed(key: string, modifiers: number): boolean {
	return !(modifiers & (CTRL | META)) || Object.hasOwn(EDITING_COMMANDS, key.toLowerCase());
}
