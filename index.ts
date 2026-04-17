import { Type } from "@sinclair/typebox";
import type { ExtensionAPI } from "@mariozechner/pi-coding-agent";
import { createClient, type Client } from "@1password/sdk";
import { spawnSync } from "node:child_process";

const OP_REF_PREFIX = "op://";
const MIN_REDACT_LENGTH = 4;
const LOADED_REFS_KEY = "__OP_LOADED_REFS";

const secretMap = new Map<string, string>();
const loadedKeys = new Map<string, string>();

function getServiceAccountToken(): string | undefined {
	try {
		const result = spawnSync(
			"security",
			["find-generic-password", "-s", "op-service-account", "-a", process.env.USER ?? "", "-w"],
			{ encoding: "utf-8", timeout: 5000 },
		);
		return result.stdout?.trim() || undefined;
	} catch {
		return undefined;
	}
}

function redact(text: string): string {
	if (!secretMap.size) return text;
	let result = text;
	for (const [plaintext] of secretMap) {
		if (plaintext.length < MIN_REDACT_LENGTH) continue;
		result = result.replaceAll(plaintext, "[REDACTED]");
	}
	return result;
}

function clearSecrets(): void {
	for (const key of loadedKeys.keys()) {
		delete process.env[key];
	}
	delete process.env[LOADED_REFS_KEY];
	loadedKeys.clear();
	secretMap.clear();
}

function persistRefMap(): void {
	const refs: Record<string, string> = {};
	for (const [key, ref] of loadedKeys) {
		refs[key] = ref;
	}
	process.env[LOADED_REFS_KEY] = JSON.stringify(refs);
}

export default function opExtension(pi: ExtensionAPI) {
	let clientPromise: Promise<Client> | null = null;

	const getClient = (): Promise<Client> => {
		if (!clientPromise) {
			clientPromise = (async () => {
				const token = getServiceAccountToken();
				if (!token) {
					throw new Error(
						"no 1password service account token found. store in macos keychain: security add-generic-password -a $USER -s op-service-account -w",
					);
				}
				return createClient({
					auth: token,
					integrationName: "pi-agent",
					integrationVersion: "1.0.0",
				});
			})().catch((err) => {
				clientPromise = null;
				throw err;
			});
		}
		return clientPromise;
	};

	// ── global redaction: intercept ALL tool results ──────────────────
	pi.on("tool_result", async (event) => {
		if (!secretMap.size) return;

		let changed = false;
		const redacted = event.content.map((c) => {
			if (c.type !== "text") return c;
			const text = redact(c.text);
			if (text === c.text) return c;
			changed = true;
			return { ...c, text };
		});

		if (!changed) return;
		return { content: redacted };
	});

	pi.on("session_switch", async () => {
		clearSecrets();
	});

	pi.on("session_shutdown", async () => {
		clearSecrets();
		clientPromise = null;
	});

	pi.on("session_start", async (_event, ctx) => {
		const token = getServiceAccountToken();
		ctx.ui.setStatus("op", token ? "1P: ready" : "1P: no token");

		// auto-rebuild redaction map from parent process
		const inherited = process.env[LOADED_REFS_KEY];
		if (inherited && token) {
			try {
				const refMap = JSON.parse(inherited) as Record<string, string>;
				const refs = Object.values(refMap).filter((v) => v.startsWith(OP_REF_PREFIX));
				if (refs.length > 0) {
					const opClient = await getClient();
					const results = await opClient.secrets.resolveAll(refs);
					for (const [key, ref] of Object.entries(refMap)) {
						if (!ref.startsWith(OP_REF_PREFIX)) continue;
						const entry = results.individualResponses[ref];
						if (entry.content) {
							secretMap.set(entry.content.secret, ref);
							loadedKeys.set(key, ref);
						}
					}
					ctx.ui.setStatus("op", `1P: ${secretMap.size} secret(s) inherited`);
				}
			} catch (err) {
				console.error("[op] failed to inherit secrets:", err instanceof Error ? err.message : err);
			}
		}
	});

	// ── op_list: browse vaults and items (metadata only) ─────────────
	pi.registerTool({
		name: "op_list",
		label: "List 1Password",
		description: [
			"Browse 1Password vaults and items (metadata only, never returns secret values).",
			"- No params: list all vaults",
			"- vault: list items in a vault (by name or ID)",
			"- vault + item: show item field structure (field names, types, sections — no values)",
			"",
			"Use this to discover what's available before loading secrets with op_load.",
		].join("\n"),
		parameters: Type.Object({
			vault: Type.Optional(Type.String({ description: "Vault name or ID" })),
			item: Type.Optional(Type.String({ description: "Item name or ID (requires vault)" })),
		}),

		async execute(_toolCallId, params) {
			const { vault, item } = params as { vault?: string; item?: string };

			try {
				const opClient = await getClient();

				// no params → list vaults
				if (!vault) {
					const vaults = await opClient.vaults.list();
					const lines = vaults.map(
						(v) => `  ${v.title} (${v.id}) — ${v.activeItemCount} items, ${v.vaultType}`,
					);
					return {
						content: [
							{ type: "text" as const, text: `${vaults.length} vault(s):\n${lines.join("\n")}` },
						],
					};
				}

				const isVaultId = /^[a-z0-9]{26}$/.test(vault);
				const matched = isVaultId
					? { id: vault, title: vault } // resolve title lazily if needed
					: (await opClient.vaults.list()).find(
							(v) => v.title.toLowerCase() === vault.toLowerCase(),
					  );
				if (!matched) {
					return {
						content: [{ type: "text" as const, text: `vault not found: ${vault}` }],
						isError: true,
					};
				}

				// vault only → list items
				if (!item) {
					const items = await opClient.items.list(matched.id);
					const lines = items.map(
						(i) => `  ${i.title} (${i.id}) — ${i.category}`,
					);
					return {
						content: [
							{
								type: "text" as const,
								text: `${items.length} item(s) in "${matched.title}":\n${lines.join("\n")}`,
							},
						],
					};
				}

				// vault + item → show field structure (no values)
				const items = await opClient.items.list(matched.id);
				const itemLower = item.toLowerCase();
				const matchedItem = items.find(
					(i) => i.id === item || i.title.toLowerCase() === itemLower,
				);
				if (!matchedItem) {
					return {
						content: [{ type: "text" as const, text: `item not found: ${item} in vault "${matched.title}"` }],
						isError: true,
					};
				}

				const fullItem = await opClient.items.get(matched.id, matchedItem.id);

				const sectionMap = new Map(fullItem.sections.map((s) => [s.id, s.title]));
				const fieldLines = fullItem.fields.map((f) => {
					const section = f.sectionId ? sectionMap.get(f.sectionId) ?? f.sectionId : null;
					const prefix = section ? `[${section}] ` : "";
					const ref = section
						? `op://${matched.title}/${fullItem.title}/${section}/${f.title}`
						: `op://${matched.title}/${fullItem.title}/${f.title}`;
					return `  ${prefix}${f.title} (${f.fieldType}) → ${ref}`;
				});

				return {
					content: [
						{
							type: "text" as const,
							text: `"${fullItem.title}" (${fullItem.category}) in "${matched.title}":\n${fieldLines.join("\n")}`,
						},
					],
				};
			} catch (err) {
				return {
					content: [
						{
							type: "text" as const,
							text: `1password error: ${err instanceof Error ? err.message : String(err)}`,
						},
					],
					isError: true,
				};
			}
		},
	});

	// ── op_load: resolve and inject secrets ──────────────────────────
	pi.registerTool({
		name: "op_load",
		label: "Load Secrets",
		description: [
			"Load 1Password secrets into the session environment.",
			"Values starting with 'op://' are resolved from 1Password via the SDK.",
			"The resolved secret values are NEVER returned to the agent — they are injected directly into process.env.",
			"All subsequent bash calls inherit them automatically. All tool output is scanned and any leaked secret values are redacted.",
			"",
			"Example env: { \"DATABASE_URL\": \"op://Dev/postgres/connection-string\", \"APP_ENV\": \"production\" }",
		].join("\n"),
		parameters: Type.Object({
			env: Type.Record(Type.String(), Type.String(), {
				description:
					"Environment variables to load. Values starting with 'op://' are resolved from 1Password. Plain values pass through.",
			}),
		}),

		async execute(_toolCallId, params) {
			const { env: envMap } = params as { env: Record<string, string> };

			const refs: string[] = [];
			const refKeys: string[] = [];
			const plain: Record<string, string> = {};

			for (const [key, value] of Object.entries(envMap)) {
				if (value.startsWith(OP_REF_PREFIX)) {
					refs.push(value);
					refKeys.push(key);
				} else {
					plain[key] = value;
				}
			}

			const resolved: Record<string, string> = { ...plain };

			if (refs.length > 0) {
				try {
					const opClient = await getClient();
					const results = await opClient.secrets.resolveAll(refs);

					for (let i = 0; i < refs.length; i++) {
						const ref = refs[i];
						const key = refKeys[i];
						const entry = results.individualResponses[ref];

						if (entry.error) {
							const msg = entry.error.message ?? entry.error.type;
							return {
								content: [{ type: "text" as const, text: `failed to resolve ${ref}: ${msg}` }],
								isError: true,
							};
						}

						if (entry.content) {
							resolved[key] = entry.content.secret;
							secretMap.set(entry.content.secret, ref);
						}
					}
				} catch (err) {
					return {
						content: [
							{
								type: "text" as const,
								text: `1password error: ${err instanceof Error ? err.message : String(err)}`,
							},
						],
						isError: true,
					};
				}
			}

			for (const [key, value] of Object.entries(resolved)) {
				process.env[key] = value;
				loadedKeys.set(key, envMap[key]);
			}

			persistRefMap();

			const loaded = Object.entries(envMap)
				.map(([k, v]) => `  ${k}=${v.startsWith(OP_REF_PREFIX) ? v : "(plain)"}`)
				.join("\n");

			return {
				content: [
					{
						type: "text" as const,
						text: `loaded ${Object.keys(envMap).length} env var(s) into session:\n${loaded}\n\nthese are now available in all bash calls as $VAR.`,
					},
				],
			};
		},
	});
}
