/**
 * Claude Agent SDK for TypeScript.
 *
 * The SDK runs the Claude Code CLI as a child process. `options` starts it the
 * way `kryptcode exec` would: through the gateway, trusting the KryptCode CA,
 * with placeholders instead of keys, and without real secrets or proxy bypass
 * settings from this process's environment.
 *
 *   import { query } from "@anthropic-ai/claude-agent-sdk";
 *   import { options } from "kryptcode/claude-agent-sdk";
 *   for await (const m of query({ prompt: "...", options: await options("claude-code", { maxTurns: 3 }) })) {}
 */
import type { Options } from "@anthropic-ai/claude-agent-sdk";
import type { Gateway } from "../gateway.js";
import { gatewayOf } from "./util.js";

/**
 * The SDK's `env` replaces the child's environment, so this is the full
 * environment: `extra` over process.env, then the gateway's settings, which
 * `extra` cannot override.
 */
export function env(gw: Gateway, extra: Record<string, string | undefined> = {}): Record<string, string> {
  return gw.env({ ...process.env, ...extra });
}

export async function options(gw?: Gateway | string, opts: Options = {}): Promise<Options> {
  const g = await gatewayOf(gw);
  return { ...opts, env: env(g, opts.env ?? {}) };
}
