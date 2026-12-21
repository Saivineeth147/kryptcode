/**
 * Anthropic TypeScript SDK.
 *
 *   import { anthropic } from "kryptcode/anthropic";
 *   const client = await anthropic("my-agent");
 */
import Anthropic, { type ClientOptions } from "@anthropic-ai/sdk";
import type { Gateway } from "../gateway.js";
import { gatewayOf } from "./util.js";

export async function anthropic(gw?: Gateway | string, opts: ClientOptions & { apiKeyEnv?: string } = {}): Promise<Anthropic> {
  const g = await gatewayOf(gw);
  const { apiKeyEnv = "ANTHROPIC_API_KEY", ...rest } = opts;
  return new Anthropic({ ...rest, apiKey: rest.apiKey ?? g.placeholder(apiKeyEnv), fetch: g.fetch as never });
}
