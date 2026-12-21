/**
 * OpenAI Node SDK.
 *
 *   import { openai } from "kryptcode/openai";
 *   const client = await openai("my-agent");
 */
import OpenAI, { type ClientOptions } from "openai";
import type { Gateway } from "../gateway.js";
import { gatewayOf } from "./util.js";

export async function openai(gw?: Gateway | string, opts: ClientOptions & { apiKeyEnv?: string } = {}): Promise<OpenAI> {
  const g = await gatewayOf(gw);
  const { apiKeyEnv = "OPENAI_API_KEY", ...rest } = opts;
  return new OpenAI({ ...rest, apiKey: rest.apiKey ?? g.placeholder(apiKeyEnv), fetch: g.fetch as never });
}
