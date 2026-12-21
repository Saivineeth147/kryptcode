/**
 * OpenAI Agents SDK for TypeScript.
 *
 *   import { useKryptCode, model } from "kryptcode/openai-agents";
 *   await useKryptCode("my-app");                                    // every agent
 *   new Agent({ name: "researcher", model: await model(await connect("researcher"), "gpt-5") });
 *
 * Tracing uploads use the SDK's own client, outside KryptCode; useKryptCode
 * does not hand it the placeholder key. Set a tracing key separately or turn
 * tracing off.
 */
import { OpenAIChatCompletionsModel, OpenAIResponsesModel, setDefaultOpenAIClient } from "@openai/agents";
import type { ClientOptions } from "openai";
import type { Gateway } from "../gateway.js";
import { openai } from "./openai.js";
import { gatewayOf } from "./util.js";

export async function useKryptCode(gw?: Gateway | string, opts: ClientOptions = {}): Promise<Gateway> {
  const g = await gatewayOf(gw);
  setDefaultOpenAIClient((await openai(g, opts)) as never);
  return g;
}

export async function model(
  gw: Gateway | string,
  name: string,
  opts: ClientOptions & { api?: "responses" | "chat_completions" } = {},
) {
  const { api = "responses", ...rest } = opts;
  const client = (await openai(gw, rest)) as never;
  if (api === "chat_completions") return new OpenAIChatCompletionsModel(client, name);
  if (api === "responses") return new OpenAIResponsesModel(client, name);
  throw new Error("api must be 'responses' or 'chat_completions'");
}
