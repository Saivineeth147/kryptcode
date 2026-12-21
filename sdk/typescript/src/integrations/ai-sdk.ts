/**
 * Vercel AI SDK (and frameworks built on it, such as Mastra).
 *
 *   import { connect } from "kryptcode";
 *   import { providerSettings } from "kryptcode/ai-sdk";
 *   import { createOpenAI } from "@ai-sdk/openai";
 *   const gw = await connect("my-agent");
 *   const openai = createOpenAI(providerSettings(gw, "OPENAI_API_KEY"));
 *   await generateText({ model: openai("gpt-5"), prompt: "..." });
 *
 * Works with every AI SDK provider package: they all take `apiKey` and `fetch`.
 */
import type { Gateway, FetchFn } from "../gateway.js";

export interface ProviderSettings {
  apiKey: string;
  fetch: FetchFn;
}

/** `{ apiKey, fetch }` for any AI SDK provider factory (createOpenAI, createAnthropic, createGoogleGenerativeAI, ...). */
export function providerSettings(gw: Gateway, apiKeyEnv: string): ProviderSettings {
  return { apiKey: gw.placeholder(apiKeyEnv), fetch: gw.fetch };
}
