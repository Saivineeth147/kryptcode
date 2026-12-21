/**
 * LangChain.js and LangGraph.js.
 *
 *   import { chatOpenAI } from "kryptcode/langchain";
 *   const llm = await chatOpenAI("my-agent", { model: "gpt-5" });
 */
import { ChatOpenAI, type ChatOpenAIFields } from "@langchain/openai";
import type { Gateway } from "../gateway.js";
import { gatewayOf } from "./util.js";

export async function chatOpenAI(gw?: Gateway | string, fields: ChatOpenAIFields & { apiKeyEnv?: string } = {}): Promise<ChatOpenAI> {
  const g = await gatewayOf(gw);
  const { apiKeyEnv = "OPENAI_API_KEY", configuration, ...rest } = fields;
  return new ChatOpenAI({
    ...rest,
    apiKey: rest.apiKey ?? g.placeholder(apiKeyEnv),
    configuration: { ...(configuration ?? {}), fetch: g.fetch as never },
  });
}
