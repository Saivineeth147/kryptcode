/**
 * Remote MCP servers through KryptCode, with the MCP TypeScript SDK.
 * KryptCode checks every tools/call against its MCP tool rules and hides
 * denied tools from tools/list.
 *
 *   import { Client } from "@modelcontextprotocol/sdk/client/index.js";
 *   import { streamableHttpTransport } from "kryptcode/mcp";
 *   await client.connect(streamableHttpTransport(gw, "https://mcp.example.com/mcp"));
 */
import { StreamableHTTPClientTransport, type StreamableHTTPClientTransportOptions } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Gateway } from "../gateway.js";

export function streamableHttpTransport(gw: Gateway, url: string | URL, opts: StreamableHTTPClientTransportOptions = {}) {
  return new StreamableHTTPClientTransport(new URL(url), { ...opts, fetch: gw.fetch as never });
}
