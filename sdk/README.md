# Client libraries

Libraries that let agent frameworks hand out credentials through KryptCode: agent code holds placeholders, and KryptCode swaps in the real secret on the way out.

- [Python](python/): OpenAI, Anthropic, OpenAI Agents SDK, LangChain and LangGraph, Pydantic AI, Claude Agent SDK, Google ADK, CrewAI, LiteLLM (SDK and proxy), MCP.
- [TypeScript](typescript/): Vercel AI SDK, OpenAI, Anthropic, OpenAI Agents SDK, LangChain.js, Claude Agent SDK, MCP.

Both get their settings from `kryptcode env --agent NAME`, so the binary stays the only thing that reads the config and the agent's token. [testlab](testlab/) runs a real `kryptcode run` in front of a fake model API for both test suites.
