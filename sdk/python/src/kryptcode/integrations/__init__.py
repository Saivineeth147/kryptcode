"""Integrations with agent frameworks and model SDKs.

Each module imports its framework lazily, so install only what you use:

    kryptcode.integrations.openai            OpenAI Python SDK
    kryptcode.integrations.anthropic         Anthropic Python SDK
    kryptcode.integrations.openai_agents     OpenAI Agents SDK (models and remote MCP servers)
    kryptcode.integrations.langchain         LangChain and LangGraph chat models
    kryptcode.integrations.pydantic_ai       Pydantic AI providers
    kryptcode.integrations.claude_agent_sdk  Claude Agent SDK (runs the Claude Code CLI)
    kryptcode.integrations.google_adk        Google ADK and google-genai
    kryptcode.integrations.crewai            CrewAI (OpenAI and Anthropic models)
    kryptcode.integrations.litellm           LiteLLM SDK and proxy (secret manager)
    kryptcode.integrations.mcp               Remote MCP servers over streamable HTTP
"""
