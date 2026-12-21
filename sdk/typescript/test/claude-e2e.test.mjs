// Real Claude Code CLI, started by the Claude Agent SDK, through KryptCode. Child processes skip
// the gateway for 127.0.0.1 (NO_PROXY, as with kryptcode exec), so the fake API listens on 127.0.0.2: Linux only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { connect } from "../dist/index.js";
import { options } from "../dist/integrations/claude-agent-sdk.js";
import { startLab } from "./lab.mjs";

const hasClaude = spawnSync(process.platform === "win32" ? "where" : "which", ["claude"]).status === 0;

test("Claude Code through KryptCode", { skip: process.platform !== "linux" || !hasClaude ? "needs Linux and the claude CLI" : false }, async () => {
  const { query } = await import("@anthropic-ai/claude-agent-sdk");
  const lab = await startLab("127.0.0.2");
  try {
    const gw = await connect("alpha", { config: lab.config });
    const o = await options(gw, {
      maxTurns: 1, model: "claude-sonnet-4-5", permissionMode: "bypassPermissions",
      pathToClaudeCodeExecutable: spawnSync("which", ["claude"], { encoding: "utf8" }).stdout.trim(),
      env: { ANTHROPIC_BASE_URL: lab.upstream, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", HOME: lab.home },
    });
    let result;
    for await (const m of query({ prompt: "ping", options: o })) if (m.type === "result") result = m;
    assert.ok(result && !result.is_error, JSON.stringify(result));
    assert.match(result.result, /pong from lab/);
    const seen = await lab.seen();
    assert.ok(seen.length > 0 && seen.every((s) => s.key_ok && s.user_agent.startsWith("claude-cli/")), JSON.stringify(seen));
    await gw.close();
  } finally {
    await lab.stop();
  }
});
