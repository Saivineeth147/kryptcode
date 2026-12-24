// Each integration against the real gateway and the fake model API. The fake API only
// answers when the real key arrives, so a passing call proves KryptCode swapped it in.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { connect, denial, kryptcodeError, Gateway, GatewayUnavailable, parseEnvOutput } from "../dist/index.js";
import { openai } from "../dist/integrations/openai.js";
import { anthropic } from "../dist/integrations/anthropic.js";
import { providerSettings } from "../dist/integrations/ai-sdk.js";
import { model as agentsModel, useKryptCode } from "../dist/integrations/openai-agents.js";
import { chatOpenAI } from "../dist/integrations/langchain.js";
import { options as claudeOptions, env as claudeEnv } from "../dist/integrations/claude-agent-sdk.js";
import { streamableHttpTransport } from "../dist/integrations/mcp.js";
import { startLab } from "./lab.mjs";

let lab, alpha, beta;
const MSG = [{ role: "user", content: "ping" }];

before(async () => {
  lab = await startLab();
  alpha = await connect("alpha", { config: lab.config });
  beta = await connect("beta", { config: lab.config });
});
after(async () => {
  await alpha?.close();
  await beta?.close();
  await lab?.stop();
});

const allKeysOk = async (n) => {
  const s = await lab.seen();
  if (n !== undefined) assert.equal(s.length, n, JSON.stringify(s));
  assert.ok(s.length > 0 && s.every((x) => x.key_ok), JSON.stringify(s));
};

test("OpenAI SDK: create and stream", async () => {
  await lab.reset();
  const c = await openai(alpha, { baseURL: `${lab.upstream}/v1` });
  assert.equal(c.apiKey, "kcp_openai");
  const r = await c.chat.completions.create({ model: "m", messages: MSG });
  assert.equal(r.choices[0].message.content, "pong from lab");
  let text = "";
  for await (const ch of await c.chat.completions.create({ model: "m", messages: MSG, stream: true })) text += ch.choices[0]?.delta?.content ?? "";
  assert.equal(text.trim(), "pong from lab");
  await allKeysOk(2);
});

test("OpenAI SDK: refusal is final and readable", async () => {
  const c = await openai(alpha, { baseURL: "https://api.not-allowed.example/v1", maxRetries: 2 });
  const n = await lab.auditSize();
  await assert.rejects(c.chat.completions.create({ model: "m", messages: MSG }), (e) => {
    assert.equal(e.status, 403);
    assert.equal(denial(e).reason, "host_not_allowed");
    return true;
  });
  assert.equal((await lab.auditSince(n)).length, 1); // not retried
});

test("denial() gives the rule and the audit id for every SDK's error", async () => {
  const { generateText } = await import("ai");
  const { createOpenAI } = await import("@ai-sdk/openai");
  const { Agent, run, setTracingDisabled } = await import("@openai/agents");
  setTracingDisabled(true);
  for (const [baseURL, want] of [[`${lab.upstream}/admin`, { reason: "policy", rule: "admin" }], ["https://api.not-allowed.example/v1", { reason: "host_not_allowed", rule: undefined }]]) {
    const calls = {
      openai: async () => (await openai(alpha, { baseURL })).chat.completions.create({ model: "m", messages: MSG }),
      anthropic: async () => (await anthropic(alpha, { baseURL })).messages.create({ model: "m", max_tokens: 16, messages: MSG }),
      "ai-sdk": async () => generateText({ model: createOpenAI({ ...providerSettings(alpha, "OPENAI_API_KEY"), baseURL }).chat("m"), prompt: "ping" }),
      langchain: async () => (await chatOpenAI(alpha, { model: "m", configuration: { baseURL } })).invoke("ping"),
      agents: async () => run(new Agent({ name: "a", model: await agentsModel(alpha, "m", { api: "chat_completions", baseURL }) }), "ping"),
    };
    for (const [name, call] of Object.entries(calls)) {
      const n = await lab.auditSize();
      const d = denial(await call().then(() => assert.fail("not refused"), (e) => e));
      assert.equal(d?.status, 403, name);
      assert.equal(d.reason, want.reason, name);
      assert.equal(d.rule, want.rule, name);
      assert.deepEqual((await lab.auditSince(n)).map((e) => e.id), [d.auditId], name);
    }
  }
});

test("OpenAI SDK: gateway down is a connection error with GatewayUnavailable inside", async () => {
  const out = parseEnvOutput((await import("node:child_process")).spawnSync(lab.bin, ["env", "--agent", "alpha", "--config", lab.config], { encoding: "utf8" }).stdout);
  out.exports.HTTPS_PROXY = "http://alpha:x@127.0.0.1:9";
  const c = await openai(new Gateway(out), { baseURL: `${lab.upstream}/v1`, maxRetries: 0 });
  await assert.rejects(c.chat.completions.create({ model: "m", messages: MSG }), (e) => kryptcodeError(e) instanceof GatewayUnavailable);
});

test("Anthropic SDK: create, stream and a per-agent refusal", async () => {
  await lab.reset();
  const c = await anthropic(alpha, { baseURL: lab.upstream });
  const r = await c.messages.create({ model: "m", max_tokens: 16, messages: MSG });
  assert.equal(r.content[0].text, "pong from lab");
  let text = "";
  for await (const ev of await c.messages.create({ model: "m", max_tokens: 16, messages: MSG, stream: true })) {
    if (ev.type === "content_block_delta") text += ev.delta.text;
  }
  assert.equal(text.trim(), "pong from lab");
  await allKeysOk(2);
  const b = await anthropic(beta, { baseURL: lab.upstream, maxRetries: 0 });
  await assert.rejects(b.messages.create({ model: "m", max_tokens: 16, messages: MSG }), (e) => denial(e)?.reason === "policy");
});

test("Vercel AI SDK: generateText and streamText with OpenAI and Anthropic providers", async () => {
  await lab.reset();
  const { generateText, streamText } = await import("ai");
  const { createOpenAI } = await import("@ai-sdk/openai");
  const { createAnthropic } = await import("@ai-sdk/anthropic");
  const oai = createOpenAI({ ...providerSettings(alpha, "OPENAI_API_KEY"), baseURL: `${lab.upstream}/v1` });
  const r1 = await generateText({ model: oai.chat("m"), prompt: "ping" });
  assert.equal(r1.text, "pong from lab");
  const s = streamText({ model: oai.chat("m"), prompt: "ping" });
  let text = "";
  for await (const t of s.textStream) text += t;
  assert.equal(text.trim(), "pong from lab");
  const ant = createAnthropic({ ...providerSettings(alpha, "ANTHROPIC_API_KEY"), baseURL: `${lab.upstream}/v1` });
  const r2 = await generateText({ model: ant("m"), prompt: "ping" });
  assert.equal(r2.text, "pong from lab");
  await allKeysOk(3);
});

test("OpenAI Agents SDK: an agent's run goes through KryptCode", async () => {
  await lab.reset();
  const { Agent, run, setTracingDisabled } = await import("@openai/agents");
  setTracingDisabled(true);
  const agent = new Agent({ name: "helper", instructions: "Answer.", model: await agentsModel(alpha, "m", { api: "chat_completions", baseURL: `${lab.upstream}/v1` }) });
  const result = await run(agent, "ping");
  assert.equal(result.finalOutput, "pong from lab");
  await allKeysOk();
  const g = await useKryptCode(alpha, { baseURL: `${lab.upstream}/v1` });
  assert.equal(g, alpha);
});

test("LangChain.js: invoke and stream", async () => {
  await lab.reset();
  const llm = await chatOpenAI(alpha, { model: "m", configuration: { baseURL: `${lab.upstream}/v1` } });
  assert.equal((await llm.invoke("ping")).content, "pong from lab");
  let text = "";
  for await (const c of await llm.stream("ping")) text += c.content;
  assert.equal(text.trim(), "pong from lab");
  await allKeysOk(2);
});

test("env() ignores upper and lower case on Windows", { skip: process.platform !== "win32" }, async () => {
  const env = alpha.env({ openai_api_key: "another-real-key", Openai_Api_Key: "another-real-key", Path: "kept" });
  assert.ok(!Object.values(env).includes("another-real-key"));
  assert.equal(env.OPENAI_API_KEY, "kcp_openai");
  assert.equal(env.Path, "kept");
});

test("Claude Agent SDK options: full env with no real secrets", async () => {
  process.env.LAB_ANTHROPIC_KEY = lab.real_anthropic_key;
  process.env.global_agent_https_proxy = "http://bypass:1";
  try {
    const gw = await connect("alpha", { config: lab.config });
    const o = await claudeOptions(gw, { maxTurns: 1, env: { MY_VAR: "1", HTTPS_PROXY: "http://elsewhere:1" } });
    assert.equal(o.maxTurns, 1);
    assert.equal(o.env.MY_VAR, "1");
    const pathName = Object.keys(process.env).find((k) => k.toUpperCase() === "PATH"); // Path on Windows
    assert.equal(o.env[pathName], process.env.PATH);
    assert.equal(o.env.LAB_ANTHROPIC_KEY, undefined);
    assert.equal(o.env.global_agent_https_proxy, undefined);
    assert.equal(o.env.ANTHROPIC_API_KEY, "sk-ant-kryptcode-lab");
    assert.ok(o.env.HTTPS_PROXY.endsWith(gw.address));
    assert.ok(!Object.values(o.env).includes(lab.real_anthropic_key));
    assert.deepEqual(claudeEnv(gw), gw.env());
    await gw.close();
  } finally {
    delete process.env.LAB_ANTHROPIC_KEY;
    delete process.env.global_agent_https_proxy;
  }
});

test("MCP transport sends its requests through KryptCode", async () => {
  const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
  const client = new Client({ name: "t", version: "0" });
  const n = await lab.auditSize();
  // The fake API has no MCP endpoint: the connect fails, but the request must show in the audit log.
  await assert.rejects(client.connect(streamableHttpTransport(alpha, `${lab.upstream}/mcp`)));
  const added = await lab.auditSince(n);
  assert.ok(added.some((e) => e.path === "/mcp" && e.agent === "alpha"), JSON.stringify(added));
});
