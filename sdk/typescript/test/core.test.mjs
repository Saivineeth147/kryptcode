import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { spawnSync } from "node:child_process";
import {
  connect, Gateway, parseEnvOutput, denial, kryptcodeError, raiseForDenial,
  Denied, GatewayNotFound, GatewayUnavailable, UntrustedCertificate,
} from "../dist/index.js";
import { startLab } from "./lab.mjs";

let lab, alpha, beta;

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

const exportsOf = (gw) => {
  // Rebuild a gateway's settings with `kryptcode env` (the class keeps them private).
  const out = spawnSync(lab.bin, ["env", "--agent", gw.agent, "--config", lab.config], { encoding: "utf8" });
  return parseEnvOutput(out.stdout);
};

const closedPort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, "127.0.0.1", () => {
    const { port } = s.address();
    s.close(() => resolve(port));
  });
});

test("parseEnvOutput handles quotes and unsets, rejects bad input", () => {
  const { exports, unsets } = parseEnvOutput(
    "unset GLOBAL_AGENT_HTTPS_PROXY\nexport HTTPS_PROXY='http://a:t@127.0.0.1:1'\nexport WEIRD='it'\\''s'\nexport EMPTY=''\n");
  assert.deepEqual(unsets, ["GLOBAL_AGENT_HTTPS_PROXY"]);
  assert.equal(exports.WEIRD, "it's");
  assert.equal(exports.EMPTY, "");
  for (const bad of ["export X=unquoted\nexport HTTPS_PROXY='http://a@1.2.3.4:1'", "export X='a'b'\nexport HTTPS_PROXY='http://a@1.2.3.4:1'", "echo hi", "export X='a'"]) {
    assert.throws(() => parseEnvOutput(bad), GatewayNotFound);
  }
});

test("placeholders come from kryptcode env, custom ones included", () => {
  assert.equal(alpha.agent, "alpha");
  assert.equal(alpha.placeholder("OPENAI_API_KEY"), "kcp_openai");
  assert.equal(alpha.placeholder("ANTHROPIC_API_KEY"), "sk-ant-kryptcode-lab");
  assert.ok(!("HTTPS_PROXY" in alpha.placeholders));
  assert.throws(() => alpha.placeholder("NOPE"), /export_as/);
});

test("the agent token never shows", () => {
  const token = readFileSync(lab.config.replace(/kryptcode\.yaml$/, "agents/alpha.token"), "utf8").trim();
  for (const s of [String(alpha), JSON.stringify(alpha), inspect(alpha)]) assert.ok(!s.includes(token), s);
});

test("connect errors are clear", async () => {
  await assert.rejects(connect("nobody", { config: lab.config }), /not in the config/);
  await assert.rejects(connect("alpha", { config: lab.config, binary: "/nonexistent/kryptcode" }), /not on PATH/);
  const saved = process.env.KRYPTCODE_AGENT;
  delete process.env.KRYPTCODE_AGENT;
  await assert.rejects(connect(), /name the agent/);
  if (saved) process.env.KRYPTCODE_AGENT = saved;
});

test("real key swapped in, echo scrubbed", async () => {
  await lab.reset();
  let r = await alpha.fetch(`${lab.upstream}/v1/chat/completions`, {
    method: "POST", body: JSON.stringify({ model: "m" }),
    headers: { authorization: `Bearer ${alpha.placeholder("OPENAI_API_KEY")}`, "content-type": "application/json" },
  });
  assert.equal(r.status, 200);
  assert.equal((await lab.seen()).at(-1).key_ok, true);
  r = await alpha.fetch(`${lab.upstream}/echo`, { headers: { authorization: "Bearer kcp_openai" } });
  const text = await r.text();
  assert.deepEqual(JSON.parse(text), { authorization: "Bearer kcp_openai" });
  assert.ok(!text.includes(lab.real_openai_key));
});

test("global Request objects and FormData bodies work", async () => {
  await lab.reset();
  const r = await alpha.fetch(new Request(`${lab.upstream}/v1/chat/completions`, {
    method: "POST", body: JSON.stringify({ model: "m" }), headers: { authorization: "Bearer kcp_openai" },
  }));
  assert.equal(r.status, 200);
  const fd = new FormData();
  fd.append("file", new Blob(["hello"]), "a.txt");
  const r2 = await alpha.fetch(`${lab.upstream}/echo`, { method: "GET", headers: { authorization: "Bearer kcp_openai" } });
  assert.equal(r2.status, 200);
  const r3 = await alpha.fetch(`${lab.upstream}/v1/chat/completions`, { method: "POST", body: fd, headers: { authorization: "Bearer kcp_openai" } });
  assert.equal(r3.status, 200); // multipart body reached the API intact enough to be answered
});

test("policy refusal is readable", async () => {
  await lab.reset();
  const n = await lab.auditSize();
  const r = await alpha.fetch(`${lab.upstream}/admin/drop`, { method: "POST", body: "{}" });
  assert.equal(r.status, 403);
  const d = denial(r);
  assert.equal(d.reason, "policy");
  assert.equal(d.rule, "admin");
  assert.ok((await lab.auditSince(n)).some((e) => e.id === d.auditId && e.decision === "deny"));
  assert.deepEqual(await lab.seen(), []);
  await assert.rejects(raiseForDenial(r), (e) => e instanceof Denied && e.denial.rule === "admin");
});

test("host not allowed is a final 403 with the gateway's audit id", async () => {
  const n = await lab.auditSize();
  const r = await alpha.fetch("https://evil.example/upload");
  assert.equal(r.status, 403);
  const d = denial(r);
  assert.equal(d.reason, "host_not_allowed");
  assert.equal(d.host, "evil.example:443");
  const added = await lab.auditSince(n);
  assert.equal(added.length, 1);
  assert.equal(added[0].id, d.auditId);
});

test("wrong agent token is a 407", async () => {
  const out = exportsOf(alpha);
  out.exports.HTTPS_PROXY = out.exports.HTTPS_PROXY.replace("alpha:", "alpha:wrong");
  const gw = new Gateway(out);
  const r = await gw.fetch("https://example.com/");
  assert.equal(r.status, 407);
  assert.equal(denial(r).reason, "agent_auth_failed");
  await gw.close();
});

test("agents get their own rules and audit names", async () => {
  const body = JSON.stringify({ model: "m", max_tokens: 5, messages: [] });
  const n = await lab.auditSize();
  const ra = await alpha.fetch(`${lab.upstream}/v1/messages`, { method: "POST", body, headers: { "x-api-key": "sk-ant-kryptcode-lab" } });
  const rb = await beta.fetch(`${lab.upstream}/v1/messages`, { method: "POST", body, headers: { "x-api-key": "sk-ant-kryptcode-lab" } });
  assert.equal(ra.status, 200);
  assert.equal(denial(rb).rule, "beta-no-messages");
  assert.deepEqual((await lab.auditSince(n, 2)).map((e) => e.agent).sort(), ["alpha", "beta"]);
});

test("streaming arrives in pieces", async () => {
  const r = await alpha.fetch(`${lab.upstream}/v1/chat/completions`, {
    method: "POST", body: JSON.stringify({ model: "m", stream: true }), headers: { authorization: "Bearer kcp_openai" },
  });
  const t0 = Date.now();
  const stamps = [];
  for await (const chunk of r.body) stamps.push(Date.now() - t0);
  assert.ok(stamps.length >= 3, `chunks: ${stamps.length}`);
  assert.ok(stamps.at(-1) - stamps[0] > 150, `spread ${stamps.at(-1) - stamps[0]} ms`);
});

test("gateway down: GatewayUnavailable, never direct", async () => {
  await lab.reset();
  const out = exportsOf(alpha);
  out.exports.HTTPS_PROXY = `http://alpha:x@127.0.0.1:${await closedPort()}`;
  const gw = new Gateway(out);
  await assert.rejects(gw.fetch(`${lab.upstream}/echo`), GatewayUnavailable);
  await assert.rejects(gw.check(1000), GatewayUnavailable);
  assert.deepEqual(await lab.seen(), []);
});

test("untrusted CA fails closed", async () => {
  const out = exportsOf(alpha);
  out.exports.SSL_CERT_FILE = `${lab.work}/pki/ca.pem`; // not the KryptCode CA
  const gw = new Gateway(out);
  await assert.rejects(gw.fetch(`${lab.upstream}/echo`), (e) => e instanceof UntrustedCertificate && kryptcodeError(e) === e);
  await gw.close();
});

test("missing CA file", () => {
  const out = exportsOf(alpha);
  out.exports.SSL_CERT_FILE = "/nonexistent/ca-bundle.pem";
  assert.throws(() => new Gateway(out), /CA bundle/);
});

test("a caller's dispatcher cannot route around the gateway", async () => {
  const { Agent } = await import("undici");
  const n = await lab.auditSize();
  const r = await alpha.fetch(`${lab.upstream}/echo`, { dispatcher: new Agent(), headers: { authorization: "Bearer kcp_openai" } });
  assert.equal(r.status, 200);
  assert.equal((await lab.auditSince(n)).length, 1);
});

test("upstream 403 is not a denial", async () => {
  const r = await alpha.fetch(`${lab.upstream}/v1beta/models/x:generateContent`, { method: "POST", body: "{}", headers: { "x-goog-api-key": "wrong" } });
  assert.equal(r.status, 403);
  assert.equal(denial(r), undefined);
});

test("env for child processes, and a warning naming what is still set", async () => {
  process.env.LAB_OPENAI_KEY = lab.real_openai_key;
  process.env.npm_config_https_proxy = "http://bypass:1";
  process.env.npm_config_noproxy = ""; // what npm sets in every script it runs
  const warnings = [];
  const onWarn = (w) => { if (w.code === "KRYPTCODE_UNSET") warnings.push(w.message); };
  process.on("warning", onWarn);
  try {
    const gw = await connect("alpha", { config: lab.config });
    await new Promise((r) => setImmediate(r));
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /LAB_OPENAI_KEY/);
    assert.match(warnings[0], /npm_config_https_proxy/);
    assert.doesNotMatch(warnings[0], /npm_config_noproxy/);
    assert.ok(!warnings[0].includes(lab.real_openai_key));
    const env = gw.env();
    assert.equal(env.LAB_OPENAI_KEY, undefined);
    assert.equal(env.npm_config_https_proxy, undefined);
    assert.equal(env.OPENAI_API_KEY, "kcp_openai");
    assert.equal(env.KRYPTCODE_AGENT, "alpha");
    await gw.close();
  } finally {
    process.off("warning", onWarn);
    delete process.env.LAB_OPENAI_KEY;
    delete process.env.npm_config_https_proxy;
    delete process.env.npm_config_noproxy;
  }
});

test("inside kryptcode exec without a binary, settings come from the environment", async () => {
  const { exports } = exportsOf(alpha);
  const saved = { ...process.env };
  Object.assign(process.env, exports, { KRYPTCODE_BIN: "/nonexistent/kryptcode" });
  try {
    const gw = await connect("alpha");
    assert.equal(gw.address, alpha.address);
    assert.equal(gw.placeholder("OPENAI_API_KEY"), "kcp_openai");
    await assert.rejects(connect("beta"), GatewayNotFound);
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    Object.assign(process.env, saved);
  }
});

test("abort signals from the platform's AbortController work", async () => {
  const ac = new AbortController();
  const p = alpha.fetch(`${lab.upstream}/v1/chat/completions`, {
    method: "POST", body: JSON.stringify({ model: "m", stream: true }), headers: { authorization: "Bearer kcp_openai" }, signal: ac.signal,
  });
  const r = await p;
  const reader = r.body.getReader();
  await reader.read();
  ac.abort();
  await assert.rejects(reader.read(), (e) => e.name === "AbortError" || /abort/i.test(String(e)));
  await assert.rejects(alpha.fetch(`${lab.upstream}/echo`, { signal: AbortSignal.abort() }), (e) => e.name === "AbortError");
});
