import { readFileSync, existsSync } from "node:fs";
import http from "node:http";
import { fetch as undiciFetch, Response as UndiciResponse, type Agent } from "undici";
import { fromEnviron, isGatewayVar, findBinary, runEnv, type EnvOutput } from "./discover.js";
import { GatewayNotFound, GatewayUnavailable, UntrustedCertificate, noteDenialBody } from "./errors.js";
import { GatewayConnectError, TunnelRefused, tunnelAgent } from "./tunnel.js";

const TLS_CODES = new Set([
  "SELF_SIGNED_CERT_IN_CHAIN", "DEPTH_ZERO_SELF_SIGNED_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "CERT_HAS_EXPIRED", "CERT_UNTRUSTED",
  "ERR_TLS_CERT_ALTNAME_INVALID", "CERT_SIGNATURE_FAILURE",
]);

// What the gateway means when it refuses a CONNECT, by status (407 and 400 carry no reason header).
const TUNNEL_REASONS: Record<number, string> = { 407: "agent_auth_failed", 403: "host_not_allowed", 400: "bad_host" };

export type FetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

function* causes(e: unknown): Generator<Record<string, unknown>> {
  const seen = new Set<unknown>();
  while (e && typeof e === "object" && !seen.has(e)) {
    seen.add(e);
    yield e as Record<string, unknown>;
    e = (e as { cause?: unknown }).cause;
  }
}

/**
 * The KryptCode gateway as one agent sees it. Make one with `connect(agent)`.
 * Several gateways for different agents can live in one process: each
 * agent's traffic carries its own token, so KryptCode applies that agent's
 * rules and logs it under that agent's name.
 */
export class Gateway {
  readonly agent: string;
  /** host:port of the gateway (no token). */
  readonly address: string;
  /** CA bundle (system roots plus the KryptCode CA). */
  readonly caBundle: string;
  /** The KryptCode CA alone (what NODE_EXTRA_CA_CERTS points at). */
  readonly caCert: string;
  readonly #exports: Record<string, string>;
  readonly #unsets: string[];
  readonly #fromEnviron: boolean;
  readonly #proxyHost: string;
  readonly #proxyPort: number;
  #agent?: Agent;

  constructor(out: EnvOutput, opts: { fromEnviron?: boolean } = {}) {
    this.#exports = { ...out.exports };
    this.#unsets = [...out.unsets];
    this.#fromEnviron = !!opts.fromEnviron;
    let u: URL;
    try {
      u = new URL(this.#exports.HTTPS_PROXY);
    } catch {
      throw new GatewayNotFound("HTTPS_PROXY is not an http://host:port address");
    }
    if (u.protocol !== "http:" || !u.hostname || !u.port) throw new GatewayNotFound("HTTPS_PROXY is not an http://host:port address");
    this.#proxyHost = u.hostname.replace(/^\[|\]$/g, "");
    this.#proxyPort = Number(u.port);
    this.agent = this.#exports.KRYPTCODE_AGENT || decodeURIComponent(u.username);
    this.address = `${u.hostname}:${u.port}`;
    this.caBundle = this.#exports.SSL_CERT_FILE || this.#exports.REQUESTS_CA_BUNDLE || "";
    this.caCert = this.#exports.NODE_EXTRA_CA_CERTS || this.caBundle;
    if (!this.caBundle || !existsSync(this.caBundle)) {
      throw new GatewayNotFound(`KryptCode CA bundle not found (${this.caBundle || "not set"}); run: kryptcode init`);
    }
    this.fetch = this.fetch.bind(this);
  }

  /** Never shows the agent token. */
  toString(): string {
    return `Gateway(agent=${this.agent}, address=${this.address})`;
  }
  toJSON() {
    return { agent: this.agent, address: this.address };
  }
  [Symbol.for("nodejs.util.inspect.custom")]() {
    return this.toString();
  }

  /** Environment variable name -> placeholder, for every secret exported to this agent. */
  get placeholders(): Record<string, string> {
    if (this.#fromEnviron) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(this.#exports)) if (!isGatewayVar(k)) out[k] = v;
    return out;
  }

  /** The placeholder exported under `name` (for example "OPENAI_API_KEY"). */
  placeholder(name: string): string {
    const p = this.placeholders;
    if (name in p) return p[name];
    if (this.#fromEnviron && process.env[name]) return process.env[name]!;
    const have = Object.keys(p).sort().join(", ") || "none";
    throw new GatewayNotFound(
      `no KryptCode placeholder is exported as ${name} for agent ${JSON.stringify(this.agent)} (exported: ${have}). Add it to a secret's export_as in the KryptCode config.`);
  }

  /** The undici dispatcher: every connection is a tunnel through the gateway. */
  get dispatcher(): Agent {
    if (!this.#agent) {
      const u = new URL(this.#exports.HTTPS_PROXY);
      const user = decodeURIComponent(u.username);
      const pass = decodeURIComponent(u.password);
      this.#agent = tunnelAgent({
        proxyHost: this.#proxyHost,
        proxyPort: this.#proxyPort,
        authorization: user ? "Basic " + Buffer.from(`${user}:${pass}`).toString("base64") : undefined,
        ca: readFileSync(this.caBundle, "utf8"),
      });
    }
    return this.#agent;
  }

  /**
   * A fetch that only talks to the gateway. Pass it to any SDK that takes a
   * custom fetch (OpenAI, Anthropic, the AI SDK, LangChain, MCP).
   */
  readonly fetch: FetchFn = async (input, init) => {
    const [url, reqInit] = await normalize(input, init);
    let resp: UndiciResponse;
    try {
      resp = await undiciFetch(url, { ...(reqInit as object), dispatcher: this.dispatcher } as never);
    } catch (e) {
      const t = this.#translate(e, url);
      if (t instanceof UndiciResponse) return t as unknown as Response;
      throw t;
    }
    // KryptCode's refusals are small JSON bodies. Read one only when it says so and is small.
    const len = Number(resp.headers.get("content-length") ?? "NaN");
    if ((resp.headers.get("x-kryptcode-decision") ?? "").toLowerCase() === "deny" && len >= 0 && len <= 65536) {
      try {
        noteDenialBody(resp, JSON.parse(await resp.clone().text()));
      } catch {
        /* not JSON */
      }
    }
    return resp as unknown as Response;
  };

  #translate(e: unknown, url: string): unknown {
    for (const c of causes(e)) {
      if (c instanceof TunnelRefused) {
        // The gateway's own refusal, as a final response SDKs will not retry.
        const reason = String(c.headers["x-kryptcode-reason"] ?? TUNNEL_REASONS[c.statusCode] ?? "");
        if (!reason) return e; // not a refusal KryptCode documents
        let body: Record<string, unknown>;
        try {
          body = JSON.parse(c.body);
          if (!body || typeof body !== "object") throw new Error();
        } catch {
          body = { error: c.statusCode === 407 ? "kryptcode: unknown agent or wrong token" : "blocked by kryptcode", reason };
        }
        if (!body.host) body.host = c.authority;
        const headers = new Headers();
        for (const [k, v] of Object.entries(c.headers)) {
          if (v !== undefined && !["content-length", "connection", "transfer-encoding"].includes(k)) headers.set(k, Array.isArray(v) ? v.join(", ") : v);
        }
        headers.set("content-type", "application/json");
        headers.set("x-kryptcode-decision", "deny");
        headers.set("x-kryptcode-reason", String(body.reason ?? reason));
        const resp = new UndiciResponse(JSON.stringify(body), { status: c.statusCode, headers: headers as never });
        noteDenialBody(resp, body);
        return resp;
      }
      if (c instanceof GatewayConnectError) {
        return new GatewayUnavailable(`KryptCode is not answering at ${this.address}. Start it with: kryptcode run (${c.message})`, { cause: e });
      }
      if (typeof c.code === "string" && TLS_CODES.has(c.code)) {
        return new UntrustedCertificate(
          `TLS to ${new URL(url).host} through KryptCode failed certificate checks (${c.code}). Is the KryptCode CA in ${this.caBundle}?`, { cause: e });
      }
    }
    return e;
  }

  /**
   * Environment for a child process (an agent CLI, an MCP server): what
   * `kryptcode exec` would set. Starts from `base` (default: process.env),
   * removes what `kryptcode env` says to remove (real secrets, proxy
   * settings that bypass KryptCode) and adds the gateway settings and
   * placeholders.
   */
  env(base: Record<string, string | undefined> = process.env): Record<string, string> {
    const out: Record<string, string> = {};
    // Windows does not tell upper and lower case apart.
    const windows = process.platform === "win32";
    const same = (k: string) => (windows ? k.toUpperCase() : k);
    const drop = new Set([...this.#unsets, ...(windows ? Object.keys(this.#exports) : [])].map(same));
    for (const [k, v] of Object.entries(base)) {
      if (v === undefined || drop.has(same(k))) continue;
      if (["https_proxy", "http_proxy", "all_proxy", "no_proxy"].includes(k.toLowerCase())) continue;
      out[k] = v;
    }
    return Object.assign(out, this.#exports);
  }

  /** Names `kryptcode env` says to remove from a child's environment. */
  get unsets(): readonly string[] {
    return this.#unsets;
  }

  /** Reject with GatewayUnavailable unless KryptCode answers at its address. */
  check(timeoutMs = 3000): Promise<void> {
    return new Promise((resolve, reject) => {
      const req = http.get({ host: this.#proxyHost, port: this.#proxyPort, path: "/__kryptcode/health", agent: false, timeout: timeoutMs }, (res) => {
        res.resume();
        if (res.statusCode === 200) resolve();
        else reject(new GatewayUnavailable(`KryptCode at ${this.address} did not report healthy`));
      });
      req.on("timeout", () => req.destroy(new Error("timed out")));
      req.on("error", (e) => reject(new GatewayUnavailable(`KryptCode is not answering at ${this.address}. Start it with: kryptcode run (${e.message})`, { cause: e })));
    });
  }

  /** Close idle connections to the gateway. */
  async close(): Promise<void> {
    await this.#agent?.close();
    this.#agent = undefined;
  }
}

/**
 * undici's fetch only knows its own Request and FormData classes; SDKs may
 * hand over the global ones. Turn those into a URL and plain init.
 */
async function normalize(input: string | URL | Request, init?: RequestInit): Promise<[string, RequestInit]> {
  let url: string;
  let out: RequestInit = { ...(init ?? {}) };
  if (typeof input === "string") url = input;
  else if (input instanceof URL) url = input.href;
  else if (input && typeof input === "object" && "url" in input) {
    const r = input as Request;
    url = r.url;
    const fromReq: RequestInit = { method: r.method, headers: r.headers, signal: r.signal, redirect: r.redirect };
    if (r.body && !out.body && r.method !== "GET" && r.method !== "HEAD") {
      fromReq.body = await r.arrayBuffer();
    }
    out = { ...fromReq, ...out };
  } else url = String(input);
  if (typeof FormData !== "undefined" && out.body instanceof FormData) {
    // Serialize with the platform's own encoder so the boundary matches the content type.
    const r = new Response(out.body);
    const headers = new Headers(out.headers);
    headers.set("content-type", r.headers.get("content-type")!);
    out = { ...out, body: await r.arrayBuffer(), headers };
  }
  if (out.body && typeof (out.body as ReadableStream).getReader === "function") {
    (out as RequestInit & { duplex?: string }).duplex = "half";
  }
  delete (out as { dispatcher?: unknown }).dispatcher; // the gateway's dispatcher always wins
  return [url, out];
}

export function unsetWarning(names: readonly string[]): string {
  return `still set in this process: ${[...new Set(names)].sort().join(", ")}. They hold secrets KryptCode manages or ` +
    "proxy settings that bypass it, and code that does not use the KryptCode client can use them. " +
    "Remove them, or start the app with `kryptcode exec`.";
}

export interface ConnectOptions {
  /** Config file; default $KRYPTCODE_CONFIG or ~/.kryptcode/kryptcode.yaml. */
  config?: string;
  /** Path to kryptcode; default $KRYPTCODE_BIN or `kryptcode` on PATH. */
  binary?: string;
  /** Fail now if the gateway is not running. Default true. */
  check?: boolean;
  timeoutMs?: number;
}

/**
 * Set up the gateway for one agent (default $KRYPTCODE_AGENT). Runs
 * `kryptcode env --agent AGENT`; inside `kryptcode exec`, when that cannot
 * run, the settings come from the environment.
 */
export async function connect(agent?: string, opts: ConnectOptions = {}): Promise<Gateway> {
  const name = agent || process.env.KRYPTCODE_AGENT;
  if (!name) throw new GatewayNotFound("name the agent: connect('my-agent') (or set KRYPTCODE_AGENT)");
  let gw: Gateway | undefined;
  const envMatch = () => {
    const got = opts.config ? undefined : fromEnviron(process.env);
    return got && got.exports.KRYPTCODE_AGENT === name ? got : undefined;
  };
  if (!opts.config && !findBinary(opts.binary)) {
    const got = envMatch();
    if (got) gw = new Gateway(got, { fromEnviron: true });
  }
  if (!gw) {
    try {
      gw = new Gateway(await runEnv(name, { config: opts.config, binary: opts.binary, timeoutMs: opts.timeoutMs ?? 10000 }));
    } catch (e) {
      const got = e instanceof GatewayNotFound ? envMatch() : undefined;
      if (!got) throw e;
      gw = new Gateway(got, { fromEnviron: true });
    }
  }
  // npm sets npm_config_noproxy to nothing in every script it runs: an empty variable holds no secret and no proxy.
  const still = gw.unsets.filter((name) => process.env[name]);
  if (still.length) {
    process.emitWarning(unsetWarning(still), { type: "KryptCodeWarning", code: "KRYPTCODE_UNSET" });
  }
  if (opts.check !== false) await gw.check();
  return gw;
}

