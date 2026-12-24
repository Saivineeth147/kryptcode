/**
 * Find the gateway an agent should use. The kryptcode binary is the one
 * source of truth: `kryptcode env --agent NAME` prints the proxy address with
 * the agent's token, the CA files and every placeholder.
 */
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { GatewayNotFound } from "./errors.js";

/** Variables `kryptcode env` sets that are gateway settings, not placeholders. */
export const GATEWAY_VARS = new Set([
  "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
  "NO_PROXY", "no_proxy", "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY", "SSL_CERT_FILE",
  "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE",
  "CURL_HOME", "KRYPTCODE_AGENT",
]);

/** GATEWAY_VARS, and the numbered GIT_CONFIG_* settings set on Windows. */
export function isGatewayVar(name: string): boolean {
  return GATEWAY_VARS.has(name) || name.startsWith("GIT_CONFIG_");
}

export interface EnvOutput {
  exports: Record<string, string>;
  unsets: string[];
}

function unquote(v: string): string {
  if (v.length < 2 || v[0] !== "'" || v[v.length - 1] !== "'") throw new Error("not quoted");
  const parts = v.slice(1, -1).split("'\\''");
  if (parts.some((p) => p.includes("'"))) throw new Error("stray quote");
  return parts.join("'");
}

/** Parse `kryptcode env` output. */
export function parseEnvOutput(text: string): EnvOutput {
  const exports: Record<string, string> = {};
  const unsets: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("unset ")) {
      const name = line.slice(6).trim();
      if (name) unsets.push(name);
      continue;
    }
    if (!line.startsWith("export ")) throw new GatewayNotFound(`unexpected line from kryptcode env: ${JSON.stringify(line.slice(0, 40))}`);
    const rest = line.slice(7);
    const eq = rest.indexOf("=");
    if (eq <= 0) throw new GatewayNotFound("unexpected export line from kryptcode env");
    const name = rest.slice(0, eq);
    try {
      exports[name] = unquote(rest.slice(eq + 1));
    } catch {
      throw new GatewayNotFound(`could not read the value of ${name} from kryptcode env`);
    }
  }
  if (!exports.HTTPS_PROXY) throw new GatewayNotFound("kryptcode env printed no HTTPS_PROXY");
  return { exports, unsets };
}

export function findBinary(binary?: string): string | undefined {
  const b = binary || process.env.KRYPTCODE_BIN || "kryptcode";
  if (b.includes("/") || b.includes("\\")) return existsSync(b) ? b : undefined;
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".EXE").split(";") : [""];
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of exts) {
      const p = path.join(dir, b + ext);
      if (existsSync(p)) return p;
    }
  }
  return undefined;
}

export function runEnv(agent: string, opts: { config?: string; binary?: string; timeoutMs: number }): Promise<EnvOutput> {
  const bin = findBinary(opts.binary);
  if (!bin) {
    return Promise.reject(new GatewayNotFound(
      "kryptcode is not on PATH. Install it (https://kryptcode.com/docs/install), pass binary, or set KRYPTCODE_BIN."));
  }
  const args = ["env", "--agent", agent];
  if (opts.config) args.push("--config", opts.config);
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout: opts.timeoutMs, windowsHide: true, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
      if (err) {
        const lines = String(stderr || "").trim().split(/\r?\n/).filter(Boolean);
        reject(new GatewayNotFound(`kryptcode env failed: ${lines.at(-1) ?? err.message}`));
        return;
      }
      try {
        resolve(parseEnvOutput(String(stdout)));
      } catch (e) {
        reject(e);
      }
    });
  });
}

/** Settings from the environment, when the process was started by `kryptcode exec`. */
export function fromEnviron(env: NodeJS.ProcessEnv): EnvOutput | undefined {
  if (!env.KRYPTCODE_AGENT || !env.HTTPS_PROXY) return undefined;
  const exports: Record<string, string> = {};
  for (const k of GATEWAY_VARS) if (env[k] !== undefined) exports[k] = env[k]!;
  return { exports, unsets: [] };
}
