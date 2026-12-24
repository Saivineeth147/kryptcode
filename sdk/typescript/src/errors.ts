/**
 * Errors and refusals.
 *
 * KryptCode refuses a request in two ways, and both end up as a `Denial`:
 * inside a tunnel (path, method, agent or MCP tool rules) as a 403 response
 * with `X-KryptCode-Decision: deny`; and at the tunnel itself (a host no rule
 * allows, a wrong agent token) as a refused CONNECT. The gateway fetch turns
 * a refused CONNECT into the same kind of response, with the gateway's own
 * headers and body, so SDKs see a final 403 or 407 and do not retry it.
 *
 * A server behind KryptCode could send these headers itself; the audit id in
 * a denial can be checked against KryptCode's audit log.
 */

export class KryptCodeError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** The kryptcode binary or its config could not be used to set up the gateway. */
export class GatewayNotFound extends KryptCodeError {}

/** Nothing answered at the gateway's address. Requests are never sent around it. */
export class GatewayUnavailable extends KryptCodeError {}

/** TLS through the gateway failed certificate checks: the KryptCode CA is not trusted. */
export class UntrustedCertificate extends KryptCodeError {}

export interface Denial {
  status: number;
  reason: string;
  rule?: string;
  auditId?: string;
  host?: string;
  message?: string;
}

/** Thrown by `raiseForDenial`. */
export class Denied extends KryptCodeError {
  readonly denial: Denial;
  constructor(denial: Denial) {
    super(describeDenial(denial));
    this.denial = denial;
  }
}

export function describeDenial(d: Denial): string {
  const parts = [`reason: ${d.reason}`];
  if (d.rule) parts.push(`rule: ${d.rule}`);
  if (d.host) parts.push(`host: ${d.host}`);
  if (d.auditId) parts.push(`audit id: ${d.auditId}`);
  return `KryptCode refused the request (${parts.join(", ")})`;
}

interface HeaderLike {
  get?(name: string): string | null | undefined;
  [k: string]: unknown;
}

function header(h: unknown, name: string): string | undefined {
  if (!h || typeof h !== "object") return undefined;
  const hl = h as HeaderLike;
  if (typeof hl.get === "function") {
    const v = hl.get(name);
    return v == null ? undefined : String(v);
  }
  for (const [k, v] of Object.entries(hl)) {
    if (k.toLowerCase() === name.toLowerCase()) return Array.isArray(v) ? String(v[0]) : String(v);
  }
  return undefined;
}

/** Build a Denial from headers, status and (optional) parsed body. */
export function denialFrom(headers: unknown, status: number, body?: unknown): Denial | undefined {
  if ((header(headers, "x-kryptcode-decision") ?? "").toLowerCase() !== "deny") return undefined;
  const b = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);
  return {
    status,
    reason: str(b.reason) ?? header(headers, "x-kryptcode-reason") ?? "unknown",
    rule: str(b.rule),
    auditId: str(b.id),
    host: str(b.host),
    message: str(b.error),
  };
}

const bodies = new WeakMap<object, unknown>();

/** Remember the parsed body of a refusal so `denial()` can read it later from the response or an SDK error. */
export function noteDenialBody(resp: { headers: object }, body: unknown): void {
  bodies.set(resp, body);
  // SDK errors such as OpenAI's keep the response's headers object, but only part of its body.
  bodies.set(resp.headers, body);
}

function parsed(text: unknown): unknown {
  if (typeof text !== "string") return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * The Denial behind a Response or an error (an SDK status error such as
 * OpenAI's PermissionDeniedError or the AI SDK's APICallError, or anything
 * with `cause`), or undefined.
 */
export function denial(x: unknown): Denial | undefined {
  const seen = new Set<unknown>();
  let cur: unknown = x;
  while (cur && typeof cur === "object" && !seen.has(cur)) {
    seen.add(cur);
    if (cur instanceof Denied) return cur.denial;
    const o = cur as Record<string, unknown>;
    const status = typeof o.status === "number" ? o.status : typeof o.statusCode === "number" ? o.statusCode : 0;
    if (o.headers) {
      const d = denialFrom(o.headers, status, bodies.get(cur) ?? bodies.get(o.headers as object) ?? (typeof o.error === "object" ? o.error : undefined));
      if (d) return d;
    }
    if (o.responseHeaders) {
      // The AI SDK's APICallError.
      const d = denialFrom(o.responseHeaders, status, parsed(o.responseBody));
      if (d) return d;
    }
    if (o.response && typeof o.response === "object") {
      const r = o.response as Record<string, unknown>;
      const d = denialFrom(r.headers, typeof r.status === "number" ? r.status : status, bodies.get(r) ?? bodies.get(r.headers as object));
      if (d) return d;
    }
    cur = o.cause;
  }
  return undefined;
}

/** The KryptCodeError behind an error (for example inside an SDK's connection error), or undefined. */
export function kryptcodeError(x: unknown): KryptCodeError | undefined {
  const seen = new Set<unknown>();
  let cur: unknown = x;
  while (cur && typeof cur === "object" && !seen.has(cur)) {
    seen.add(cur);
    if (cur instanceof KryptCodeError) return cur;
    cur = (cur as { cause?: unknown }).cause;
  }
  return undefined;
}

/** Throw Denied if KryptCode refused this response; return it otherwise. Reads the body of a refusal. */
export async function raiseForDenial<R extends { headers: unknown; status: number; clone(): { json(): Promise<unknown> } }>(
  resp: R,
): Promise<R> {
  if ((header(resp.headers, "x-kryptcode-decision") ?? "").toLowerCase() !== "deny") return resp;
  let body: unknown = bodies.get(resp as object);
  if (body === undefined) {
    try {
      body = await resp.clone().json();
    } catch {
      body = undefined;
    }
  }
  throw new Denied(denialFrom(resp.headers, resp.status, body)!);
}
