/**
 * An undici dispatcher whose every connection is a CONNECT tunnel through
 * the gateway. Doing the CONNECT here (instead of undici's ProxyAgent)
 * keeps the gateway's answer when it refuses a tunnel: status, headers and
 * the JSON body with the audit id.
 */
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { Agent } from "undici";

export class TunnelRefused extends Error {
  constructor(
    readonly statusCode: number,
    readonly headers: http.IncomingHttpHeaders,
    readonly body: string,
    readonly authority: string,
  ) {
    super(`KryptCode refused the tunnel to ${authority} (${statusCode})`);
  }
}

/** The gateway could not be reached (connection refused, reset or timed out). */
export class GatewayConnectError extends Error {
  constructor(message: string, cause: unknown) {
    super(message, { cause });
  }
}

export interface TunnelOptions {
  proxyHost: string;
  proxyPort: number;
  authorization?: string; // Proxy-Authorization value
  ca: string; // PEM: system roots plus the KryptCode CA
  connectTimeoutMs?: number;
}

type ConnectOpts = {
  hostname: string;
  host?: string;
  protocol: string;
  port: string | number;
  servername?: string | null;
  timeout?: number | null;
};

export function tunnelConnector(o: TunnelOptions) {
  return (opts: ConnectOpts, callback: (err: Error | null, socket: net.Socket | tls.TLSSocket | null) => void) => {
    const https = opts.protocol === "https:";
    const port = Number(opts.port) || (https ? 443 : 80);
    const host = opts.hostname.replace(/^\[|\]$/g, "");
    const authority = net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;
    let done = false;
    const finish = (err: Error | null, s: net.Socket | tls.TLSSocket | null) => {
      if (done) return;
      done = true;
      callback(err, s);
    };
    const headers: Record<string, string> = { host: authority };
    if (o.authorization) headers["proxy-authorization"] = o.authorization;
    const req = http.request({ host: o.proxyHost, port: o.proxyPort, method: "CONNECT", path: authority, headers, agent: false });
    const timeout = opts.timeout ?? o.connectTimeoutMs ?? 30000;
    req.setTimeout(timeout, () => req.destroy(Object.assign(new Error("timed out connecting to KryptCode"), { code: "ETIMEDOUT" })));
    req.once("connect", (res, socket, head) => {
      req.setTimeout(0);
      if (res.statusCode !== 200) {
        socket.destroy();
        finish(new TunnelRefused(res.statusCode ?? 0, res.headers, head.toString("utf8"), authority), null);
        return;
      }
      if (!https) {
        finish(null, socket);
        return;
      }
      const servername = opts.servername || (net.isIP(host) ? undefined : host);
      // host: the name the certificate is checked against (an IP address has no SNI).
      const t = tls.connect({ socket, host, servername, ca: o.ca, ALPNProtocols: ["http/1.1"] });
      t.once("secureConnect", () => finish(null, t));
      t.once("error", (e) => finish(e, null));
    });
    req.once("error", (e) => finish(new GatewayConnectError(e.message, e), null));
    req.end();
  };
}

export function tunnelAgent(o: TunnelOptions): Agent {
  return new Agent({ connect: tunnelConnector(o) as never });
}
