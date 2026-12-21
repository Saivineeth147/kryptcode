/**
 * TypeScript client for KryptCode, the secrets and permissions gateway for AI agents.
 *
 *   import { connect } from "kryptcode";
 *   const gw = await connect("researcher");
 *   await gw.fetch("https://api.github.com/user", {
 *     headers: { authorization: `Bearer ${gw.placeholder("GITHUB_TOKEN")}` },
 *   });
 *
 * Your code holds placeholders such as `kcp_github`; KryptCode swaps in the
 * real secret on the way out, only for the hosts the config allows.
 * Framework integrations are under `kryptcode/<framework>`.
 */
export { Gateway, connect, type ConnectOptions, type FetchFn } from "./gateway.js";
export {
  KryptCodeError,
  GatewayNotFound,
  GatewayUnavailable,
  UntrustedCertificate,
  Denied,
  denial,
  kryptcodeError,
  raiseForDenial,
  describeDenial,
  type Denial,
} from "./errors.js";
export { parseEnvOutput } from "./discover.js";
