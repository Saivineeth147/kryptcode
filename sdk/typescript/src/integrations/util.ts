import { Gateway, connect } from "../gateway.js";

/** Accept a Gateway, or an agent name to connect with. */
export async function gatewayOf(gw?: Gateway | string): Promise<Gateway> {
  if (gw instanceof Gateway) return gw;
  return connect(gw);
}
