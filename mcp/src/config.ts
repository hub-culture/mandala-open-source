import { TokenCache } from "./auth.js";
import type { HttpOptions } from "./http.js";
import { MandalaClient } from "./mandala.js";
import { OAuth } from "./oauth.js";
import { Sealer } from "./sealed.js";
import type { ServerDeps } from "./tools.js";

/** Server settings from the environment. HUBID_* keys are app secrets: server-side only. */
export function depsFromEnv(env: NodeJS.ProcessEnv = process.env): ServerDeps {
  const mandala = new MandalaClient({
    baseUrl: env.HUBID_API_URL ?? "https://id.hubculture.com",
    publicKey: env.HUBID_PUBLIC_KEY,
    privateKey: env.HUBID_PRIVATE_KEY,
  });
  return {
    mandala,
    tokens: new TokenCache(mandala),
    claimUrl: env.MANDALA_CLAIM_URL ?? "https://hubculture.com/account/details",
    archipelagoUrl: env.ARCHIPELAGO_URL || undefined,
  };
}

/**
 * The OAuth sign-in add-on, when MCP_PUBLIC_URL and MANDALA_MCP_SECRET are both set; otherwise
 * the server takes keys, tokens and passwords in headers only. MCP_REQUIRE_AUTH=false keeps the
 * main path open to anonymous callers even with OAuth on.
 */
export function httpOptionsFromEnv(deps: ServerDeps, env: NodeJS.ProcessEnv = process.env): HttpOptions {
  const publicUrl = env.MCP_PUBLIC_URL;
  const secret = env.MANDALA_MCP_SECRET;
  if (!publicUrl || !secret) return {};
  const oauth = new OAuth({ publicUrl, sealer: new Sealer(secret), mandala: deps.mandala });
  return { oauth, requireAuth: env.MCP_REQUIRE_AUTH !== "false" };
}
