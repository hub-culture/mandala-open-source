import { createHash } from "node:crypto";
import { MandalaError, type MandalaClient } from "./mandala.js";

/**
 * Who is calling the MCP server.
 *
 * Two pathways, one session model.
 *
 * TOKEN PATHWAY
 * - A Mandala key (`magk_…`) as the bearer. The server trades it for a session token at
 *   POST /mandala/key/token and keeps that token for 50 minutes.
 * - A raw Mandala JWT as the bearer, for agents that already hold one.
 * - An OAuth access token (`mgo_…`) issued by this server's sign-in (oauth.ts), for MCP clients
 *   that connect by signing in: Instinct, Claude, ChatGPT. It opens to the dedicated key HubID
 *   issued for that connection, so from here on it is the key path.
 *
 * PASSWORD PATHWAY
 * - `Authorization: Basic base64(agent email:password)`, with `X-Mandala-OTP` when the agent has
 *   MFA. The server logs in at POST /mandala/auth (HubID applies lockout, MFA, device binding and
 *   the password sunset), keeps the session token, and refreshes it at /mandala/session/refresh
 *   before the 60-minute limit, so a one-time code is needed only for the first login.
 *
 * Nothing secret is stored in clear: caches are keyed by SHA-256, and the password is kept only
 * in the request that carried it.
 */
export type Credential =
  | { kind: "key"; key: string }
  | { kind: "token"; token: string }
  | { kind: "password"; email: string; password: string; otp?: string }
  | { kind: "invalid"; reason: string }
  | { kind: "none" };

const KEY_PATTERN = /^magk_[0-9a-f]{48}$/;
const TOKEN_TTL_MS = 50 * 60 * 1000;

export interface CredentialOptions {
  /** `X-Mandala-OTP`: the agent's one-time code, for the password pathway. */
  otp?: string | null;
  /** Opens an OAuth access token issued by this server; null when it isn't one (or is expired). */
  openAccessToken?: (token: string) => { key: string } | null;
}

export function credentialFrom(authorization: string | undefined | null, opts: CredentialOptions = {}): Credential {
  const header = (authorization ?? "").trim();
  if (!header) return { kind: "none" };

  const basic = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header);
  if (basic) {
    const decoded = Buffer.from(basic[1]!, "base64").toString("utf8");
    const at = decoded.indexOf(":");
    if (at < 1 || at === decoded.length - 1) return { kind: "invalid", reason: "Basic credentials must be agent-email:password." };
    const otp = opts.otp?.trim();
    return { kind: "password", email: decoded.slice(0, at).trim(), password: decoded.slice(at + 1), ...(otp ? { otp } : {}) };
  }

  const m = /^Bearer\s+(\S+)$/i.exec(header);
  if (!m) return { kind: "none" };
  const value = m[1]!;
  if (KEY_PATTERN.test(value)) return { kind: "key", key: value };
  if (value.startsWith("mgo_")) {
    const opened = opts.openAccessToken?.(value) ?? null;
    return opened ? { kind: "key", key: opened.key } : { kind: "invalid", reason: "The access token is invalid or expired." };
  }
  if (value.split(".").length === 3) return { kind: "token", token: value };
  return { kind: "none" };
}

interface Cached {
  token: string;
  /** When to stop using the token as is: refresh (password) or re-exchange (key) after this. */
  until: number;
}

export class TokenCache {
  private readonly tokens = new Map<string, Cached>();

  constructor(
    private readonly mandala: MandalaClient,
    private readonly now: () => number = Date.now,
  ) {}

  /** A token for this credential, or null when the caller hasn't connected an agent. */
  async tokenFor(c: Credential): Promise<string | null> {
    switch (c.kind) {
      case "none":
      case "invalid":
        return null;
      case "token":
        return c.token;
      case "key":
        return this.forKey(c.key);
      case "password":
        return this.forPassword(c);
    }
  }

  /** Forget a token HubID has refused (revoked key, stale session), so the next call starts over. */
  forget(c: Credential): void {
    const id = cacheId(c);
    if (id) this.tokens.delete(id);
  }

  private async forKey(key: string): Promise<string> {
    const id = cacheId({ kind: "key", key })!;
    const hit = this.tokens.get(id);
    if (hit && hit.until > this.now()) return hit.token;
    const { token } = await this.mandala.exchangeKey(key);
    this.remember(id, token);
    return token;
  }

  /**
   * Password pathway. A live cached session is used as is; a cached one past 50 minutes is
   * refreshed (no password or code needed); only when that fails does the server log in again,
   * which needs a fresh code if the agent has MFA.
   */
  private async forPassword(c: Extract<Credential, { kind: "password" }>): Promise<string> {
    const id = cacheId(c)!;
    const hit = this.tokens.get(id);
    if (hit && hit.until > this.now()) return hit.token;
    if (hit) {
      try {
        const { token } = await this.mandala.refreshSession(hit.token);
        this.remember(id, token);
        return token;
      } catch {
        this.tokens.delete(id);
      }
    }
    const { token } = await this.mandala.passwordLogin({ email: c.email, password: c.password, otp: c.otp });
    this.remember(id, token);
    return token;
  }

  private remember(id: string, token: string): void {
    this.tokens.set(id, { token, until: this.now() + TOKEN_TTL_MS });
    if (this.tokens.size > 10_000) this.prune();
  }

  private prune(): void {
    // Password sessions past their window can still be refreshed for a while, so keep entries an
    // extra 10 minutes before dropping them.
    const cutoff = this.now() - 10 * 60 * 1000;
    for (const [k, v] of this.tokens) if (v.until <= cutoff) this.tokens.delete(k);
  }
}

function cacheId(c: Credential): string | null {
  const h = (s: string) => createHash("sha256").update(s).digest("hex");
  if (c.kind === "key") return `k:${h(c.key)}`;
  // The email is case-insensitive at HubID; the password is not.
  if (c.kind === "password") return `p:${h(`${c.email.toLowerCase()}\u0000${c.password}`)}`;
  return null;
}

export function isAuthFailure(e: unknown): boolean {
  return e instanceof MandalaError && e.status === 401;
}

/** HubID refusals on the password pathway that the caller has to act on, not retry. */
export function passwordHint(e: unknown): string | null {
  if (!(e instanceof MandalaError)) return null;
  switch (e.errorCode) {
    case "mfa_required":
      return "This agent has two-factor sign-in. Send a current code in the X-Mandala-OTP header (or the sign-in page's code field).";
    case "device_not_trusted":
      return "HubID doesn't trust this device yet. Trust it from a session the agent already has, then try again.";
    case "invalid_credentials":
      return "HubID refused the email and password. Repeated failures lock password login for 15 minutes; key login is never locked.";
    default:
      return null;
  }
}
