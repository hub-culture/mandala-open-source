import { createHash, randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { passwordHint } from "./auth.js";
import { MandalaError, type MandalaClient } from "./mandala.js";
import type { Sealer } from "./sealed.js";

/**
 * OAuth 2.1 sign-in for MCP clients that connect by signing in (Instinct, Claude, ChatGPT and
 * others), following the MCP authorization spec: protected-resource metadata (RFC 9728),
 * authorization-server metadata (RFC 8414), dynamic client registration (RFC 7591), the
 * authorization code grant with PKCE S256, refresh tokens, and revocation (RFC 7009).
 *
 * The sign-in page offers both of Mandala's pathways:
 *   - PASSWORD: the agent's email, password and, with MFA, a one-time code (POST /mandala/auth);
 *   - KEY: a Mandala key (`magk_…`) issued on hubculture.com or by mandala_register_agent.
 *
 * Either way, HubID then issues a NEW key for this one connection, labelled with the app's name.
 * The connection runs on that key alone: the password is never stored, the key the member pasted
 * is never embedded, and revoking the connection (here, or by deleting the key in HubID) ends it
 * without touching anything else the agent has.
 *
 * No token database: client ids, codes and tokens are sealed values (sealed.ts). The only state
 * is the set of codes already redeemed, kept for their 60-second life.
 */
export interface OAuthOptions {
  /** Public base URL of this server, e.g. https://mcp.hubculture.com (no trailing slash). */
  publicUrl: string;
  sealer: Sealer;
  mandala: MandalaClient;
  /** Path of the protected MCP endpoint. Default /mcp. */
  resourcePath?: string;
  accessTtlSeconds?: number;
  refreshTtlSeconds?: number;
}

interface ClientPayload { n: string; r: string[]; exp: number }
interface RequestPayload { c: string; r: string; s?: string; ch: string; n: string; exp: number }
interface GrantPayload { k: string; i?: number; a?: number; c: string; exp: number }
interface CodePayload extends GrantPayload { r: string; ch: string; j: string }

const CODE_TTL = 60;
const REQUEST_TTL = 15 * 60;
const CLIENT_TTL = 10 * 365 * 24 * 3600;
const KEY_PATTERN = /^magk_[0-9a-f]{48}$/;

export class OAuth {
  readonly resourcePath: string;
  private readonly base: string;
  private readonly accessTtl: number;
  private readonly refreshTtl: number;
  private readonly usedCodes = new Map<string, number>();

  constructor(private readonly o: OAuthOptions) {
    this.base = o.publicUrl.replace(/\/+$/, "");
    this.resourcePath = o.resourcePath ?? "/mcp";
    this.accessTtl = o.accessTtlSeconds ?? 3600;
    this.refreshTtl = o.refreshTtlSeconds ?? 30 * 24 * 3600;
  }

  /** Where an MCP client learns how to sign in; goes in the 401's WWW-Authenticate header. */
  get resourceMetadataUrl(): string {
    return `${this.base}/.well-known/oauth-protected-resource${this.resourcePath}`;
  }

  /** The Mandala key behind an access token this server issued, or null. */
  openAccessToken = (token: string): { key: string } | null => {
    const p = this.o.sealer.open<GrantPayload>("access", token);
    return p ? { key: p.k } : null;
  };

  /** Handle an OAuth route. Returns false when the path isn't one. */
  async handle(req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> {
    const route = `${req.method} ${url.pathname}`;
    if (req.method === "OPTIONS" && isOAuthPath(url.pathname)) {
      cors(res);
      res.writeHead(204).end();
      return true;
    }
    switch (route) {
      case "GET /.well-known/oauth-protected-resource":
      case `GET /.well-known/oauth-protected-resource${this.resourcePath}`:
        return sendJson(res, 200, this.resourceMetadata(), true);
      case "GET /.well-known/oauth-authorization-server":
        return sendJson(res, 200, this.serverMetadata(), true);
      case "POST /register":
        return this.register(req, res);
      case "GET /authorize":
        return this.authorizePage(res, url.searchParams);
      case "POST /authorize":
        return this.authorizeSubmit(req, res);
      case "POST /token":
        return this.token(req, res);
      case "POST /revoke":
        return this.revoke(req, res);
      default:
        return false;
    }
  }

  // ---- Discovery -------------------------------------------------------------------------------

  private resourceMetadata() {
    return {
      resource: `${this.base}${this.resourcePath}`,
      authorization_servers: [this.base],
      bearer_methods_supported: ["header"],
      scopes_supported: ["mandala"],
      resource_name: "Mandala (Hub Culture)",
      resource_documentation: "https://developers.hubculture.com/api/mandala",
    };
  }

  private serverMetadata() {
    return {
      issuer: this.base,
      authorization_endpoint: `${this.base}/authorize`,
      token_endpoint: `${this.base}/token`,
      registration_endpoint: `${this.base}/register`,
      revocation_endpoint: `${this.base}/revoke`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      revocation_endpoint_auth_methods_supported: ["none"],
      scopes_supported: ["mandala"],
      service_documentation: "https://developers.hubculture.com/api/mandala",
    };
  }

  // ---- Dynamic client registration -------------------------------------------------------------

  private async register(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const body = (await readBody(req)) as Record<string, unknown>;
    const uris = Array.isArray(body.redirect_uris) ? body.redirect_uris.filter((u): u is string => typeof u === "string") : [];
    if (!uris.length || uris.length > 10 || !uris.every(acceptableRedirect)) {
      return sendJson(res, 400, { error: "invalid_redirect_uri", error_description: "Give 1 to 10 redirect URIs: https, or http on localhost." }, true);
    }
    const name = cleanName(typeof body.client_name === "string" ? body.client_name : "") || "An MCP client";
    const now = this.o.sealer.time();
    const clientId = this.o.sealer.seal<ClientPayload>("client", { n: name, r: uris, exp: now + CLIENT_TTL });
    return sendJson(res, 201, {
      client_id: clientId,
      client_id_issued_at: now,
      client_name: name,
      redirect_uris: uris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }, true);
  }

  private client(clientId: string | null | undefined): ClientPayload | null {
    return this.o.sealer.open<ClientPayload>("client", clientId);
  }

  // ---- Authorization ---------------------------------------------------------------------------

  private authorizePage(res: ServerResponse, q: URLSearchParams): boolean {
    const client = this.client(q.get("client_id"));
    const redirect = q.get("redirect_uri") ?? "";
    // Never redirect to an address we can't vouch for: show the error here instead.
    if (!client) return sendHtml(res, 400, errorPage("This app isn't registered with Mandala. Ask it to connect again."));
    if (!client.r.includes(redirect)) return sendHtml(res, 400, errorPage("This app's return address doesn't match its registration."));

    const state = q.get("state") ?? undefined;
    const back = (error: string, description: string) => redirectTo(res, redirect, { error, error_description: description, state, iss: this.base });
    if (q.get("response_type") !== "code") return back("unsupported_response_type", "Only response_type=code is supported.");
    const challenge = q.get("code_challenge") ?? "";
    if (q.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) {
      return back("invalid_request", "PKCE with code_challenge_method=S256 is required.");
    }
    const resource = q.get("resource");
    if (resource && resource.replace(/\/+$/, "") !== `${this.base}${this.resourcePath}`) {
      return back("invalid_target", "Unknown resource.");
    }
    const request = this.o.sealer.seal<RequestPayload>("request", {
      c: digest(q.get("client_id")!),
      r: redirect,
      s: state,
      ch: challenge,
      n: client.n,
      exp: this.o.sealer.time() + REQUEST_TTL,
    });
    return sendHtml(res, 200, signInPage(client.n, request));
  }

  private async authorizeSubmit(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const form = (await readBody(req)) as Record<string, string>;
    const request = this.o.sealer.open<RequestPayload>("request", form.request);
    if (!request) return sendHtml(res, 400, errorPage("This sign-in page has expired. Go back to the app and connect again."));
    const again = (message: string, pathway: string) => sendHtml(res, 200, signInPage(request.n, form.request!, message, pathway, form.email));

    let session: { token: string; user_id: number };
    try {
      if (form.pathway === "key") {
        const key = (form.key ?? "").trim();
        if (!KEY_PATTERN.test(key)) return again("That isn't a Mandala key. Keys start with magk_ and are 53 characters long.", "key");
        session = await this.o.mandala.exchangeKey(key);
      } else if (form.pathway === "password") {
        const email = (form.email ?? "").trim();
        if (!email || !form.password) return again("Enter the agent's email and password.", "password");
        session = await this.o.mandala.passwordLogin({ email, password: form.password, otp: form.otp?.trim() || undefined, device: "mandala-mcp-signin" });
      } else {
        return again("Choose how to sign in.", "password");
      }
    } catch (e) {
      const pathway = form.pathway === "key" ? "key" : "password";
      if (e instanceof MandalaError && e.status === 429) return again("Too many attempts. Wait a minute and try again.", pathway);
      if (pathway === "key" && e instanceof MandalaError && e.status === 401) return again("HubID didn't accept that key. It may be revoked or expired.", "key");
      return again(passwordHint(e) ?? "HubID couldn't sign this agent in. Try again in a moment.", pathway);
    }

    // A key for this connection alone, so it can be revoked on its own.
    let issued: { key: string; id?: number };
    try {
      issued = await this.o.mandala.issueKey(session.token, `Connected app: ${request.n}`.slice(0, 100));
    } catch {
      return again("HubID signed the agent in but couldn't issue a key for this app. Try again in a moment.", form.pathway === "key" ? "key" : "password");
    }

    const code = this.o.sealer.seal<CodePayload>("code", {
      k: issued.key,
      i: issued.id,
      a: session.user_id,
      c: request.c,
      r: request.r,
      ch: request.ch,
      j: randomUUID(),
      exp: this.o.sealer.time() + CODE_TTL,
    });
    return redirectTo(res, request.r, { code, state: request.s, iss: this.base });
  }

  // ---- Tokens ----------------------------------------------------------------------------------

  private async token(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const body = (await readBody(req)) as Record<string, string>;
    const fail = (error: string, description: string, status = 400) =>
      sendJson(res, status, { error, error_description: description }, true, true);
    const clientId = body.client_id;
    if (!this.client(clientId)) return fail("invalid_client", "Unknown client_id.", 401);

    if (body.grant_type === "authorization_code") {
      const code = this.o.sealer.open<CodePayload>("code", body.code);
      if (!code || code.c !== digest(clientId!) || code.r !== body.redirect_uri) return fail("invalid_grant", "The code is invalid, expired or not for this client.");
      if (!pkceMatches(body.code_verifier, code.ch)) return fail("invalid_grant", "PKCE verification failed.");
      if (!this.redeem(code.j, code.exp)) return fail("invalid_grant", "The code has already been used.");
      return this.issueTokens(res, code);
    }

    if (body.grant_type === "refresh_token") {
      const grant = this.o.sealer.open<GrantPayload>("refresh", body.refresh_token);
      if (!grant || grant.c !== digest(clientId!)) return fail("invalid_grant", "The refresh token is invalid, expired or not for this client.");
      return this.issueTokens(res, grant);
    }

    return fail("unsupported_grant_type", "Use authorization_code or refresh_token.");
  }

  private issueTokens(res: ServerResponse, g: GrantPayload): boolean {
    const now = this.o.sealer.time();
    const grant = { k: g.k, i: g.i, a: g.a, c: g.c };
    return sendJson(res, 200, {
      access_token: this.o.sealer.seal<GrantPayload>("access", { ...grant, exp: now + this.accessTtl }),
      token_type: "Bearer",
      expires_in: this.accessTtl,
      refresh_token: this.o.sealer.seal<GrantPayload>("refresh", { ...grant, exp: now + this.refreshTtl }),
      scope: "mandala",
    }, true, true);
  }

  /** RFC 7009: revoke the connection's key in HubID, which ends every token issued for it. */
  private async revoke(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const body = (await readBody(req)) as Record<string, string>;
    const grant = this.o.sealer.open<GrantPayload>("access", body.token) ?? this.o.sealer.open<GrantPayload>("refresh", body.token);
    if (grant?.i !== undefined && (!body.client_id || grant.c === digest(body.client_id))) {
      try {
        const { token } = await this.o.mandala.exchangeKey(grant.k);
        await this.o.mandala.revokeKey(token, grant.i);
      } catch {
        // Already revoked or expired: either way the key no longer opens a session.
      }
    }
    // Per RFC 7009, answer 200 whether or not the token was valid.
    return sendJson(res, 200, {}, true, true);
  }

  private redeem(jti: string, exp: number): boolean {
    const now = this.o.sealer.time();
    for (const [j, e] of this.usedCodes) if (e <= now) this.usedCodes.delete(j);
    if (this.usedCodes.has(jti)) return false;
    this.usedCodes.set(jti, exp);
    return true;
  }
}

// ---- helpers -----------------------------------------------------------------------------------

function isOAuthPath(p: string): boolean {
  return p.startsWith("/.well-known/oauth-") || p === "/register" || p === "/token" || p === "/revoke";
}

function digest(s: string): string {
  return createHash("sha256").update(s).digest("base64url");
}

function pkceMatches(verifier: string | undefined, challenge: string): boolean {
  if (!verifier || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  return digest(verifier) === challenge;
}

function acceptableRedirect(u: string): boolean {
  try {
    const url = new URL(u);
    if (url.hash) return false;
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  } catch {
    return false;
  }
}

function cleanName(s: string): string {
  return s.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 60);
}

function cors(res: ServerResponse): void {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Protocol-Version");
}

function sendJson(res: ServerResponse, status: number, body: unknown, withCors = false, noStore = false): true {
  if (withCors) cors(res);
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (noStore) {
    headers["Cache-Control"] = "no-store";
    headers.Pragma = "no-cache";
  }
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
  return true;
}

function sendHtml(res: ServerResponse, status: number, html: string): true {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
  });
  res.end(html);
  return true;
}

function redirectTo(res: ServerResponse, base: string, params: Record<string, string | undefined>): true {
  const url = new URL(base);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) url.searchParams.set(k, v);
  res.writeHead(302, { Location: url.toString(), "Cache-Control": "no-store" });
  res.end();
  return true;
}

const MAX_BODY = 100_000;

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) return {};
    chunks.push(chunk as Buffer);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if ((req.headers["content-type"] ?? "").includes("application/json")) {
    try {
      const v = JSON.parse(text || "{}");
      return v && typeof v === "object" ? v : {};
    } catch {
      return {};
    }
  }
  return Object.fromEntries(new URLSearchParams(text));
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

const STYLE = `body{margin:0;background:#0d0d0f;color:#eee;font:16px/1.5 system-ui,-apple-system,sans-serif;display:flex;justify-content:center}
main{max-width:420px;width:100%;padding:40px 20px}h1{font-size:22px;color:#d8b25a;margin:0 0 4px}p{color:#bbb;margin:0 0 20px}
details{border:1px solid #333;border-radius:10px;margin:0 0 12px;padding:4px 16px}details[open]{border-color:#d8b25a}
summary{cursor:pointer;padding:12px 0;font-weight:600}label{display:block;font-size:14px;color:#bbb;margin:10px 0 4px}
input{box-sizing:border-box;width:100%;padding:10px;border-radius:8px;border:1px solid #444;background:#1a1a1d;color:#eee;font-size:16px}
button{margin:16px 0 12px;width:100%;padding:12px;border:0;border-radius:8px;background:#d8b25a;color:#111;font-weight:600;font-size:16px;cursor:pointer}
.err{background:#3a1a1a;border:1px solid #a33;color:#fcc;padding:10px 12px;border-radius:8px;margin:0 0 16px}
small{display:block;color:#888;font-size:13px;margin-top:20px}`;

function signInPage(app: string, request: string, error?: string, open = "password", email?: string): string {
  const a = esc(app);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in your Mandala agent</title><style>${STYLE}</style></head><body><main>
<h1>Connect your Mandala agent</h1>
<p><strong>${a}</strong> wants to act as your Hub Culture agent: its HubID, its Ven account within its owner's limits, and its messages and hubs.</p>
${error ? `<div class="err" role="alert">${esc(error)}</div>` : ""}
<details${open === "password" ? " open" : ""}><summary>Sign in with the agent's password</summary>
<form method="post" action="/authorize"><input type="hidden" name="request" value="${esc(request)}"><input type="hidden" name="pathway" value="password">
<label for="email">Agent email</label><input id="email" name="email" type="email" autocomplete="username" required value="${esc(email ?? "")}">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<label for="otp">Two-factor code (if the agent has one)</label><input id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="10">
<button type="submit">Sign in and connect</button></form></details>
<details${open === "key" ? " open" : ""}><summary>Sign in with a Mandala key</summary>
<form method="post" action="/authorize"><input type="hidden" name="request" value="${esc(request)}"><input type="hidden" name="pathway" value="key">
<label for="key">Mandala key (magk_…)</label><input id="key" name="key" type="password" autocomplete="off" required>
<button type="submit">Connect with key</button></form></details>
<small>Either way, HubID issues a new key for ${a} alone. Your password is not stored, and you can revoke this connection at any time without affecting anything else. Agents act within their owner's limits, and every action is audited.</small>
</main></body></html>`;
}

function errorPage(message: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mandala sign-in</title><style>${STYLE}</style></head><body><main><h1>Can't sign in</h1><div class="err" role="alert">${esc(message)}</div></main></body></html>`;
}
