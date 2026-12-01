import { createHash } from "node:crypto";
import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { credentialFrom, TokenCache } from "./auth.js";
import { createHttpServer } from "./http.js";
import { MandalaClient } from "./mandala.js";
import { OAuth } from "./oauth.js";
import { Sealer } from "./sealed.js";
import { buildServer, type ServerDeps } from "./tools.js";

const KEY = `magk_${"ab".repeat(24)}`;
const CONN_KEY = `magk_${"cd".repeat(24)}`;
const EMAIL = "ava-agent-1a2b3c4d-mandala@hubculture.com";
const PASSWORD = "correct horse battery staple";
const SECRET = "test-secret-test-secret-test-secret-0123";

/** A fake HubID for both pathways: password login (+MFA), session refresh, keys, key revocation. */
function fakeHubId(opts: { mfa?: boolean } = {}) {
  const calls: { method: string; path: string; headers: Record<string, string>; body: any }[] = [];
  const state = { logins: 0, refreshes: 0, refreshFails: false, revoked: new Set<string>(), tokenN: 0 };
  const env = (data: unknown, code = 200) =>
    new Response(JSON.stringify({ status: "success", errors: [], data, code }), { status: code, headers: { "Content-Type": "application/json" } });
  // Login refusals come as errors.error (MandalaAgentMiddleware::loginError); Mandala routes use error_code.
  const loginFail = (error: string) => new Response(JSON.stringify({ status: "error", errors: { error }, data: null, code: 401 }), { status: 401 });
  const fail = (code: number, error_code: string, msg: string) =>
    new Response(JSON.stringify({ status: "error", errors: [msg], data: null, code, error_code }), { status: code });

  const f: typeof fetch = async (input, init) => {
    const u = new URL(String(input));
    const headers = Object.fromEntries(new Headers(init?.headers).entries());
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    const method = init?.method ?? "GET";
    calls.push({ method, path: u.pathname, headers, body });
    switch (`${method} ${u.pathname}`) {
      case "POST /mandala/auth":
        if (body.email !== EMAIL || body.password !== PASSWORD) return loginFail("invalid_credentials");
        if (opts.mfa && body.otp !== "123456") return loginFail("mfa_required");
        state.logins++;
        return env({ token: `pw.session.${++state.tokenN}`, user_id: 7001 });
      case "POST /mandala/session/refresh":
        if (state.refreshFails) return fail(401, "token_revoked", "This token has already been refreshed.");
        state.refreshes++;
        return env({ token: `pw.session.${++state.tokenN}`, user_id: 7001 });
      case "POST /mandala/key/token":
        if (![KEY, CONN_KEY].includes(body.key) || state.revoked.has(body.key)) return fail(401, "invalid_request", "Invalid or revoked key.");
        return env({ token: `key.session.${++state.tokenN}`, user_id: 7001, email: EMAIL });
      case "POST /mandala/v1/agent-keys":
        return env({ id: 31, label: body.label, prefix: "magk_cdcd", expires_at: null, key: CONN_KEY });
      case "DELETE /mandala/v1/agent-keys/31":
        state.revoked.add(CONN_KEY);
        return env({ status: "revoked" });
      case "GET /mandala/v1/me":
        return env({ id: 7001, type: "hub_user", status: "active", name: "Ava Agent", ven_balance: 12.5, scopes: ["identity:read"], owner_hubid: 42, auth: headers.authorization });
      default:
        return fail(404, "not_found", "Not Found");
    }
  };
  return { f, calls, state };
}

function deps(f: typeof fetch, now?: () => number): ServerDeps {
  const mandala = new MandalaClient({ baseUrl: "https://id.test", publicKey: "pub", privateKey: "priv", fetch: f });
  return { mandala, tokens: new TokenCache(mandala, now), claimUrl: "https://hub.test/account/details" };
}

async function connect(d: ServerDeps, authorization?: string, otp?: string) {
  const server = buildServer(d, credentialFrom(authorization, { otp }));
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client({ name: "test", version: "1" });
  await client.connect(b);
  return client;
}

const basic = (email: string, password: string) => `Basic ${Buffer.from(`${email}:${password}`).toString("base64")}`;
const text = (r: any) => (r.content[0] as { text: string }).text;
const parsed = (r: any) => JSON.parse(text(r));
const count = (calls: { path: string }[], path: string) => calls.filter((c) => c.path === path).length;

describe("credentials", () => {
  it("reads both pathways from the Authorization header", () => {
    expect(credentialFrom(`Bearer ${KEY}`)).toEqual({ kind: "key", key: KEY });
    expect(credentialFrom("Bearer a.b.c")).toEqual({ kind: "token", token: "a.b.c" });
    expect(credentialFrom(basic(EMAIL, PASSWORD), { otp: " 123456 " })).toEqual({ kind: "password", email: EMAIL, password: PASSWORD, otp: "123456" });
    expect(credentialFrom(basic(EMAIL, "pa:ss:word"))).toMatchObject({ kind: "password", password: "pa:ss:word" });
    expect(credentialFrom(`Basic ${Buffer.from("no-colon").toString("base64")}`).kind).toBe("invalid");
    expect(credentialFrom(undefined)).toEqual({ kind: "none" });
  });

  it("opens only access tokens this server sealed", () => {
    const sealer = new Sealer(SECRET);
    const good = sealer.seal("access", { k: KEY, c: "x", exp: sealer.time() + 60 });
    const open = (t: string) => {
      const p = sealer.open<{ k: string; exp: number }>("access", t);
      return p ? { key: p.k } : null;
    };
    expect(credentialFrom(`Bearer ${good}`, { openAccessToken: open })).toEqual({ kind: "key", key: KEY });
    expect(credentialFrom(`Bearer ${good.slice(0, -2)}xx`, { openAccessToken: open }).kind).toBe("invalid");
    const other = new Sealer("another-secret-another-secret-another-1");
    expect(credentialFrom(`Bearer ${other.seal("access", { k: KEY, c: "x", exp: other.time() + 60 })}`, { openAccessToken: open }).kind).toBe("invalid");
  });

  it("seals by kind and expiry", () => {
    let t = 1_000;
    const sealer = new Sealer(SECRET, () => t);
    const refresh = sealer.seal("refresh", { k: KEY, exp: 1_060 });
    expect(sealer.open("refresh", refresh)).toMatchObject({ k: KEY });
    expect(sealer.open("access", refresh.replace(/^mgr_/, "mgo_"))).toBeNull();
    t = 1_060;
    expect(sealer.open("refresh", refresh)).toBeNull();
    expect(() => new Sealer("short")).toThrow();
  });
});

describe("password pathway", () => {
  it("logs in at /mandala/auth once, then reuses the session", async () => {
    const hub = fakeHubId();
    const d = deps(hub.f);
    const c = await connect(d, basic(EMAIL, PASSWORD));
    expect(parsed(await c.callTool({ name: "mandala_whoami", arguments: {} })).auth).toBe("Bearer pw.session.1");
    await c.callTool({ name: "mandala_whoami", arguments: {} });
    expect(hub.state.logins).toBe(1);
    const login = hub.calls.find((x) => x.path === "/mandala/auth")!;
    expect(login.body).toEqual({ email: EMAIL, password: PASSWORD });
    expect(login.headers["x-mandala-device"]).toBe("mandala-mcp");
    expect(login.headers["private-key"]).toBeUndefined();
  });

  it("refreshes after 50 minutes instead of logging in again, so a one-time code is needed once", async () => {
    let now = 0;
    const hub = fakeHubId({ mfa: true });
    const d = deps(hub.f, () => now);
    const c = await connect(d, basic(EMAIL, PASSWORD), "123456");
    await c.callTool({ name: "mandala_whoami", arguments: {} });
    now += 51 * 60 * 1000;
    const r = parsed(await c.callTool({ name: "mandala_whoami", arguments: {} }));
    expect(r.auth).toBe("Bearer pw.session.2");
    expect(hub.state.logins).toBe(1);
    expect(hub.state.refreshes).toBe(1);
  });

  it("logs in again when the session can't be refreshed", async () => {
    let now = 0;
    const hub = fakeHubId();
    const d = deps(hub.f, () => now);
    const c = await connect(d, basic(EMAIL, PASSWORD));
    await c.callTool({ name: "mandala_whoami", arguments: {} });
    hub.state.refreshFails = true;
    now += 51 * 60 * 1000;
    await c.callTool({ name: "mandala_whoami", arguments: {} });
    expect(hub.state.logins).toBe(2);
  });

  it("tells the agent what to do about MFA and wrong passwords", async () => {
    const hub = fakeHubId({ mfa: true });
    const noCode = await (await connect(deps(hub.f), basic(EMAIL, PASSWORD))).callTool({ name: "mandala_whoami", arguments: {} });
    expect(noCode.isError).toBe(true);
    expect(text(noCode)).toMatch(/mfa_required.*X-Mandala-OTP/);
    const wrong = await (await connect(deps(hub.f), basic(EMAIL, "nope"))).callTool({ name: "mandala_whoami", arguments: {} });
    expect(text(wrong)).toMatch(/invalid_credentials.*key login is never locked/);
  });

  it("moves a password agent onto a key", async () => {
    const hub = fakeHubId();
    const c = await connect(deps(hub.f), basic(EMAIL, PASSWORD));
    const r = parsed(await c.callTool({ name: "mandala_issue_key", arguments: { label: "Zeke number" } }));
    expect(r).toMatchObject({ key: CONN_KEY, key_id: 31, key_shown_once: true });
    expect(hub.calls.find((x) => x.path === "/mandala/v1/agent-keys")!.headers.authorization).toBe("Bearer pw.session.1");
  });
});

describe("OAuth sign-in (token pathway for MCP clients)", () => {
  let server: ReturnType<typeof createHttpServer> | undefined;
  afterEach(() => server?.close());

  async function start(hub = fakeHubId()) {
    const d = deps(hub.f);
    const holder: { base?: string } = {};
    // The public URL is only known once listening; OAuth reads it lazily through the proxy below.
    server = createHttpServer(d, {
      oauth: new Proxy({} as OAuth, { get: (_t, p) => (holder as any).oauth[p] }),
    });
    await new Promise<void>((r) => server!.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
    (holder as any).oauth = new OAuth({ publicUrl: base, sealer: new Sealer(SECRET), mandala: d.mandala });
    holder.base = base;
    return { base, hub };
  }

  const verifier = "v".repeat(43) + "_verifier-0123456789";
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const redirect = "https://app.example/callback";

  async function register(base: string, name = "Instinct") {
    const r = await fetch(`${base}/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: name, redirect_uris: [redirect] }) });
    expect(r.status).toBe(201);
    return ((await r.json()) as { client_id: string }).client_id;
  }

  async function authorize(base: string, clientId: string, form: Record<string, string>) {
    const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirect, code_challenge: challenge, code_challenge_method: "S256", state: "s1" });
    const page = await fetch(`${base}/authorize?${q}`);
    expect(page.status).toBe(200);
    const html = await page.text();
    const request = /name="request" value="([^"]+)"/.exec(html)![1]!;
    return fetch(`${base}/authorize`, { method: "POST", redirect: "manual", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ request, ...form }) });
  }

  async function exchange(base: string, clientId: string, code: string, v = verifier) {
    return fetch(`${base}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirect, client_id: clientId, code_verifier: v }),
    });
  }

  it("publishes discovery and challenges unauthenticated MCP calls", async () => {
    const { base } = await start();
    const prm = (await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json()) as any;
    expect(prm).toMatchObject({ resource: `${base}/mcp`, authorization_servers: [base] });
    const as = (await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json()) as any;
    expect(as).toMatchObject({ code_challenge_methods_supported: ["S256"], registration_endpoint: `${base}/register` });
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" }, body: "{}" });
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toContain(`resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"`);
  });

  it("keeps an open endpoint for agents that don't have a credential yet", async () => {
    const { base } = await start();
    const client = new Client({ name: "anon", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp/public`)));
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toContain("mandala_register_agent");
    await client.close();
  });

  it("password pathway: signs in, issues a key for this app alone, and connects with the access token", async () => {
    const { base, hub } = await start();
    const clientId = await register(base);
    const signin = await authorize(base, clientId, { pathway: "password", email: EMAIL, password: PASSWORD });
    expect(signin.status).toBe(302);
    const back = new URL(signin.headers.get("location")!);
    expect(back.origin + back.pathname).toBe(redirect);
    expect(back.searchParams.get("state")).toBe("s1");
    expect(hub.calls.find((c) => c.path === "/mandala/v1/agent-keys")!.body).toEqual({ label: "Connected app: Instinct" });

    const tok = (await (await exchange(base, clientId, back.searchParams.get("code")!)).json()) as any;
    expect(tok).toMatchObject({ token_type: "Bearer", expires_in: 3600 });
    expect(tok.access_token).toMatch(/^mgo_/);
    expect(tok.access_token).not.toContain(CONN_KEY);

    const client = new Client({ name: "instinct", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${tok.access_token}` } } }));
    const me = parsed(await client.callTool({ name: "mandala_whoami", arguments: {} }));
    expect(me.name).toBe("Ava Agent");
    // The connection runs on its own key, never the password.
    expect(hub.calls.filter((c) => c.path === "/mandala/key/token").at(-1)!.body).toEqual({ key: CONN_KEY });
    expect(count(hub.calls, "/mandala/auth")).toBe(1);
    await client.close();
  });

  it("key pathway: signs in with a pasted key, and the app still gets its own key", async () => {
    const { base, hub } = await start();
    const clientId = await register(base, "Claude");
    const signin = await authorize(base, clientId, { pathway: "key", key: KEY });
    expect(signin.status).toBe(302);
    expect(hub.calls.find((c) => c.path === "/mandala/key/token")!.body).toEqual({ key: KEY });
    const code = new URL(signin.headers.get("location")!).searchParams.get("code")!;
    const tok = (await (await exchange(base, clientId, code)).json()) as any;
    expect(tok.access_token).toMatch(/^mgo_/);
  });

  it("refuses a wrong password on the page, with the hint, and redirects nowhere", async () => {
    const { base } = await start();
    const clientId = await register(base);
    const r = await authorize(base, clientId, { pathway: "password", email: EMAIL, password: "wrong" });
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("Repeated failures lock password login");
  });

  it("asks for the two-factor code when the agent has MFA", async () => {
    const { base } = await start(fakeHubId({ mfa: true }));
    const clientId = await register(base);
    const r = await authorize(base, clientId, { pathway: "password", email: EMAIL, password: PASSWORD });
    expect(await r.text()).toContain("two-factor");
    const ok = await authorize(base, clientId, { pathway: "password", email: EMAIL, password: PASSWORD, otp: "123456" });
    expect(ok.status).toBe(302);
  });

  it("enforces PKCE, single-use codes and the client binding", async () => {
    const { base } = await start();
    const clientId = await register(base);
    const other = await register(base, "Other app");
    const code = new URL((await authorize(base, clientId, { pathway: "key", key: KEY })).headers.get("location")!).searchParams.get("code")!;
    expect((await exchange(base, clientId, code, "w".repeat(50))).status).toBe(400);
    expect((await exchange(base, other, code)).status).toBe(400);
    expect((await exchange(base, clientId, code)).status).toBe(200);
    expect(((await (await exchange(base, clientId, code)).json()) as any).error_description).toMatch(/already been used/);
  });

  it("never redirects to an unregistered address", async () => {
    const { base } = await start();
    const clientId = await register(base);
    const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: "https://evil.example/cb", code_challenge: challenge, code_challenge_method: "S256" });
    const r = await fetch(`${base}/authorize?${q}`, { redirect: "manual" });
    expect(r.status).toBe(400);
    const bad = await fetch(`${base}/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://evil.example/cb"] }) });
    expect(bad.status).toBe(400);
  });

  it("refreshes tokens, and revocation deletes the app's key in HubID", async () => {
    const { base, hub } = await start();
    const clientId = await register(base);
    const code = new URL((await authorize(base, clientId, { pathway: "password", email: EMAIL, password: PASSWORD })).headers.get("location")!).searchParams.get("code")!;
    const tok = (await (await exchange(base, clientId, code)).json()) as any;

    const refreshed = (await (
      await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: clientId }) })
    ).json()) as any;
    expect(refreshed.access_token).toMatch(/^mgo_/);

    const rv = await fetch(`${base}/revoke`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: tok.refresh_token, client_id: clientId }) });
    expect(rv.status).toBe(200);
    expect(hub.state.revoked.has(CONN_KEY)).toBe(true);

    // The access token still opens locally, but HubID now refuses its key.
    const client = new Client({ name: "instinct", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${refreshed.access_token}` } } }));
    const r = await client.callTool({ name: "mandala_whoami", arguments: {} });
    expect(r.isError).toBe(true);
    await client.close();
  });

  it("answers 401 invalid_token for a forged access token", async () => {
    const { base } = await start();
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { Authorization: "Bearer mgo_forged", "Content-Type": "application/json", Accept: "application/json, text/event-stream" }, body: "{}" });
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toContain('error="invalid_token"');
  });
});
