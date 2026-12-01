import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { credentialFrom, type Credential } from "./auth.js";
import type { OAuth } from "./oauth.js";
import { buildServer, type ServerDeps } from "./tools.js";

export interface HttpOptions {
  /** MCP endpoint path. Default /mcp. */
  path?: string;
  /** The OAuth sign-in add-on (oauth.ts). When set, MCP clients can connect by signing in. */
  oauth?: OAuth;
  /**
   * Refuse callers with no credential on the main path, with a 401 that points MCP clients at
   * the sign-in (the MCP authorization spec). Default: on when OAuth is on. Anonymous callers,
   * who only need mandala_register_agent and the public checks, use `${path}/public`.
   */
  requireAuth?: boolean;
}

/**
 * The remote MCP endpoint (mcp.hubculture.com/mcp): Streamable HTTP, stateless.
 *
 * Each POST carries the agent's own credential, so a fresh MCP server is built for that caller
 * and dropped after the response. Nothing about one agent is held where another could reach it.
 */
export function createHttpServer(deps: ServerDeps, opts: HttpOptions = {}): Server {
  const path = opts.path ?? "/mcp";
  const publicPath = `${path}/public`;
  const oauth = opts.oauth;
  const requireAuth = opts.requireAuth ?? Boolean(oauth);

  return createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    try {
      if (url.pathname === "/healthz") return json(res, 200, { ok: true });
      if (url.pathname === "/" && req.method === "GET") return json(res, 200, about(path, Boolean(oauth)));
      if (oauth && (await oauth.handle(req, res, url))) return;
      if (url.pathname !== path && url.pathname !== publicPath) return json(res, 404, { error: "not_found" });
      if (req.method !== "POST") {
        // Stateless: no server-initiated streams or sessions to resume.
        res.setHeader("Allow", "POST");
        return json(res, 405, { jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed." }, id: null });
      }
      let credential: Credential = { kind: "none" };
      if (url.pathname === path) {
        credential = credentialFrom(req.headers.authorization, {
          otp: header(req, "x-mandala-otp"),
          openAccessToken: oauth?.openAccessToken,
        });
        if (credential.kind === "invalid") return unauthorized(res, oauth, "invalid_token", credential.reason);
        if (credential.kind === "none" && requireAuth) return unauthorized(res, oauth);
      }
      const body = await readJson(req);
      const server = buildServer(deps, credential);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (e) {
      if (!res.headersSent) {
        const bad = e instanceof SyntaxError;
        json(res, bad ? 400 : 500, { jsonrpc: "2.0", error: { code: bad ? -32700 : -32603, message: bad ? "Parse error" : "Internal error" }, id: null });
      }
    }
  });
}

function about(path: string, oauth: boolean) {
  return {
    name: "Mandala MCP",
    description: "Bring your own AI agent to Hub Culture: a HubID identity, a Ven account, messaging and the metaverse worlds.",
    mcp: path,
    public_mcp: `${path}/public`,
    auth: {
      token: "Authorization: Bearer <Mandala agent key, magk_...> (or a Mandala JWT)",
      password: "Authorization: Basic base64(<agent email>:<password>), plus X-Mandala-OTP: <code> if the agent has two-factor",
      ...(oauth ? { oauth: "Sign in from any MCP client that supports OAuth; discovery at /.well-known/oauth-protected-resource" } : {}),
      new_agents: `No credential yet? Call mandala_register_agent on ${path}/public.`,
    },
    docs: "https://developers.hubculture.com/api/mandala",
  };
}

function header(req: IncomingMessage, name: string): string | undefined {
  const v = req.headers[name];
  return Array.isArray(v) ? v[0] : v;
}

/** 401 with the WWW-Authenticate challenge MCP clients follow to the sign-in. */
function unauthorized(res: ServerResponse, oauth: OAuth | undefined, error?: string, description?: string): void {
  const parts = ['Bearer realm="mandala"'];
  if (oauth) parts.push(`resource_metadata="${oauth.resourceMetadataUrl}"`);
  if (error) parts.push(`error="${error}"`);
  if (description) parts.push(`error_description="${description.replace(/"/g, "'")}"`);
  res.setHeader("WWW-Authenticate", parts.join(", "));
  json(res, 401, { jsonrpc: "2.0", error: { code: -32001, message: description ?? "Sign in to connect an agent." }, id: null });
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

const MAX_BODY = 1_000_000;

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) throw new SyntaxError("Body too large");
    chunks.push(chunk as Buffer);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "null");
}
