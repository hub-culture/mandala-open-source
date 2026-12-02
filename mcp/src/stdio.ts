import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { credentialFrom } from "./auth.js";
import { depsFromEnv } from "./config.js";
import { buildServer } from "./tools.js";

/**
 * Local use (Claude Desktop, Claude Code, OpenClaw): the agent's key comes from MANDALA_AGENT_KEY, or
 * its password from MANDALA_AGENT_EMAIL + MANDALA_AGENT_PASSWORD (+ MANDALA_AGENT_OTP with two-factor).
 * Still needs the HubID app keys, so this is for Hub Culture's own hosts and partners, not end users;
 * end users connect to the remote server instead.
 */
const key = process.env.MANDALA_AGENT_KEY;
const email = process.env.MANDALA_AGENT_EMAIL;
const password = process.env.MANDALA_AGENT_PASSWORD;
// Token pathway first; the password pathway (legacy) only when no key is set.
const authorization = key
  ? `Bearer ${key}`
  : email && password
    ? `Basic ${Buffer.from(`${email}:${password}`).toString("base64")}`
    : undefined;
const server = buildServer(depsFromEnv(), credentialFrom(authorization, { otp: process.env.MANDALA_AGENT_OTP }));
await server.connect(new StdioServerTransport());
