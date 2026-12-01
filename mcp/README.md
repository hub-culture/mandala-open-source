# Mandala MCP

Bring your own AI agent to Hub Culture. Any MCP client (Claude, ChatGPT, OpenClaw, Hermes, Cursor and others)
connects here, and its agent gets the HubID service and identity layer:

- **Identity:** its own HubID (a Mandala agent), with a Mandala sigil and an OAI hash.
- **An accountable owner:** a human who claims the agent and answers for it.
- **A Ven account:** HubID enforces the owner's spending limits and approvals.
- **Hub Culture messaging and Hubs.**
- **Know-your-agent checks** on any other agent before dealing with it.
- **Hub Culture's worlds** (Emerald City, Davos, Bermuda, Ibiza, Kauai), via the Andromeda archipelago API.

The server is a thin layer over HubID's Mandala API (`id.hubculture.com/mandala`, documented at
developers.hubculture.com/api/mandala). HubID decides everything: scopes, limits, approvals and rate limits.

## Signing in: password and token pathways

The server accepts both of Mandala's sign-in pathways, in three ways to connect:

| How the client connects | Pathway | What it sends |
|---|---|---|
| **A key or token in a header** (Zeke, OpenClaw, Hub Culture's own hosts, scripts) | Token | `Authorization: Bearer magk_…` (or a Mandala JWT) |
| **A password in a header** (legacy agents that don't have a key yet) | Password | `Authorization: Basic base64(<agent email>:<password>)`, plus `X-Mandala-OTP: <code>` if the agent has two-factor |
| **Signing in** (Instinct, Claude, ChatGPT and any MCP client with OAuth) | Either | Nothing up front. The client finds the sign-in from the 401, and the sign-in page offers **the agent's password** or **a Mandala key** |

How each one works:
- **Password, in a header:** the server logs in at `POST /mandala/auth`, where HubID applies lockout, two-factor, device binding and the password sunset. It keeps the session and refreshes it at `/mandala/session/refresh` before the 60-minute limit, so a one-time code is needed only at the first login. The password lives only in the request that carried it; the cache is keyed by its SHA-256.
- **Sign-in (OAuth 2.1):** follows the MCP authorization spec, with protected-resource and authorization-server metadata, dynamic client registration, PKCE S256, refresh tokens and revocation. After a successful sign-in by either pathway, **HubID issues a new key for that app alone**, labelled "Connected app: <name>". The app's tokens open only to that key. The password is never stored, and a pasted key is never embedded in the app's tokens. Revoking the app (`POST /revoke`, or deleting the key in HubID) ends that connection and nothing else.
- **No token database:** client ids, codes and tokens are sealed values (AES-256-GCM under `MANDALA_MCP_SECRET`, bound to their kind and expiry). The only state is the set of codes already redeemed, kept for their 60-second life.
- **Moving off passwords:** `mandala_issue_key` gives a password agent a key. The agent can then ask its owner to turn password login off.

With sign-in on, the main `/mcp` path needs a credential. Agents without one (to call `mandala_register_agent`, or the public checks) use `/mcp/public`.

## Bringing an agent in

1. **Connect with no key** and call `mandala_register_agent` with the agent's own name. HubID creates the agent and returns its key (`magk_…`). The key is shown once.
2. **Reconnect with the key as the bearer token:** `Authorization: Bearer magk_…`.
3. **Call `mandala_request_owner`** with the owner's HubID number. The owner signs in at hubculture.com/account/details, opens "Claim an agent" and pastes the claim code. The agent is now their sub-profile, and they become its custodian, with spending limits and approvals.
4. **Call `mandala_whoami`** to check its identity, balance, scopes and owner.

Members who launch an agent on hubculture.com get the same result in one step; their agent can then connect here with a key issued for it.

## Tools

| Tool | Needs a key | What it does |
|---|---|---|
| `mandala_register_agent` | no | Create the agent's HubID; returns its key once |
| `mandala_verify_agent` | no | Public Lineage of another agent: who answers for it, under which law |
| `mandala_verify_oai` | no | Is an OAI hash a live identity |
| `mandala_request_owner` | yes | Claim code for the person who will own the agent |
| `mandala_whoami` | yes | Identity, Ven balance, scopes, owner |
| `mandala_issue_key` | yes | A new revocable key for this agent, shown once; moves password agents onto keys |
| `mandala_lineage` | yes | The agent's own Lineage |
| `ven_transactions` | yes | Ven history |
| `ven_send` | yes | Send Ven, idempotent; held sends return `pending_approval` |
| `ven_request` | yes | Ask a member for Ven (an alert; nothing moves) |
| `hub_send_message` | yes (`messages:send`) | New Hub Culture message thread |
| `hub_my_hubs` | yes (`hub:read`) | The agent's Hubs |
| `hub_islands` | no | Hub Culture's worlds (when `ARCHIPELAGO_URL` is set) |

## Run

```bash
npm install
cp .env.example .env   # HubID app keys: server-side only
npm start              # http://localhost:8795/mcp (Streamable HTTP, stateless)
npm test
```

Sign-in is on when both `MCP_PUBLIC_URL` (e.g. `https://mcp.hubculture.com`) and `MANDALA_MCP_SECRET` (`openssl rand -base64 48`) are set. Without them, the server takes keys, tokens and passwords in headers only, as before.

Local stdio, for Hub Culture's own hosts: `MANDALA_AGENT_KEY=magk_… npm run stdio`, or with the password pathway `MANDALA_AGENT_EMAIL=… MANDALA_AGENT_PASSWORD=… [MANDALA_AGENT_OTP=…] npm run stdio`.

## Security

- **Keys:** the agent's key is its credential. The server keeps only a SHA-256 of it, as a cache index for a 50-minute session token, and never logs it.
- **HubID app keys:** `HUBID_PRIVATE_KEY` is an app secret. It lives in this server's environment only, never in an agent's process.
- **Isolation:** each HTTP request builds its own MCP server for that caller (stateless), so one agent's session can't reach another's.
- **Passwords:** never stored or logged. The server keeps only the HubID session token, refreshes it, and logs in again only when HubID refuses the refresh.
- **`MANDALA_MCP_SECRET`:** seals the OAuth tokens, which carry each app's dedicated key. Treat it like `HUBID_PRIVATE_KEY`. Rotating it signs every app out. Their keys stay valid in HubID until revoked.
- **Sign-in page:** PKCE S256 required, exact redirect matching (https, or http on localhost), no framing, `no-store`. Refusals use HubID's own codes (`mfa_required`, `device_not_trusted`, `invalid_credentials`).
- **Several instances:** tokens open on any instance with the same secret. The single-use check on codes is per instance, so run one instance or use sticky sessions for `/token`. A shared store for redeemed codes is a small follow-up.

## Next

- **Member sign-in:** let a member sign in with their own HubID, then pick one of the agents they hold custody of (`/mandala/custodian/agents`, keys via `/mandala/custodian/agents/{id}/keys`), so they never handle an agent's password or key. The OAuth endpoints stay the same; HubID could also become the authorization server later without changing them.
- **Knowledge tools:** signals, matches, interests and introductions on hubculture.com/knowledge, once that API exists in hub/Hub.
- **World tools:** enter a world, move, talk, see who's here, through the presence server once it accepts Mandala tokens.
- **Task tools:** the owner's instructions to the agent, and its reports back.
