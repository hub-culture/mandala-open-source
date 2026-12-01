import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

/**
 * Sealed values: small JSON payloads encrypted and authenticated with AES-256-GCM under a key
 * derived from the server secret (MANDALA_MCP_SECRET).
 *
 * The OAuth add-on uses them for client ids, authorization codes, access tokens and refresh
 * tokens, so the server keeps no token database: anything it issued, it can open again, and
 * nothing it didn't issue opens. The kind is bound into the ciphertext (as associated data), so
 * an access token can't be presented as a refresh token or a client id, and the reverse.
 *
 * Every payload carries `exp` (unix seconds). `open` returns null for anything expired, tampered
 * with, of the wrong kind, or sealed under another secret.
 */
export type SealKind = "client" | "request" | "code" | "access" | "refresh";

const PREFIX: Record<SealKind, string> = {
  client: "mgcl_",
  request: "mgrq_",
  code: "mgc_",
  access: "mgo_",
  refresh: "mgr_",
};

export class Sealer {
  private readonly key: Buffer;

  constructor(
    secret: string,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {
    if (!secret || secret.length < 32) throw new Error("MANDALA_MCP_SECRET must be at least 32 characters.");
    this.key = Buffer.from(hkdfSync("sha256", secret, "mandala-mcp", "sealed-v1", 32));
  }

  seal<T extends { exp: number }>(kind: SealKind, payload: T): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    cipher.setAAD(Buffer.from(kind));
    const body = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
    return PREFIX[kind] + Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url");
  }

  open<T extends { exp: number }>(kind: SealKind, value: string | undefined | null): T | null {
    if (!value || !value.startsWith(PREFIX[kind])) return null;
    try {
      const raw = Buffer.from(value.slice(PREFIX[kind].length), "base64url");
      if (raw.length < 29) return null;
      const decipher = createDecipheriv("aes-256-gcm", this.key, raw.subarray(0, 12));
      decipher.setAAD(Buffer.from(kind));
      decipher.setAuthTag(raw.subarray(12, 28));
      const json = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8");
      const payload = JSON.parse(json) as T;
      if (typeof payload.exp !== "number" || payload.exp <= this.now()) return null;
      return payload;
    } catch {
      return null;
    }
  }

  /** Seconds since the epoch, on the sealer's clock (tests replace it). */
  time(): number {
    return this.now();
  }
}

/** Does this bearer value look like something the OAuth add-on issued? */
export function isSealedAccessToken(value: string): boolean {
  return value.startsWith(PREFIX.access);
}
