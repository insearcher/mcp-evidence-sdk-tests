// The extension's key set (revision 0.6, "Key Set"): a JWK Set (RFC 7517 section 5) in which each key carries `kid`
// and `alg`, plus three members the extension adds: `roles`, `nbf`/`exp` and `revoked`. Ed25519 keys are OKP keys
// on the Ed25519 curve (RFC 8037), with `x` in base64url. AMEP's own key set (spec 12.4) carries the same members with
// `x` in hex; converting between the two is a re-encoding.
//
// Only Ed25519 is implemented. A JWK that declares another algorithm (for example ML-DSA-65, kty AKP) is kept with
// `supported: false`, so a checker can say "unsupported algorithm" rather than "unknown key". Its public key is not
// read, and nothing here can check a signature made with it.

export const ED25519 = "Ed25519";
export const SUPPORTED_ALGS = [ED25519];

const B64URL = /^[A-Za-z0-9_-]+$/;
const HEX64 = /^[0-9a-f]{64}$/;

const hexToB64url = hex => Buffer.from(hex, "hex").toString("base64url");

function b64urlToHex(s) {
  if (typeof s !== "string" || !B64URL.test(s)) return undefined;
  const bytes = Buffer.from(s, "base64url");
  // reject non-canonical encodings: the bytes must re-encode to exactly the same string
  return bytes.toString("base64url") === s ? bytes.toString("hex") : undefined;
}

/**
 * The JWK (RFC 7517, RFC 8037) for an AMEP Ed25519 key, with the extension's members.
 * @param {{publicEntry(): {kid: string, alg: string, x: string, roles: string[]}}|{kid: string, alg: string, x: string, roles: string[]}} key
 *   an AMEP `Key`, or its key-set entry
 * @param {{nbf?: number, exp?: number, revoked?: boolean}} [validity]
 */
export function toJwk(key, { nbf, exp, revoked } = {}) {
  const e = typeof key?.publicEntry === "function" ? key.publicEntry() : key;
  if (e?.alg !== ED25519 || !HEX64.test(e?.x ?? "")) throw new Error("only Ed25519 keys can be published");
  const jwk = { kty: "OKP", crv: "Ed25519", x: hexToB64url(e.x), kid: e.kid, alg: ED25519, use: "sig", roles: [...e.roles] };
  if (nbf !== undefined) jwk.nbf = nbf;
  if (exp !== undefined) jwk.exp = exp;
  if (revoked !== undefined) jwk.revoked = revoked;
  return jwk;
}

/** A JWK Set (RFC 7517 section 5) to publish at the `keys` URL: `jwkSet(toJwk(key, { nbf, exp }), ...)`. */
export const jwkSet = (...jwks) => ({ keys: jwks });

const isTime = v => v === undefined || Number.isSafeInteger(v);

/**
 * Read a JWK Set into a key set indexed by `kid`, in AMEP's form (spec 12.4): Ed25519 keys get `x` in hex.
 * Malformed keys are dropped. A `kid` that appears more than once is dropped entirely, since a statement naming it
 * would be ambiguous. Keys are not filtered by time or revocation here: a statement is checked against its key's
 * `nbf`, `exp` and `revoked` at the statement's own `t` (see checkStatement in gateway.mjs).
 */
export function keySetFromJwks(set) {
  if (!set || typeof set !== "object" || !Array.isArray(set.keys)) throw new Error("not a JWK Set: no keys array");
  const out = {}, seen = new Set();
  for (const k of set.keys) {
    if (!k || typeof k !== "object" || typeof k.kid !== "string" || !k.kid || typeof k.alg !== "string") continue;
    if (seen.has(k.kid)) { delete out[k.kid]; continue; }
    seen.add(k.kid);
    if (!Array.isArray(k.roles) || !k.roles.every(r => typeof r === "string") || !isTime(k.nbf) || !isTime(k.exp)) continue;
    const entry = { kid: k.kid, alg: k.alg, roles: [...k.roles] };
    if (k.nbf !== undefined) entry.nbf = k.nbf;
    if (k.exp !== undefined) entry.exp = k.exp;
    if ("revoked" in k) entry.revoked = k.revoked;
    if (k.alg === ED25519) {
      const x = k.kty === "OKP" && k.crv === "Ed25519" ? b64urlToHex(k.x) : undefined;
      if (!x || !HEX64.test(x)) continue;
      out[k.kid] = { ...entry, x, supported: true };
    } else {
      out[k.kid] = { ...entry, supported: false };
    }
  }
  return out;
}
