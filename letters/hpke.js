// Hybrid public key encryption (RFC 9180) with X25519, HKDF-SHA256 and AES-128-GCM, in a page of JavaScript.
// The browser does the hashing and the AES. The curve is worked out here.
// Written to be read and checked, not for protecting real secrets: this curve maths isn't constant-time.

const P = 2n ** 255n - 19n,
  mod = (n) => ((n % P) + P) % P;
const bytes = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) (out.set(p, at), (at += p.length));
  return out;
};
export const text = (s) => new TextEncoder().encode(s);
export const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (s) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));

function power(base, by) {
  let out = 1n;
  for (base = mod(base); by; by >>= 1n) {
    if (by & 1n) out = (out * base) % P;
    base = (base * base) % P;
  }
  return out;
}
/** Go round the curve `secret` times starting from `point`. Easy forwards, hopeless backwards. */
export function x25519(secret, point) {
  const k = secret.slice(),
    number = (b) => b.reduceRight((n, x) => (n << 8n) | BigInt(x), 0n);
  k[0] &= 248;
  k[31] = (k[31] & 127) | 64;
  const u = point.slice();
  u[31] &= 127;
  const times = number(k),
    x1 = number(u) % P;
  let [x2, z2, x3, z3] = [1n, 0n, x1, 1n],
    swap = 0n;
  for (let i = 254n; i >= 0n; i--) {
    const bit = (times >> i) & 1n;
    if (swap ^ bit) [x2, z2, x3, z3] = [x3, z3, x2, z2];
    swap = bit;
    const a = x2 + z2,
      aa = (a * a) % P,
      b = mod(x2 - z2),
      bb = (b * b) % P,
      e = mod(aa - bb),
      da = (mod(x3 - z3) * a) % P,
      cb = ((x3 + z3) * b) % P;
    x3 = (da + cb) ** 2n % P;
    z3 = (x1 * (mod(da - cb) ** 2n % P)) % P;
    x2 = (aa * bb) % P;
    z2 = (e * (aa + ((121665n * e) % P))) % P;
  }
  if (swap) [x2, z2] = [x3, z3];
  let out = (x2 * power(z2, P - 2n)) % P;
  const answer = new Uint8Array(32);
  for (let i = 0; i < 32; i++) ((answer[i] = Number(out & 255n)), (out >>= 8n));
  if (answer.every((x) => !x)) throw Error("That isn’t a usable key.");
  return answer;
}
const NINE = Uint8Array.from({ length: 32 }, (_, i) => (i ? 0 : 9));
export function keyPair(secret = crypto.getRandomValues(new Uint8Array(32))) {
  return { secret, open: x25519(secret, NINE) };
}

async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
const short = (n) => Uint8Array.of(n >> 8, n & 255);
const extract = (suite, salt, label, input) => hmac(salt, bytes(text("HPKE-v1"), suite, text(label), input));
async function expand(suite, key, label, info, length) {
  const all = bytes(short(length), text("HPKE-v1"), suite, text(label), info);
  let out = new Uint8Array(),
    last = out;
  for (let i = 1; out.length < length; i++) out = bytes(out, (last = await hmac(key, bytes(last, all, Uint8Array.of(i)))));
  return out.slice(0, length);
}
const KEM = bytes(text("KEM"), short(0x20)),
  HPKE = bytes(text("HPKE"), short(0x20), short(1), short(1)),
  NONE = new Uint8Array();

async function schedule(mode, shared, info) {
  const context = bytes(Uint8Array.of(mode), await extract(HPKE, NONE, "psk_id_hash", NONE), await extract(HPKE, NONE, "info_hash", info)),
    secret = await extract(HPKE, shared, "secret", NONE);
  return { key: await expand(HPKE, secret, "key", context, 16), nonce: await expand(HPKE, secret, "base_nonce", context, 12) };
}
async function shareSecret(dh, context) {
  return expand(KEM, await extract(KEM, NONE, "eae_prk", dh), "shared_secret", context, 32);
}

class Context {
  count = 0;
  constructor(shared, { key, nonce }) {
    Object.assign(this, { shared, key, nonce });
  }
  number(n = this.count) {
    const out = this.nonce.slice();
    for (let i = 11, v = n; v; i--, v = Math.floor(v / 256)) out[i] ^= v % 256;
    return out;
  }
  async work(how, aad, data) {
    const key = await crypto.subtle.importKey("raw", this.key, "AES-GCM", false, [how]);
    return new Uint8Array(await crypto.subtle[how]({ name: "AES-GCM", iv: this.number(), additionalData: aad }, key, data));
  }
  /** The counter goes into every message, so no two are ever locked the same way. */
  async seal(aad, data) {
    const out = await this.work("encrypt", aad, data);
    this.count++;
    return out;
  }
  /** Returns null when the seal doesn't match. Only a message that opens moves the counter on. */
  async open(aad, data) {
    try {
      const out = await this.work("decrypt", aad, data);
      this.count++;
      return out;
    } catch {
      return null;
    }
  }
}

/** Start writing to someone. With `sender`, only that sender could have made it. `once` is a key used for these letters alone. */
export async function writeTo(theirs, info, { sender = null, once = keyPair() } = {}) {
  const dh = bytes(x25519(once.secret, theirs), sender ? x25519(sender.secret, theirs) : NONE),
    shared = await shareSecret(dh, bytes(once.open, theirs, sender ? sender.open : NONE));
  return { start: once.open, context: new Context(shared, await schedule(sender ? 2 : 0, shared, info)) };
}
/** Start reading. With `from`, letters open only if that person sealed them. */
export async function readFrom(mine, start, info, { from = null } = {}) {
  const dh = bytes(x25519(mine.secret, start), from ? x25519(mine.secret, from) : NONE),
    shared = await shareSecret(dh, bytes(start, mine.open, from ?? NONE));
  return new Context(shared, await schedule(from ? 2 : 0, shared, info));
}
