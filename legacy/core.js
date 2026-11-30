export const MAX_BYTES = 8 * 1024 * 1024,
  ITERATIONS = 600000,
  HEADER_BYTES = 44;
const MAGIC = new TextEncoder().encode("ENVROOM1");
const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
function bytes(value) {
  if (!(value instanceof Uint8Array)) throw Error("Expected a Uint8Array.");
  return value;
}
function passwordBytes(password, encrypting) {
  if (
    typeof password !== "string" ||
    password.length > 1024 ||
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(
      password,
    )
  )
    throw Error("Use a valid Unicode passphrase of at most 1,024 UTF-8 bytes.");
  const encoded = new TextEncoder().encode(password);
  if (
    encoded.length < 1 ||
    encoded.length > 1024 ||
    (encrypting && Array.from(password).length < 12)
  )
    throw Error(
      encrypting
        ? "Encryption requires at least 12 characters and at most 1,024 UTF-8 bytes."
        : "Enter a passphrase of 1–1,024 UTF-8 bytes.",
    );
  return encoded;
}
async function key(password, salt, usage, encrypting = false) {
  const encoded = passwordBytes(password, encrypting);
  try {
    const material = await crypto.subtle.importKey(
      "raw",
      encoded,
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      [usage],
    );
  } finally {
    encoded.fill(0);
  }
}
export function inspect(input) {
  bytes(input);
  if (
    input.length < HEADER_BYTES + 16 ||
    input.length > MAX_BYTES + HEADER_BYTES + 16
  )
    throw Error("Envelope size is outside the supported range.");
  if (!MAGIC.every((b, i) => input[i] === b))
    throw Error("Unsupported envelope format.");
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength),
    iterations = view.getUint32(8, false),
    length = view.getUint32(40, false);
  if (iterations !== ITERATIONS)
    throw Error("Unsupported key-derivation work factor.");
  if (length > MAX_BYTES || input.length !== HEADER_BYTES + length + 16)
    throw Error("Envelope length does not match its header.");
  return {
    format: "ENVROOM1",
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-HMAC-SHA-256",
    iterations,
    tagBits: 128,
    plaintextBytes: length,
    envelopeBytes: input.length,
    saltHex: hex(input.slice(12, 28)),
    nonceHex: hex(input.slice(28, 40)),
    authenticated: false,
  };
}
export async function seal(input, password) {
  bytes(input);
  if (input.length > MAX_BYTES) throw Error("Files are limited to 8 MiB.");
  const header = new Uint8Array(HEADER_BYTES);
  header.set(MAGIC);
  const view = new DataView(header.buffer);
  view.setUint32(8, ITERATIONS, false);
  crypto.getRandomValues(header.subarray(12, 28));
  crypto.getRandomValues(header.subarray(28, 40));
  view.setUint32(40, input.length, false);
  const derived = await key(password, header.slice(12, 28), "encrypt", true);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: header.slice(28, 40),
        additionalData: header,
        tagLength: 128,
      },
      derived,
      input,
    ),
  );
  const envelope = new Uint8Array(HEADER_BYTES + ciphertext.length);
  envelope.set(header);
  envelope.set(ciphertext, HEADER_BYTES);
  return envelope;
}
export async function open(input, password) {
  inspect(input);
  const header = input.slice(0, HEADER_BYTES),
    derived = await key(password, header.slice(12, 28), "decrypt");
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: header.slice(28, 40),
          additionalData: header,
          tagLength: 128,
        },
        derived,
        input.slice(HEADER_BYTES),
      ),
    );
  } catch {
    throw Error(
      "Authentication failed. The passphrase is wrong or the envelope was altered.",
    );
  }
}
export async function fingerprint(input) {
  return hex(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes(input))),
  );
}
