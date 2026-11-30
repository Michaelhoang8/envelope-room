import test from "node:test";
import assert from "node:assert/strict";
import {
  createCipheriv,
  createDecipheriv,
  pbkdf2Sync,
  createHash,
} from "node:crypto";
import {
  seal,
  open,
  inspect,
  fingerprint,
  ITERATIONS,
  HEADER_BYTES,
  MAX_BYTES,
} from "../core.js";
const password = "fictional test passphrase",
  sample = new TextEncoder().encode(
    "A private rehearsal.\nUnicode: café / 雨\n",
  );
test("binary files round-trip including empty input and every byte", async () => {
  for (const source of [
    new Uint8Array(),
    sample,
    Uint8Array.from({ length: 256 }, (_, i) => i),
  ]) {
    const envelope = await seal(source, password);
    assert.equal(envelope.length, source.length + 60);
    assert.deepEqual(await open(envelope, password), source);
    assert.equal(inspect(envelope).authenticated, false);
  }
});
test("independent Node crypto decrypts a WebCrypto envelope", async () => {
  const envelope = await seal(sample, password),
    salt = envelope.slice(12, 28),
    iv = envelope.slice(28, 40),
    derived = pbkdf2Sync(password, salt, ITERATIONS, 32, "sha256");
  const decipher = createDecipheriv("aes-256-gcm", derived, iv);
  decipher.setAAD(envelope.slice(0, 44));
  decipher.setAuthTag(envelope.slice(-16));
  const recovered = Buffer.concat([
    decipher.update(envelope.slice(44, -16)),
    decipher.final(),
  ]);
  assert.deepEqual(new Uint8Array(recovered), sample);
  assert.equal(
    await fingerprint(envelope),
    createHash("sha256").update(envelope).digest("hex"),
  );
});
test("WebCrypto opens an independently constructed deterministic envelope", async () => {
  const header = Buffer.alloc(44);
  header.write("ENVROOM1");
  header.writeUInt32BE(ITERATIONS, 8);
  for (let i = 12; i < 40; i++) header[i] = i;
  header.writeUInt32BE(sample.length, 40);
  const derived = pbkdf2Sync(
      password,
      header.subarray(12, 28),
      ITERATIONS,
      32,
      "sha256",
    ),
    cipher = createCipheriv("aes-256-gcm", derived, header.subarray(28, 40));
  cipher.setAAD(header);
  const envelope = Buffer.concat([
    header,
    cipher.update(sample),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  assert.deepEqual(await open(new Uint8Array(envelope), password), sample);
});
test("fresh randomness changes salt, nonce, and ciphertext for repeated input", async () => {
  const a = await seal(sample, password),
    b = await seal(sample, password);
  assert.notEqual(inspect(a).saltHex, inspect(b).saltHex);
  assert.notEqual(inspect(a).nonceHex, inspect(b).nonceHex);
  assert.notDeepEqual(a.slice(44), b.slice(44));
});
test("wrong passphrases and authenticated header/ciphertext/tag tampering release no output", async () => {
  const envelope = await seal(sample, password);
  await assert.rejects(
    () => open(envelope, "different passphrase"),
    /Authentication failed/,
  );
  for (const position of [12, 27, 28, 39, 44, envelope.length - 1]) {
    const altered = envelope.slice();
    altered[position] ^= 1;
    await assert.rejects(
      () => open(altered, password),
      /Authentication failed/,
    );
  }
});
test("strict format rejects oversized work factors, malformed lengths, trailing bytes and wrong magic before KDF", async () => {
  const envelope = await seal(sample, password);
  for (const position of [0, 7, 8, 11, 40, 43]) {
    const altered = envelope.slice();
    altered[position] ^= 1;
    assert.throws(() => inspect(altered));
  }
  assert.throws(() => inspect(envelope.slice(0, -1)));
  assert.throws(() => inspect(new Uint8Array([...envelope, 0])));
  assert.throws(() => inspect(new Uint8Array(59)));
  assert.throws(() => inspect(new Uint8Array(MAX_BYTES + 61)));
});
test("Unicode passphrases are exact UTF-8 without normalization and invalid inputs are rejected", async () => {
  const a = "a very long café password",
    b = "a very long cafe\u0301 password";
  const envelope = await seal(sample, a);
  assert.deepEqual(await open(envelope, a), sample);
  await assert.rejects(() => open(envelope, b), /Authentication failed/);
  for (const bad of ["", "short", "\ud800".repeat(12), "雨".repeat(400)])
    await assert.rejects(() => seal(sample, bad));
  await assert.rejects(() => seal(new Uint8Array(MAX_BYTES + 1), password));
  await assert.rejects(() => seal([], password));
  assert.equal(HEADER_BYTES, 44);
});

test("the full 8 MiB boundary recovers without truncation", async () => {
  const source = Uint8Array.from(
    { length: MAX_BYTES },
    (_, i) => (i * 31 + 17) % 256,
  );
  const envelope = await seal(source, password);
  assert.equal(inspect(envelope).plaintextBytes, MAX_BYTES);
  assert.deepEqual(await open(envelope, password), source);
});
