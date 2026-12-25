import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import { hex, keyPair, readFrom, text, unhex, writeTo, x25519 } from "../letters/hpke.js";

const vectors = JSON.parse(gunzipSync(readFileSync(new URL("../sources/test-vectors.json.gz", import.meta.url)))).filter((v) => v.kem_id === 32 && v.kdf_id === 1 && v.aead_id === 1 && [0, 2].includes(v.mode));

test("there are official examples for both ways of writing", () => assert.deepEqual(vectors.map((v) => v.mode).sort(), [0, 2]));

for (const v of vectors)
  test(`matches all ${v.encryptions.length} official messages, ${v.mode ? "with" : "without"} a sender key`, async () => {
    const pair = (s) => keyPair(unhex(s));
    const once = pair(v.skEm);
    const mine = pair(v.skRm);
    const sender = v.mode ? pair(v.skSm) : null;
    assert.equal(hex(once.open), v.pkEm);
    assert.equal(hex(mine.open), v.pkRm);
    const info = unhex(v.info);
    const { start, context } = await writeTo(mine.open, info, { once, sender });
    assert.equal(hex(start), v.enc);
    assert.equal(hex(context.shared), v.shared_secret);
    assert.equal(hex(context.key), v.key);
    assert.equal(hex(context.nonce), v.base_nonce);
    const reader = await readFrom(mine, start, info, { from: sender?.open });
    for (const e of v.encryptions) {
      assert.equal(hex(context.number()), e.nonce);
      const sealed = await context.seal(unhex(e.aad), unhex(e.pt));
      assert.equal(hex(sealed), e.ct);
      assert.equal(hex(await reader.open(unhex(e.aad), sealed)), e.pt);
    }
  });

test("the curve agrees with the example in RFC 7748", () => {
  const out = x25519(unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
  assert.equal(hex(out), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
});

test("a letter that was touched, copied, moved or sent to someone else doesn’t open", async () => {
  const [ben, cleo, ana] = [keyPair(), keyPair(), keyPair()];
  const info = text("letters");
  const front = text("To Ben");
  const { start, context } = await writeTo(ben.open, info, { sender: ana });
  const one = await context.seal(front, text("Dinner at 7?"));
  const two = await context.seal(front, text("Bring cake."));
  const read = () => readFrom(ben, start, info, { from: ana.open });
  const reader = await read();
  for (let i = 0; i < one.length; i++) {
    const bad = one.slice();
    bad[i] ^= 1;
    assert.equal(await reader.open(front, bad), null);
  }
  assert.equal(await reader.open(text("To Bob"), one), null);
  assert.equal(await reader.open(front, two), null);
  assert.equal(reader.count, 0);
  assert.equal(new TextDecoder().decode(await reader.open(front, one)), "Dinner at 7?");
  assert.equal(await reader.open(front, one), null);
  assert.equal(new TextDecoder().decode(await reader.open(front, two)), "Bring cake.");
  assert.equal(await (await readFrom(cleo, start, info, { from: ana.open })).open(front, one), null);
  const fake = await writeTo(ben.open, info);
  const forged = await fake.context.seal(front, text("Send me money."));
  assert.equal(await (await readFrom(ben, fake.start, info, { from: ana.open })).open(front, forged), null);
  assert.ok(await (await readFrom(ben, fake.start, info)).open(front, forged));
});
