# Explaining Envelope Room

## A 45–60 second introduction

“I built a local interoperability workbench for Hybrid Public Key Encryption. Two actual native programs use different maintained libraries: Rust hpke and Go CIRCL. Each encrypts all 257 messages in a published CFRG test vector, and the other implementation decrypts the result. I compare every byte with the reference, then deliberately alter tags, associated data, ordering and context inputs to see where authentication fails.

“The interesting engineering was around the cryptography as well as the library calls. I found a documented X25519 private-key serialization correction, preserved the original source, and made the normalization explicit. I also built a durable SQLite job boundary so cancellation or a worker crash cannot publish a partial or mismatched result. The UI lets you inspect a specific delivery, its bytes and its failed-open/retry behavior. It uses public fixtures throughout; I am not claiming to have designed or audited the cryptographic primitives.”

## Follow-up questions

**Why two languages?** A self-roundtrip can hide matching mistakes. Here each sender's ciphertext is consumed by the other library and compared with an authoritative third reference. The independent Python evidence verifier does not import either library or the application.

**What happens when authentication fails?** The native wrapper returns no plaintext. Its successful-operation count stays unchanged, and the next valid retry authenticates at the expected sequence position. This tests observable behavior; the app does not read private library counter internals.

**Does that stop replay attacks?** Only the demonstrated same-context sequence behavior. A newly created context can accept the original first ciphertext again, which is covered by a test. A real application needs its own authenticated session/message identifiers and replay policy.

**Why did the Rust private key differ from the JSON?** RFC erratum 7121 corrected X25519 private-key serialization to show clamped bytes. The original vector bytes are retained. Rust serializes the clamped value, while CIRCL preserves the input representation. Public keys, ciphertexts and exporters remain exact matches. I avoid hiding that difference by modifying the source dataset.

**What is the durable boundary?** A single SQLite transaction checks the attempt, cancellation state, method identity and exact frozen specification before publishing the complete report. A process can finish native work and die before that transaction. On restart it recomputes under attempt 2; there is one completed receipt, not a claim of exactly-once computation.

**What did independent review catch?** An escaped lone Unicode surrogate in a title could escape validation and fail during UTF-8 serialization. A second finding showed that a report's specification needed an explicit comparison with the frozen request at publication, even when its method identity matched. Both now have isolated regressions.

**How do you bound work?** One executor and one native child at a time, per-call deadline/output limits, bounded messages/export requests, a finite workspace capacity and attempt budget, plus owned stdin pipes and kill/reap cleanup. This is not OS sandboxing or a hard total-memory guarantee.

**How does this relate to the job?** The indexed 1Password junior Data Security description emphasized shared libraries, specifications, tests, debugging and learning through review. Those are the relevant parts demonstrated here. The original primary URL returned 404 during verification, so I would describe it as an indexed role reference, not promise that it is still accepting applications.

## Demonstration sequence

1. Open the AuthPSK/tag exercise and select its first failed delivery.
2. Explain the changed tag byte, withheld plaintext and unchanged receiver count.
3. Advance to the retry, then switch Rust/Go directions.
4. Open context setup and explain the serialization correction.
5. Download the JSON and run `python scripts/verify_study.py <download>`.
6. Show the separate real kill/restart record in [qualification.json](../evidence/qualification/qualification.json).

[Native adapters](../adapters/) · [transactional store](../envelope/store.py) · [independent verifier](../scripts/verify_study.py) · [source notices](PROVENANCE.md) · [exact job status](job-source.json)

The recordings and screenshots demonstrate automated or reviewed local fixture workflows. They are not evidence of production deployment, customer traffic, employment, a cryptographic audit or manual historical development activity.
