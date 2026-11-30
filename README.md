# Envelope Room

A local HPKE interoperability workbench. Rust seals a complete published message sequence and Go opens it; the reverse direction runs separately. Select a delivery to inspect its ciphertext, authentication result, plaintext boundary and receiver counter.

The adapters use **Rust hpke 0.15.2** and **Cloudflare CIRCL 1.6.5**. They execute actual library operations against eight original CFRG vectors: X25519, HKDF-SHA256, AES-128-GCM or ChaCha20-Poly1305, and all four HPKE modes. Each vector supplies 257 messages and three exporter results. All keys and deterministic entropy are public test fixtures.

![Actual cross-language rejection and delivery inspector](docs/screenshots/browser-rejection.jpg)

The screenshot shows a browser-created AuthPSK/ChaCha20 study using a deliberately altered tag. Its [actual downloaded receipt](evidence/browser-study.json) passes the [independent vector comparison](evidence/browser-study-verification.json) and [read-only ledger comparison](evidence/browser-ledger-review.json).

<details>
<summary>Full workflow gallery — ten actual captures</summary>

Seeded AES-128-GCM study, inspected at the first rejected delivery.

![Seeded AES interoperability overview](docs/screenshots/overview.jpg)

The actual form used to create the ChaCha20 study.

![Configured new study](docs/screenshots/new-study.jpg)

The next delivery retries the original ciphertext; 29 plaintext bytes are released and the successful-open count advances from 3 to 4.

![Authenticated retry](docs/screenshots/browser-retry.jpg)

Go sender and Rust receiver setup, including the explicit private-key serialization comparison.

![Setup and serialization bytes](docs/screenshots/setup-bytes.jpg)

Four actual native call receipts and the durable study events.

![Execution receipts](docs/screenshots/execution.jpg)

Pinned source and the restricted scope of the demonstrated profile.

![Source and scope](docs/screenshots/source.jpg)

The final mobile layout and delivery inspection retain every tick and the slider controls.

![Mobile study](docs/screenshots/mobile.jpg)

![Mobile delivery and wire bytes](docs/screenshots/mobile-delivery.jpg)

The preserved original app after actually sealing its 57-byte public sample into a 117-byte envelope.

![Legacy sample sealed](docs/screenshots/legacy.jpg)

[Capture dimensions, hashes and CSS scope](docs/screenshots/manifest.json) · [Actual browser actions](evidence/browser-session.json). Desktop behavior was unchanged by a subsequent mobile-only strip-sizing correction; both mobile captures use the corrected rule. Screenshots are local fixture workflows, not production traffic or historical development footage.

</details>

## Use the workbench

Install Python 3.12+, Rust and Go. The retained execution used Python 3.13.17, Rust 1.100.1 and Go 1.27.4; CI pins those Rust and Go versions. A normal Rust installation needs its platform linker. The build script keeps dependency caches and binaries under `.runtime/`.

```sh
python scripts/build.py
python scripts/seed_demo.py --workspace .runtime/demo
python run.py --workspace .runtime/demo --port 8918
```

Open `http://127.0.0.1:8918`. Choose **New study**, a vector and a delivery exercise. The durable executor runs both language directions. Open the first failed delivery, advance to its retry, switch direction, inspect setup bytes, and download the complete study. Delivery and source-message positions in the inspector are one-based; the mutation input and cryptographic sequence counters are explicitly zero-based.

The input form accepts a bounded experiment specification, not arbitrary personal keys or messages. This is a fixture inspection tool, not an encryption service.

## What is exercised

| Boundary | Actual workflow |
| --- | --- |
| Interoperability | Both native implementations reproduce all ciphertexts, encapsulations and exporters, then open the other implementation's output. |
| Authentication | Alter a tag or associated data; the failed open releases no plaintext and does not advance the successful-open counter. Retry the original delivery. |
| Ordering | Deliver a future message early or repeat one in the same context, then observe which original ciphertext can still authenticate. |
| Context binding | Change `info`, PSK or authenticated sender public key; inspect complete receiver failures. |
| Serialization | Compare unchanged original vector bytes with the explicit X25519 private-key clamping correction in RFC erratum 7121. |
| Persistence | Reuse a request key, cancel before publication, kill a worker after native computation, and restart the same SQLite workspace. |

The UI exposes reference nonce bytes, but the counter shown is a wrapper's count of successful library operations. It is not a claim to read a library's private nonce state. Successful retries against the next expected ciphertext check the observable sequence behavior.

## Validation

```sh
python scripts/validate.py
python scripts/qualify.py
python scripts/verify_study.py evidence/qualification/altered-tag.json.gz
python scripts/finalize_evidence.py
```

The retained Windows qualification contains **16 complete native studies**, one additional study recovered after an actual process kill, and separate cancellation and owner-pipe-loss drills. An independent Python verifier imports neither application code nor a cryptographic library: it checks complete requests and responses against the original vector bytes, authored delivery schedules, receipt hashes and method inventory. Mutation tests make sure rehashed but incorrect evidence is rejected.

[Validation and exact scope](docs/VALIDATION.md) · [native receipts and recovery](evidence/qualification/qualification.json) · [independent source review](evidence/vector-source-review.json) · [lifecycle review](evidence/lifecycle-review.json)

Windows and Linux native qualification plus the hosted Chromium walkthrough all passed in [run 46335680991](https://github.com/Michaelhoang8/envelope-room/actions/runs/46335680991), source `f3870b9bd64327f1df2837936d9616375221b0f1`. The separate legacy workflow also passed its three jobs. [Retained CI evidence and scope](docs/CI.md) includes all original artifacts and an independent recheck of 35 study files.

[Actual hosted recording — MP4](evidence/ci/46335680991/hosted-workflow.mp4) · [Original WebM](evidence/ci/46335680991/real-browser-workflow/recording/58d37db0d67b9b6efe78123d71bff7f5.webm). This is the complete 3.52-second automated workflow recording at its original speed, not footage of manual development. Local CUA screenshots above are separate actual review evidence.

## Design and limits

The interface centers on the sender, wire and receiver, with a full delivery strip and byte-level inspector. Syne and Victor Mono are bundled locally with their OFL notices. No font or analytics request is needed at runtime.

Only the stated HPKE profile is covered. This is neither a general implementation of every RFC ciphersuite nor a cryptographic audit or compliance certification. Same-context replay rejection does not provide cross-context replay protection: a newly created context can accept the same original first ciphertext. Authentication modes require an application's trusted key/PSK distribution; this project supplies only public fixtures. It makes no production secrecy, identity management or security-audit claim.

SQLite publishes a complete report atomically. After an interrupted attempt, native computation may run again; the project does not claim exactly-once execution. The workspace is trusted local storage, and the loopback service is not a hardened multi-user deployment.

[Architecture](docs/ARCHITECTURE.md) · [Runbook](docs/RUNBOOK.md) · [Provenance and licences](docs/PROVENANCE.md) · [Interview guide](docs/INTERVIEW.md)

## Job reference and original project

The rebuild maps to 1Password's indexed **Junior Developer, Data Security** posting: shared cryptographic libraries, specifications, tests and debugging, with Rust/Go as useful experience. The primary Ashby URL returned 404 at verification, while its indexed employer text remained available. Current applications were **not established**. This is an independent portfolio project, with no employer affiliation or employment claim. [Exact source status and mapping](docs/job-source.json).

The original browser AES-GCM/PBKDF2 envelope implementation and its tests remain in [legacy/](legacy/README.md), available through the **Legacy** link. Its cryptographic engine is preserved; its presentation uses the current dark palette and bundled fonts. The original screenshot in that directory is historical, not a capture of this rebuild.
