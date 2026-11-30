# Architecture

## Execution and publication

The browser submits a closed specification: public vector ID, exercise, mutation index, title and request key. HTTP validates framing, types and a 4 KiB body limit. SQLite records the immutable request and method identity before an executor claims it. Reusing a request key with the same specification and identity returns the original study; a different payload conflicts.

One executor runs four native calls serially: Rust seal, Go seal, Go open of Rust ciphertexts, and Rust open of Go ciphertexts. Each process reads a bounded request file. Its stdin is a private ownership pipe, not the request stream. Output and stderr are bounded, each invocation has a 10-second wall deadline, and cancellation kills and reaps that child. A closed owner pipe terminates the adapter; the CLI drill supervisor uses the same ownership boundary. The adapters do not launch descendants.

The Python engine compares every encapsulation, all 257 ciphertexts and all three exporter values with the selected original vector. It constructs the explicitly authored delivery schedule and checks every receiver outcome. An unsuccessful open must return no plaintext and preserve the observed successful-operation count. The truncated-encapsulation exercise is rejected at the adapter's strict serialization boundary.

Before publication the engine rechecks source and binary hashes. The store uses `BEGIN IMMEDIATE` to test attempt number, running state, cancellation, method identity and exact canonical request equality together with publishing a complete immutable report. A competing cancellation either wins that transaction and prevents publication, or loses to an already completed result. SQL triggers prevent report mutation and audit-event replacement/deletion through the application database connection.

An interrupted running attempt is requeued on startup only if its method still matches, cancellation is absent and the attempt budget permits it. There are at most three attempts per study and 128 studies per workspace. A workspace file lock admits one executor. Native computation can repeat after a crash; the committed report is the durable boundary.

## Method and source binding

The catalogue verifies the compressed and uncompressed publisher snapshot, loads its accepted bytes once and exposes copies of the eight selected vectors. It does not relabel modified data as the original source. All application Python modules, native adapter code and lockfiles, tool versions and adapter binary hashes contribute to the method identity. Files use LF checkout policy; exact publisher notices have byte-preserving attributes.

The build manifest binds both executables to the adapter source. The engine checks those bindings when starting and before native work/publication. A changed implementation or binary requires rebuilding and restarting. This is reproducibility hygiene for a trusted checkout, not defence against a hostile process replacing files concurrently or tampering with the SQLite database.

The independent verifier separately loads the original gzip snapshot and reconstructs the delivery schedule without importing the application. It compares complete retained calls, canonical hashes, source inventory and selected reference values. A passing verifier proves internal agreement with those bytes; it does not by itself prove the claimed executable was run. Actual test logs and process-drill evidence provide that separate execution record.

## Cryptographic boundary

All operations use maintained HPKE libraries. The application supplies published fixture randomness through supported setup APIs, performs byte comparisons and applies the documented three-bit X25519 serialization normalization. It does not implement a KEM, KDF, AEAD or HPKE key schedule.

Rust's current private-key serialization is clamped; CIRCL preserves the original input serialization. The unchanged original vectors contain unclamped serialized private keys. RFC erratum 7121 explains this difference. Public keys, encapsulations, ciphertexts and exporters are compared exactly without normalization.

The UI's counter reflects successful wrapper calls. The reference nonce is computed only for displaying/checking the published sequence numbering; it is not injected into the native encryption operation. No secret production material is accepted or exposed.

## Resource and deployment scope

The service binds `127.0.0.1`, checks Host/Origin, bounds active HTTP handlers at 16, limits request bodies and enforces an absolute body deadline. Socket inactivity has a separate timeout; this is not a claim that a complete header exchange has an absolute wall-clock budget. There is no authentication or public-host deployment.

Each adapter accepts at most 300 messages, eight exporter requests and a 1 MiB serialized request. Standard exercises use 257 or 258 deliveries. Reports are capped at 4 MiB. Process deadlines and bounded output files limit cooperative local work; the project does not claim a hard total-process memory cap, OS isolation or a security sandbox.

Process-kill recovery is demonstrated. Power loss, filesystem corruption, hostile local users, distributed execution, key rotation and production key custody are outside the tested contract.
