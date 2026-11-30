# Sources and licences

## HPKE specification and vectors

The authoritative protocol is [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html). Its Appendix A points to the CFRG vector repository. The retained source is the complete, unchanged `test-vectors.json` at commit `5f503c564da00b0687b3de75f1dfbdfc4079ad31`, stored with deterministic gzip compression. The original 5,892,257-byte file has SHA-256 `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`.

[Manifest](../sources/manifest.json) records the exact URL, compressed hash, original hash and eight selected indices. All 128 source vectors are retained; only the X25519/HKDF-SHA256 subset with AEAD identifiers 1 and 3 is executed. The snapshot is source material, not observed production traffic. Delivery mutations and process-failure schedules are explicitly authored fixtures.

[Independent source review](../evidence/vector-source-review.json) recomputed all 2,056 nonce/index relations across the selected vectors and identified 20 unclamped serialized private keys. Original bytes are preserved. [Verified erratum 7121](https://www.rfc-editor.org/errata/eid7121) changes the displayed X25519 serialized private keys to clamped form. The workbench compares that representation explicitly and compares all cryptographic outputs byte for byte.

The review records eight published errata: six Verified (6941, 7121, 7790, 7932, 7934, 7937) and two Held for Document Update (7251, 7933). These statuses are distinct; the app does not quietly rewrite the source according to every submitted correction. [Erratum 7790](https://www.rfc-editor.org/errata/eid7790) excludes Insider-Auth security, which is not claimed here. The [RFC Editor's inline rendering](https://www.rfc-editor.org/rfc/inline-errata/rfc9180.html) is informative; the base RFC and individual errata remain the references.

## Redistribution scope

Original CFRG [LICENSE](../sources/notices/CFRG-LICENSE.md), [CONTRIBUTING](../sources/notices/CFRG-CONTRIBUTING.md) and [README](../sources/notices/CFRG-README.md) notices are retained. They refer to IETF BCP 78/79 and the IETF Trust Legal Provisions. [TLP 5](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/) has a specific alternate/IRTF-stream qualification: Section 8.g excludes the Section 4 code-component BSD grant for these documents. The original vector source is therefore **not relabelled as a generic BSD-2-Clause or BSD-3-Clause dataset**. The original attributed source and its repository notices remain separate from this project's MIT-licensed application code. See Sections 3.a and 8.c for the alternate-stream copying/derivative provisions.

Rust hpke is MIT OR Apache-2.0; CIRCL is BSD-3-Clause. Their pinned dependency lockfiles and retained notices identify the libraries used. Transitive dependency licences remain their own; the application licence does not override them. No native binaries or full dependency trees are redistributed in Git.

Syne and Victor Mono were downloaded from a pinned Google Fonts repository revision. [Font manifest and notices](../web/fonts/manifest.json) retain original sources and hashes; both use the SIL Open Font License. The interface loads these bundled files locally.

## Build provenance

[Windows portable Rust provenance](../evidence/toolchains/windows-rust.json) records official `static.rust-lang.org` component URLs and verified SHA-256 values. The local build reused an existing owned Go toolchain and LLVM-MinGW linker; no global toolchain configuration was changed. Every retained study includes actual Cargo/Rustc/Go versions, adapter source hashes and executable hashes. Hosted builds use their own pinned tools and therefore produce distinct method identities.

The [job reference](job-source.json) is a paraphrased source/mapping record, not copied employer-owned project material. The project is not affiliated with 1Password, CFRG, IETF, the Rust hpke authors or Cloudflare.
