# Runbook

## Build and inspect

From the repository root, use a normal Python 3.12+, Rust and Go installation:

```sh
python scripts/build.py
python scripts/seed_demo.py --workspace .runtime/demo
python run.py --workspace .runtime/demo --port 8918
```

The tested/pinned versions are Rust 1.100.1 and Go 1.27.4. `build.py --cargo PATH --go PATH` accepts explicit toolchain locations. A portable Windows GNU Rust installation additionally needs a compatible linker; `ENVELOPE_GNU_LINKER` selects it. A standard MSVC Rust installation uses its normal linker. The build writes `.runtime/build.json`, local caches and two actual release executables. No Rust/Go service or external API is required at runtime.

Open the local URL. The three seeded studies are actual native runs, not canned screenshots. Create a study and select an exercise. A changed tag at mutation index 3 produces delivery 4 of 258: a failed open followed by a successful retry of source message 4 of 257. The cryptographic operation counter remains zero-based and advances only on successful opens.

Use **Context setup** for public fixture keys, `info`, mode inputs and the explicit private-key serialization difference. Use **Source** for the selected profile, source identity and limits. **Execution** exposes the durable attempt and process calls. Download the full JSON receipt and check it independently:

```sh
python scripts/verify_study.py path/to/envelope-study.json --report .runtime/download-proof.json
```

The verifier checks against the current checkout. Preserve the exact checkout/build metadata if comparing an older method; do not rewrite its receipt to match new code.

## Recovery and cancellation

Stop the local service with Ctrl+C. Restart with the same workspace path to retain history. A study interrupted while running is recovered under its original matching method; its computation may repeat. Cancelled or incompatible-method work does not become a completed report. Request keys provide idempotent admission; they are not transport replay protection for HPKE ciphertexts.

Run the isolated qualification harness to exercise real process boundaries:

```sh
python scripts/qualify.py --output .runtime/recovery-review
```

It creates temporary workspaces, runs actual Rust/Go calls, and then pauses a CLI worker immediately before database publication. One case kills that worker and resumes to attempt 2 with one completed receipt. Another requests cancellation at the same gate and verifies no report. A third closes the private owner pipe and verifies exit 71 before preserving cancellation across restart. The gate is an explicit CLI option available only with `--drain`; it is not an HTTP fault endpoint.

This tests process termination and SQLite transaction recovery, not sudden power loss or storage-media failure. All child processes and files belong to this harness. Existing preview workspaces are untouched.

## Common failures

| Result | Action |
| --- | --- |
| Adapter source or binary changed | Rebuild and restart; existing evidence keeps its original identity. |
| Workspace already owned | Stop the process using that workspace or select a different workspace. Do not delete the lock beneath a live executor. |
| Request-key conflict | Reuse the exact request to retrieve the original study or choose a new request key for a different specification. |
| Study cancelled | Inspect the terminal event; no partial report is published. Create a new study if wanted. |
| Authentication failed | Expected in several exercises; inspect the selected delivery and next retry. It is not a server failure. |
| Workspace capacity reached | Select a new workspace. The 128-study bound is intentional. |

There are no real user keys, payment accounts, remote credentials or paid API calls. Do not repurpose the deterministic fixture entropy mechanism for production encryption.
